//! Typed provider-RPC wrappers — the tfplugin5/6 `Provider` service over
//! a dialed [`Channel`], speaking [`magma_cty`] values.
//!
//! This is the layer that lets `magma-apply` stop being a structural
//! no-op and actually create resources (magma#2). [`Plugin::dial`] hands
//! back a gRPC `Channel` + the negotiated protocol; [`ProviderConn`]
//! wraps the matching generated client and exposes the four RPCs the
//! apply engine needs:
//!
//! - [`ProviderConn::get_schema`] — resource type → implied [`CtyType`].
//! - [`ProviderConn::configure`] — provider credentials / settings.
//! - [`ProviderConn::plan_resource_change`] — provider-proposed new state.
//! - [`ProviderConn::apply_resource_change`] — create/update/delete; the
//!   returned `DynamicValue` is the resource's new state.
//!
//! **Both protocols are dispatched.** SDKv2 providers (github — galho's
//! target — aws, …) speak tfplugin5; framework providers speak tfplugin6.
//! `ProviderConn::new` selects the client from the handshake's negotiated
//! `PluginProtocol`. The schema parser is shared (v5 schemas convert to
//! v6 via [`crate::schema::block5_implied_type`]); error-severity
//! diagnostics (severity `1` in both protocols) become a typed
//! [`ProviderError`].

use std::collections::BTreeMap;
use std::time::Duration;

use magma_cty::{CtyType, DynamicValue};
use magma_protocol::{PluginProtocol, tfplugin5, tfplugin6};

use crate::H2Channel;
use crate::schema;

type Client5 = tfplugin5::provider_client::ProviderClient<H2Channel>;
type Client6 = tfplugin6::provider_client::ProviderClient<H2Channel>;

#[derive(Clone)]
enum Client {
    V5(Client5),
    V6(Client6),
}

/// The client capabilities magma announces on every protocol request that
/// carries a `ClientCapabilities` field (`ConfigureProvider`, `ReadResource`,
/// `PlanResourceChange`, `ImportResourceState`, `ReadDataSource`, …).
///
/// Modern providers built on terraform-plugin-framework v1.15+ read this
/// field; an ABSENT (`None`) `ClientCapabilities` drives some framework
/// data-source / resource paths into a nil dereference — the provider logs
/// "No announced client capabilities" then SIGSEGVs (observed live: cloudflare
/// 5.13.0 nil-deref in `server_readdatasource.go` on `cloudflare_accounts`).
/// We announce explicit capabilities so the field is always PRESENT. magma
/// does not yet implement provider response *deferral* or *write-only*
/// attributes, so both are `false` — present-and-false, never absent.
pub(crate) fn client_caps_v6() -> Option<tfplugin6::ClientCapabilities> {
    Some(tfplugin6::ClientCapabilities {
        deferral_allowed: false,
        write_only_attributes_allowed: false,
    })
}

fn client_caps_v5() -> Option<tfplugin5::ClientCapabilities> {
    Some(tfplugin5::ClientCapabilities {
        deferral_allowed: false,
        write_only_attributes_allowed: false,
    })
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SchemaBlocks {
    pub provider: Option<tfplugin6::Schema>,
    pub resources: BTreeMap<String, tfplugin6::Schema>,
    pub data_sources: BTreeMap<String, tfplugin6::Schema>,
}

/// A connected provider — the protocol-matched client over a dialed channel.
pub struct ProviderConn {
    client: Client,
    budgets: RpcBudgets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rpc {
    GetSchema,
    Configure,
    Plan,
    Apply,
    Read,
    ReadData,
    Import,
    Upgrade,
}

impl Rpc {
    pub fn name(self) -> &'static str {
        match self {
            Rpc::GetSchema => "GetProviderSchema",
            Rpc::Configure => "ConfigureProvider",
            Rpc::Plan => "PlanResourceChange",
            Rpc::Apply => "ApplyResourceChange",
            Rpc::Read => "ReadResource",
            Rpc::ReadData => "ReadDataSource",
            Rpc::Import => "ImportResourceState",
            Rpc::Upgrade => "UpgradeResourceState",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcBudgets {
    pub schema: Duration,
    pub configure: Duration,
    pub plan: Duration,
    pub apply: Duration,
    pub read: Duration,
    pub read_data: Duration,
    pub import: Duration,
    pub upgrade: Duration,
}

impl Default for RpcBudgets {
    fn default() -> Self {
        Self {
            schema: Duration::from_secs(300),
            configure: Duration::from_secs(300),
            plan: Duration::from_secs(600),
            apply: Duration::from_secs(3600),
            read: Duration::from_secs(600),
            read_data: Duration::from_secs(600),
            import: Duration::from_secs(600),
            upgrade: Duration::from_secs(300),
        }
    }
}

impl RpcBudgets {
    pub fn uniform(d: Duration) -> Self {
        Self {
            schema: d,
            configure: d,
            plan: d,
            apply: d,
            read: d,
            read_data: d,
            import: d,
            upgrade: d,
        }
    }

    pub fn from_env() -> Self {
        match std::env::var("MAGMA_RPC_DEADLINE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|s| *s > 0)
        {
            Some(secs) => Self::uniform(Duration::from_secs(secs)),
            None => Self::default(),
        }
    }

    pub fn budget(&self, rpc: Rpc) -> Duration {
        match rpc {
            Rpc::GetSchema => self.schema,
            Rpc::Configure => self.configure,
            Rpc::Plan => self.plan,
            Rpc::Apply => self.apply,
            Rpc::Read => self.read,
            Rpc::ReadData => self.read_data,
            Rpc::Import => self.import,
            Rpc::Upgrade => self.upgrade,
        }
    }
}

pub async fn bounded<T>(
    rpc: Rpc,
    subject: &str,
    budget: Duration,
    call: impl std::future::Future<Output = Result<T, ProviderError>>,
) -> Result<T, ProviderError> {
    let started = std::time::Instant::now();
    match tokio::time::timeout(budget, call).await {
        Ok(result) => result,
        Err(_) => Err(ProviderError::Deadline {
            rpc: rpc.name(),
            subject: subject.to_string(),
            elapsed: started.elapsed(),
            budget,
        }),
    }
}

/// ── THE PROTOCOL DATA MODEL MOVED TO `magma-provider-api` ────────────
/// `ProviderSchema`, `PlannedChange`, `Diag`, `Severity`, `ProviderError`
/// and `is_retryable` were defined here. They describe what a provider
/// SAYS, not how it is reached, so they now live in the contract crate —
/// which depends on `magma-cty` alone, so a native provider can implement
/// the contract without dragging in tonic.
///
/// The edge had to point this way: `magma-provider-api` declares the
/// `Provider` trait, and THIS crate implements it, so the types could not
/// stay in the crate the trait crate would have had to depend on.
///
/// Re-exported unchanged, so every `magma_plugin::provider::<T>` path
/// still resolves. Relocation, not redesign.
pub use magma_provider_api::{
    Diag, PlannedChange, Provider, ProviderError, ProviderSchema, ProviderStop, Severity,
    UnresponsiveCause, is_retryable,
};

struct ConnStop(Client);

#[async_trait::async_trait]
impl ProviderStop for ConnStop {
    async fn stop(&self) -> Result<(), ProviderError> {
        let refused = match self.0.clone() {
            Client::V6(mut c) => {
                c.stop_provider(tfplugin6::stop_provider::Request {})
                    .await
                    .map_err(transport)?
                    .into_inner()
                    .error
            }
            Client::V5(mut c) => {
                c.stop(tfplugin5::stop::Request {})
                    .await
                    .map_err(transport)?
                    .into_inner()
                    .error
            }
        };
        if refused.is_empty() {
            Ok(())
        } else {
            Err(ProviderError::Transport(refused))
        }
    }
}

impl ProviderConn {
    /// Wrap a dialed channel, selecting the client by the handshake's
    /// negotiated protocol (`Plugin::handshake().app_protocol`).
    pub fn new(channel: H2Channel, protocol: PluginProtocol) -> Self {
        let client = match protocol {
            PluginProtocol::V5 => {
                Client::V5(Client5::new(channel).max_decoding_message_size(256 * 1024 * 1024))
            }
            PluginProtocol::V6 => {
                Client::V6(Client6::new(channel).max_decoding_message_size(256 * 1024 * 1024))
            }
        };
        Self {
            client,
            budgets: RpcBudgets::from_env(),
        }
    }

    pub fn with_budgets(mut self, budgets: RpcBudgets) -> Self {
        self.budgets = budgets;
        self
    }

    /// `GetProviderSchema` (v6) / `GetSchema` (v5) → provider-config +
    /// per-resource implied types.
    pub async fn get_schema(&mut self) -> Result<ProviderSchema, ProviderError> {
        let blocks = self.get_schema_blocks().await?;
        let provider_config = match blocks.provider.and_then(|s| s.block) {
            Some(b) => schema::block_implied_type(&b)?,
            None => CtyType::Object(BTreeMap::new()),
        };
        let mut resources = BTreeMap::new();
        let mut resource_versions = BTreeMap::new();
        for (name, sch) in blocks.resources {
            resource_versions.insert(name.clone(), sch.version);
            if let Some(b) = sch.block {
                resources.insert(name, schema::block_implied_type(&b)?);
            }
        }
        let mut data_sources = BTreeMap::new();
        for (name, sch) in blocks.data_sources {
            if let Some(b) = sch.block {
                data_sources.insert(name, schema::block_implied_type(&b)?);
            }
        }
        Ok(ProviderSchema {
            provider_config,
            resources,
            data_sources,
            resource_versions,
        })
    }

    pub async fn get_schema_blocks(&mut self) -> Result<SchemaBlocks, ProviderError> {
        let budget = self.budgets.budget(Rpc::GetSchema);
        bounded(Rpc::GetSchema, "provider", budget, async {
            match &mut self.client {
                Client::V6(c) => {
                    let resp = c
                        .get_provider_schema(tfplugin6::get_provider_schema::Request::default())
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag6))?;
                    Ok(SchemaBlocks {
                        provider: resp.provider,
                        resources: resp.resource_schemas.into_iter().collect(),
                        data_sources: resp.data_source_schemas.into_iter().collect(),
                    })
                }
                Client::V5(c) => {
                    let resp = c
                        .get_schema(tfplugin5::get_provider_schema::Request::default())
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag5))?;
                    let lift = |m: std::collections::HashMap<String, tfplugin5::Schema>| {
                        m.iter()
                            .map(|(k, v)| (k.clone(), schema::schema5_to_v6(v)))
                            .collect()
                    };
                    Ok(SchemaBlocks {
                        provider: resp.provider.as_ref().map(schema::schema5_to_v6),
                        resources: lift(resp.resource_schemas),
                        data_sources: lift(resp.data_source_schemas),
                    })
                }
            }
        })
        .await
    }

    /// `ConfigureProvider` (v6) / `Configure` (v5) — provider creds/settings.
    pub async fn configure(
        &mut self,
        config: &DynamicValue,
        terraform_version: &str,
    ) -> Result<(), ProviderError> {
        let budget = self.budgets.budget(Rpc::Configure);
        bounded(Rpc::Configure, "provider", budget, async {
            match &mut self.client {
                Client::V6(c) => {
                    let resp = c
                        .configure_provider(tfplugin6::configure_provider::Request {
                            terraform_version: terraform_version.to_string(),
                            config: Some(to_pb6(config)),
                            client_capabilities: client_caps_v6(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag6))
                }
                Client::V5(c) => {
                    let resp = c
                        .configure(tfplugin5::configure::Request {
                            terraform_version: terraform_version.to_string(),
                            config: Some(to_pb5(config)),
                            client_capabilities: client_caps_v5(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag5))
                }
            }
        })
        .await
    }

    /// `PlanResourceChange` — the provider's proposed new state PLUS
    /// which attribute paths (if any) force a destroy+create instead of
    /// an in-place update. See [`PlannedChange`]'s doc for why the
    /// latter matters: it is the ONLY authoritative source for that
    /// decision, and was silently discarded here before `PlannedChange`
    /// existed.
    pub async fn plan_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        proposed_new_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<PlannedChange, ProviderError> {
        let budget = self.budgets.budget(Rpc::Plan);
        bounded(Rpc::Plan, type_name, budget, async {
            match &mut self.client {
                Client::V6(c) => {
                    let resp = c
                        .plan_resource_change(tfplugin6::plan_resource_change::Request {
                            type_name: type_name.to_string(),
                            prior_state: Some(to_pb6(prior_state)),
                            proposed_new_state: Some(to_pb6(proposed_new_state)),
                            config: Some(to_pb6(config)),
                            client_capabilities: client_caps_v6(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag6))?;
                    let requires_replace = resp
                        .requires_replace
                        .iter()
                        .map(attribute_path_to_string_v6)
                        .collect();
                    let state = resp
                        .planned_state
                        .map(from_pb6)
                        .ok_or(ProviderError::NoNewState)?;
                    Ok(PlannedChange {
                        state,
                        requires_replace,
                    })
                }
                Client::V5(c) => {
                    let resp = c
                        .plan_resource_change(tfplugin5::plan_resource_change::Request {
                            type_name: type_name.to_string(),
                            prior_state: Some(to_pb5(prior_state)),
                            proposed_new_state: Some(to_pb5(proposed_new_state)),
                            config: Some(to_pb5(config)),
                            client_capabilities: client_caps_v5(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag5))?;
                    let requires_replace = resp
                        .requires_replace
                        .iter()
                        .map(attribute_path_to_string_v5)
                        .collect();
                    let state = resp
                        .planned_state
                        .map(from_pb5)
                        .ok_or(ProviderError::NoNewState)?;
                    Ok(PlannedChange {
                        state,
                        requires_replace,
                    })
                }
            }
        })
        .await
    }

    /// `ApplyResourceChange` — execute the change. Returns the new state.
    pub async fn apply_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        planned_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<DynamicValue, ProviderError> {
        let budget = self.budgets.budget(Rpc::Apply);
        bounded(Rpc::Apply, type_name, budget, async {
            match &mut self.client {
                Client::V6(c) => {
                    let resp = c
                        .apply_resource_change(tfplugin6::apply_resource_change::Request {
                            type_name: type_name.to_string(),
                            prior_state: Some(to_pb6(prior_state)),
                            planned_state: Some(to_pb6(planned_state)),
                            config: Some(to_pb6(config)),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    // Read `new_state` BEFORE deciding on diagnostics. The old order
                    // was `check_diags(...)?` first, which discarded a committed
                    // resource whenever the provider reported an error alongside it
                    // — the partial-apply leak (see ProviderError::PartiallyApplied).
                    apply_outcome(
                        error_diags(resp.diagnostics.iter().map(diag6)),
                        resp.new_state.map(from_pb6),
                    )
                }
                Client::V5(c) => {
                    let resp = c
                        .apply_resource_change(tfplugin5::apply_resource_change::Request {
                            type_name: type_name.to_string(),
                            prior_state: Some(to_pb5(prior_state)),
                            planned_state: Some(to_pb5(planned_state)),
                            config: Some(to_pb5(config)),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    // Read `new_state` BEFORE deciding on diagnostics. The old order
                    // was `check_diags(...)?` first, which discarded a committed
                    // resource whenever the provider reported an error alongside it
                    // — the partial-apply leak (see ProviderError::PartiallyApplied).
                    apply_outcome(
                        error_diags(resp.diagnostics.iter().map(diag5)),
                        resp.new_state.map(from_pb5),
                    )
                }
            }
        })
        .await
    }

    /// `ReadResource` — read the resource's ACTUAL current state from the
    /// provider (the refresh primitive). Returns `Ok(None)` when the provider
    /// reports the resource no longer exists (`new_state` is cty-null), so
    /// callers drop stale / phantom entries from state; `Ok(Some(dv))` with
    /// the refreshed wire state when it still exists.
    pub async fn read_resource(
        &mut self,
        type_name: &str,
        current_state: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        let budget = self.budgets.budget(Rpc::Read);
        bounded(Rpc::Read, type_name, budget, async {
            match &mut self.client {
                Client::V6(c) => {
                    let resp = c
                        .read_resource(tfplugin6::read_resource::Request {
                            type_name: type_name.to_string(),
                            current_state: Some(to_pb6(current_state)),
                            client_capabilities: client_caps_v6(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag6))?;
                    Ok(resp.new_state.map(from_pb6).filter(|d| !d.is_null()))
                }
                Client::V5(c) => {
                    let resp = c
                        .read_resource(tfplugin5::read_resource::Request {
                            type_name: type_name.to_string(),
                            current_state: Some(to_pb5(current_state)),
                            client_capabilities: client_caps_v5(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag5))?;
                    Ok(resp.new_state.map(from_pb5).filter(|d| !d.is_null()))
                }
            }
        })
        .await
    }

    /// `ReadDataSource` — evaluate a `data` block by querying the provider,
    /// returning its result state. The apply engine reads data sources up front
    /// so `${data.<type>.<name>.<attr>}` references resolve; without it those
    /// strings leaked verbatim to managed-resource RPCs (the rio-drive
    /// Cloudflare 400). `Ok(None)` if the provider returned cty-null.
    pub async fn read_data_source(
        &mut self,
        type_name: &str,
        config: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        let budget = self.budgets.budget(Rpc::ReadData);
        bounded(Rpc::ReadData, type_name, budget, async {
            match &mut self.client {
                Client::V6(c) => {
                    let resp = c
                        .read_data_source(tfplugin6::read_data_source::Request {
                            type_name: type_name.to_string(),
                            config: Some(to_pb6(config)),
                            client_capabilities: client_caps_v6(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag6))?;
                    Ok(resp.state.map(from_pb6).filter(|d| !d.is_null()))
                }
                Client::V5(c) => {
                    let resp = c
                        .read_data_source(tfplugin5::read_data_source::Request {
                            type_name: type_name.to_string(),
                            config: Some(to_pb5(config)),
                            client_capabilities: client_caps_v5(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag5))?;
                    Ok(resp.state.map(from_pb5).filter(|d| !d.is_null()))
                }
            }
        })
        .await
    }

    /// `ImportResourceState` — adopt a resource that EXISTS in the cloud but
    /// is absent from magma's state, by its provider-native import id (e.g.
    /// the repo name for `github_repository`). Returns the imported wire state
    /// (`Ok(Some(dv))`) or `Ok(None)` if the provider imported nothing /
    /// returned cty-null. This is the read/import half of the protocol that
    /// powers import-on-create-conflict (422 already-exists → observe → adopt)
    /// + `magma import`. Mirrors apply/read's V5/V6 dispatch + msgpack decode.
    pub async fn import_resource_state(
        &mut self,
        type_name: &str,
        id: &str,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        let budget = self.budgets.budget(Rpc::Import);
        bounded(Rpc::Import, type_name, budget, async {
            match &mut self.client {
                Client::V6(c) => {
                    let resp = c
                        .import_resource_state(tfplugin6::import_resource_state::Request {
                            type_name: type_name.to_string(),
                            id: id.to_string(),
                            client_capabilities: client_caps_v6(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag6))?;
                    Ok(resp
                        .imported_resources
                        .into_iter()
                        .next()
                        .and_then(|ir| ir.state)
                        .map(from_pb6)
                        .filter(|d| !d.is_null()))
                }
                Client::V5(c) => {
                    let resp = c
                        .import_resource_state(tfplugin5::import_resource_state::Request {
                            type_name: type_name.to_string(),
                            id: id.to_string(),
                            client_capabilities: client_caps_v5(),
                            ..Default::default()
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag5))?;
                    Ok(resp
                        .imported_resources
                        .into_iter()
                        .next()
                        .and_then(|ir| ir.state)
                        .map(from_pb5)
                        .filter(|d| !d.is_null()))
                }
            }
        })
        .await
    }

    /// `UpgradeResourceState` — migrate a `StateInstance`'s raw attribute
    /// JSON (persisted under an older `stored_version` of the provider's
    /// schema for `type_name`) forward to the CURRENT schema. The
    /// terraform plugin protocol requires this to run before a stored
    /// instance is fed into `ReadResource`/`PlanResourceChange`/
    /// `ApplyResourceChange` whenever `stored_version` is older than the
    /// provider's live [`ProviderSchema::resource_version`] — decoding
    /// old-schema JSON straight against the new implied type (skipping
    /// this call) risks a marshal mismatch or provider-side crash/misparse
    /// on any resource type whose schema evolved. `raw_json` is the
    /// instance's raw attribute bytes as stored (magma persists state
    /// attributes as JSON, never the legacy flatmap format, so only
    /// `RawState.json` is populated). Returns the upgraded value, decodable
    /// via `DynamicValue::to_json` against the CURRENT implied type.
    pub async fn upgrade_resource_state(
        &mut self,
        type_name: &str,
        stored_version: i64,
        raw_json: &[u8],
    ) -> Result<DynamicValue, ProviderError> {
        let budget = self.budgets.budget(Rpc::Upgrade);
        bounded(Rpc::Upgrade, type_name, budget, async {
            match &mut self.client {
                Client::V6(c) => {
                    let resp = c
                        .upgrade_resource_state(tfplugin6::upgrade_resource_state::Request {
                            type_name: type_name.to_string(),
                            version: stored_version,
                            raw_state: Some(tfplugin6::RawState {
                                json: raw_json.to_vec(),
                                flatmap: Default::default(),
                            }),
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag6))?;
                    resp.upgraded_state
                        .map(from_pb6)
                        .ok_or(ProviderError::NoNewState)
                }
                Client::V5(c) => {
                    let resp = c
                        .upgrade_resource_state(tfplugin5::upgrade_resource_state::Request {
                            type_name: type_name.to_string(),
                            version: stored_version,
                            raw_state: Some(tfplugin5::RawState {
                                json: raw_json.to_vec(),
                                flatmap: Default::default(),
                            }),
                        })
                        .await
                        .map_err(transport)?
                        .into_inner();
                    check_diags(resp.diagnostics.iter().map(diag5))?;
                    resp.upgraded_state
                        .map(from_pb5)
                        .ok_or(ProviderError::NoNewState)
                }
            }
        })
        .await
    }
}

fn transport(s: tonic::Status) -> ProviderError {
    ProviderError::Transport(s.to_string())
}

fn to_pb6(dv: &DynamicValue) -> tfplugin6::DynamicValue {
    tfplugin6::DynamicValue {
        msgpack: dv.msgpack.clone(),
        json: Vec::new(),
    }
}
fn from_pb6(dv: tfplugin6::DynamicValue) -> DynamicValue {
    DynamicValue {
        msgpack: dv.msgpack,
    }
}
fn to_pb5(dv: &DynamicValue) -> tfplugin5::DynamicValue {
    tfplugin5::DynamicValue {
        msgpack: dv.msgpack.clone(),
        json: Vec::new(),
    }
}
fn from_pb5(dv: tfplugin5::DynamicValue) -> DynamicValue {
    DynamicValue {
        msgpack: dv.msgpack,
    }
}

/// One `AttributePath.Step` reduced to its selector, independent of
/// which protocol's generated type it came from — lets
/// [`render_attribute_path`] be shared by both `_v5`/`_v6` renderers
/// below instead of duplicating the join logic.
enum PathStep {
    Attribute(String),
    ElementKeyString(String),
    ElementKeyInt(i64),
}

/// Render an attribute path as a dotted diagnostic string:
/// `steps = [Attribute("tags"), ElementKeyString("Name")]` → `"tags.Name"`;
/// `steps = [Attribute("rules"), ElementKeyInt(2), Attribute("port")]` →
/// `"rules[2].port"`. See [`PlannedChange::requires_replace`]'s doc for why
/// this diagnostic shape (not a typed AST) is what callers need.
fn render_attribute_path(steps: impl Iterator<Item = PathStep>) -> String {
    let mut out = String::new();
    for step in steps {
        match step {
            PathStep::Attribute(name) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(&name);
            }
            PathStep::ElementKeyString(key) => {
                out.push('[');
                out.push_str(&key);
                out.push(']');
            }
            PathStep::ElementKeyInt(i) => {
                out.push('[');
                out.push_str(&i.to_string());
                out.push(']');
            }
        }
    }
    out
}

fn attribute_path_to_string_v6(path: &tfplugin6::AttributePath) -> String {
    render_attribute_path(path.steps.iter().map(|s| match &s.selector {
        Some(tfplugin6::attribute_path::step::Selector::AttributeName(n)) => {
            PathStep::Attribute(n.clone())
        }
        Some(tfplugin6::attribute_path::step::Selector::ElementKeyString(k)) => {
            PathStep::ElementKeyString(k.clone())
        }
        Some(tfplugin6::attribute_path::step::Selector::ElementKeyInt(i)) => {
            PathStep::ElementKeyInt(*i)
        }
        // A step with no selector set is malformed wire data — render as
        // an empty attribute segment rather than panicking or dropping
        // the step (which would silently shorten the reported path).
        None => PathStep::Attribute(String::new()),
    }))
}

fn attribute_path_to_string_v5(path: &tfplugin5::AttributePath) -> String {
    render_attribute_path(path.steps.iter().map(|s| match &s.selector {
        Some(tfplugin5::attribute_path::step::Selector::AttributeName(n)) => {
            PathStep::Attribute(n.clone())
        }
        Some(tfplugin5::attribute_path::step::Selector::ElementKeyString(k)) => {
            PathStep::ElementKeyString(k.clone())
        }
        Some(tfplugin5::attribute_path::step::Selector::ElementKeyInt(i)) => {
            PathStep::ElementKeyInt(*i)
        }
        None => PathStep::Attribute(String::new()),
    }))
}

/// Extract `(severity, summary, detail)` from a tfplugin6 diagnostic.
fn diag6(d: &tfplugin6::Diagnostic) -> (i32, String, String) {
    (d.severity, d.summary.clone(), d.detail.clone())
}
/// Same for tfplugin5 (identical message shape).
fn diag5(d: &tfplugin5::Diagnostic) -> (i32, String, String) {
    (d.severity, d.summary.clone(), d.detail.clone())
}

/// Fail on any `Error`-severity diagnostic (severity `1` in both
/// tfplugin5 + tfplugin6); warnings (`2`) are non-fatal. The single
/// chokepoint that turns provider errors into typed failures rather than
/// silent success.
fn error_diags(diags: impl Iterator<Item = (i32, String, String)>) -> Vec<Diag> {
    diags
        .filter(|(sev, _, _)| *sev == 1)
        .map(|(_, summary, detail)| Diag {
            severity: Severity::Error,
            summary,
            detail,
        })
        .collect()
}

/// Decide an `ApplyResourceChange` outcome from the two halves of the
/// provider's response. Pure, so every combination is directly testable —
/// the leak this closes lived in an `async fn` that no test could reach.
///
/// The load-bearing row is `(errors, Some(state))`: the provider failed AND
/// committed. Returning `Err` keeps the apply honestly failed, while
/// `PartiallyApplied` carries the committed state out so the caller can
/// record it. The old code called `check_diags(...)?` before even looking at
/// `new_state`, which dropped that row into `Diagnostics` and lost the
/// resource.
fn apply_outcome(
    errs: Vec<Diag>,
    new_state: Option<DynamicValue>,
) -> Result<DynamicValue, ProviderError> {
    match (errs.is_empty(), new_state) {
        (true, Some(dv)) => Ok(dv),
        (true, None) => Err(ProviderError::NoNewState),
        (false, Some(dv)) => Err(ProviderError::PartiallyApplied {
            diags: errs,
            state: Box::new(dv),
        }),
        (false, None) => Err(ProviderError::Diagnostics(errs)),
    }
}

fn check_diags(diags: impl Iterator<Item = (i32, String, String)>) -> Result<(), ProviderError> {
    let errors = error_diags(diags);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ProviderError::Diagnostics(errors))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err_diag(msg: &str) -> Vec<Diag> {
        vec![Diag {
            severity: Severity::Error,
            summary: msg.to_string(),
            detail: String::new(),
        }]
    }

    /// The shape that leaked: an EIP whose allocation COMMITTED.
    fn eip_type() -> CtyType {
        CtyType::Object(BTreeMap::from([("id".to_string(), CtyType::String)]))
    }

    fn some_state() -> DynamicValue {
        DynamicValue::from_json(&serde_json::json!({"id": "eipalloc-1"}), &eip_type())
            .expect("test fixture must encode")
    }

    /// The row that leaked money: the provider FAILED but COMMITTED. The
    /// committed state must survive the error, or the next plan creates a
    /// duplicate (two orphaned EIPs, example, 2026-08-01).
    #[test]
    fn error_with_new_state_is_partially_applied_and_keeps_the_state() {
        let out = apply_outcome(err_diag("tagging failed"), Some(some_state()));
        match out {
            Err(ProviderError::PartiallyApplied { diags, state }) => {
                assert_eq!(diags.len(), 1);
                assert_eq!(diags[0].summary, "tagging failed");
                // Not merely present — the allocation id must survive intact,
                // since that is what the next plan needs to avoid re-creating.
                let attrs = state
                    .to_json(&eip_type())
                    .expect("partial state must decode");
                assert_eq!(attrs["id"], "eipalloc-1");
            }
            other => panic!("expected PartiallyApplied, got {other:?}"),
        }
    }

    #[test]
    fn error_without_new_state_stays_plain_diagnostics() {
        assert!(matches!(
            apply_outcome(err_diag("boom"), None),
            Err(ProviderError::Diagnostics(_))
        ));
    }

    #[test]
    fn clean_apply_with_state_is_ok() {
        assert!(apply_outcome(Vec::new(), Some(some_state())).is_ok());
    }

    #[test]
    fn clean_apply_without_state_is_no_new_state() {
        assert!(matches!(
            apply_outcome(Vec::new(), None),
            Err(ProviderError::NoNewState)
        ));
    }

    /// A partial apply is NEVER retryable, whatever the diagnostic text says.
    /// `apply_resource_change` is not idempotent; re-issuing a create whose
    /// resource already landed allocates a SECOND one. This is the guard that
    /// keeps `rpc_retry!` (up to 7 attempts) from multiplying the leak.
    #[test]
    fn a_partial_apply_is_never_retryable_even_when_the_text_looks_transient() {
        let e = ProviderError::PartiallyApplied {
            // Wording chosen to match the transient substring oracle.
            diags: err_diag("connection reset by peer: timeout"),
            state: Box::new(some_state()),
        };
        assert!(
            !is_retryable(&e),
            "retrying a committed resource duplicates it"
        );
    }

    #[test]
    fn empty_diagnostics_is_ok() {
        assert!(check_diags(std::iter::empty()).is_ok());
    }

    #[test]
    fn warning_only_is_ok() {
        let diags = vec![(2, "heads up".to_string(), String::new())];
        assert!(check_diags(diags.into_iter()).is_ok());
    }

    #[test]
    fn any_error_diagnostic_fails() {
        let diags = vec![
            (2, "warn".to_string(), String::new()),
            (1, "boom".to_string(), "bad".to_string()),
        ];
        match check_diags(diags.into_iter()) {
            Err(ProviderError::Diagnostics(errs)) => {
                assert_eq!(errs.len(), 1, "only error-severity diags are fatal");
                assert_eq!(errs[0].summary, "boom");
            }
            other => panic!("expected Diagnostics error, got {other:?}"),
        }
    }

    #[test]
    fn dynamic_value_pb_roundtrip_both_protocols() {
        let dv = DynamicValue {
            msgpack: vec![0xc0, 0x01, 0x02],
        };
        assert_eq!(from_pb6(to_pb6(&dv)), dv);
        assert_eq!(from_pb5(to_pb5(&dv)), dv);
        assert!(to_pb6(&dv).json.is_empty());
    }

    fn v6_attr_step(name: &str) -> tfplugin6::attribute_path::Step {
        tfplugin6::attribute_path::Step {
            selector: Some(tfplugin6::attribute_path::step::Selector::AttributeName(
                name.to_string(),
            )),
        }
    }

    fn v6_index_step(i: i64) -> tfplugin6::attribute_path::Step {
        tfplugin6::attribute_path::Step {
            selector: Some(tfplugin6::attribute_path::step::Selector::ElementKeyInt(i)),
        }
    }

    fn v6_key_step(k: &str) -> tfplugin6::attribute_path::Step {
        tfplugin6::attribute_path::Step {
            selector: Some(tfplugin6::attribute_path::step::Selector::ElementKeyString(
                k.to_string(),
            )),
        }
    }

    #[test]
    fn attribute_path_to_string_v6_single_attribute() {
        let path = tfplugin6::AttributePath {
            steps: vec![v6_attr_step("instance_types")],
        };
        assert_eq!(attribute_path_to_string_v6(&path), "instance_types");
    }

    #[test]
    fn attribute_path_to_string_v6_nested_key() {
        let path = tfplugin6::AttributePath {
            steps: vec![v6_attr_step("tags"), v6_key_step("Name")],
        };
        assert_eq!(attribute_path_to_string_v6(&path), "tags[Name]");
    }

    #[test]
    fn attribute_path_to_string_v6_indexed_then_attribute() {
        let path = tfplugin6::AttributePath {
            steps: vec![
                v6_attr_step("rules"),
                v6_index_step(2),
                v6_attr_step("port"),
            ],
        };
        assert_eq!(attribute_path_to_string_v6(&path), "rules[2].port");
    }

    fn v5_attr_step(name: &str) -> tfplugin5::attribute_path::Step {
        tfplugin5::attribute_path::Step {
            selector: Some(tfplugin5::attribute_path::step::Selector::AttributeName(
                name.to_string(),
            )),
        }
    }

    #[test]
    fn attribute_path_to_string_v5_matches_v6_shape() {
        let path = tfplugin5::AttributePath {
            steps: vec![v5_attr_step("ami")],
        };
        assert_eq!(attribute_path_to_string_v5(&path), "ami");
    }

    /// The `plan_resource_change`/`apply_resource_change` wire round-trip
    /// this crate exists to speak has one job for the requires-replace
    /// signal: never drop it. A `PlannedChange` with an empty vec must be
    /// distinguishable from one with paths in it — `requires_replace()`'s
    /// consumer (`magma-apply::engine::apply_one`) branches on exactly
    /// this emptiness check.
    #[test]
    fn planned_change_requires_replace_is_empty_iff_no_paths() {
        let no_replace = PlannedChange {
            state: DynamicValue {
                msgpack: vec![0xc0],
            },
            requires_replace: vec![],
        };
        let must_replace = PlannedChange {
            state: DynamicValue {
                msgpack: vec![0xc0],
            },
            requires_replace: vec!["instance_types".to_string()],
        };
        assert!(no_replace.requires_replace.is_empty());
        assert!(!must_replace.requires_replace.is_empty());
    }

    fn silent_conn(budget: Duration) -> (ProviderConn, tokio::io::DuplexStream) {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let channel = futures::executor::block_on(crate::h2_channel(
            hyper_util::rt::TokioIo::new(client_io),
            std::sync::Arc::new(tokio::sync::watch::channel(None).0),
        ))
        .expect("the h2 client handshake does not wait for the server");
        (
            ProviderConn::new(channel, PluginProtocol::V6)
                .with_budgets(RpcBudgets::uniform(budget)),
            server_io,
        )
    }

    #[tokio::test]
    async fn a_provider_that_never_answers_hits_a_typed_deadline() {
        let (mut conn, _silent) = silent_conn(Duration::from_millis(150));
        let state = DynamicValue {
            msgpack: vec![0xc0],
        };
        let started = std::time::Instant::now();
        let err = conn
            .read_resource("github_repository", &state)
            .await
            .expect_err("a silent provider must not hang the caller");
        assert!(started.elapsed() < Duration::from_secs(5));
        match &err {
            ProviderError::Deadline {
                rpc,
                subject,
                elapsed,
                budget,
            } => {
                assert_eq!(*rpc, "ReadResource");
                assert_eq!(subject, "github_repository");
                assert!(*elapsed >= Duration::from_millis(150));
                assert_eq!(*budget, Duration::from_millis(150));
            }
            other => panic!("expected a Deadline, got {other:?}"),
        }
        assert!(is_retryable(&err));
        assert!(err.to_string().contains("timed out"));
    }

    #[tokio::test]
    async fn the_next_attempt_proceeds_after_a_deadline_and_apply_is_never_retried() {
        let (mut conn, _silent) = silent_conn(Duration::from_millis(100));
        let state = DynamicValue {
            msgpack: vec![0xc0],
        };
        for _ in 0..2 {
            let e = conn.plan_resource_change("t", &state, &state, &state).await;
            assert!(matches!(
                e,
                Err(ProviderError::Deadline {
                    rpc: "PlanResourceChange",
                    ..
                })
            ));
        }
        let applied = conn
            .apply_resource_change("t", &state, &state, &state)
            .await
            .expect_err("silent");
        assert!(matches!(
            applied,
            ProviderError::Deadline {
                rpc: "ApplyResourceChange",
                ..
            }
        ));
        assert!(
            !is_retryable(&applied),
            "a re-issued create after an unknown outcome allocates a second resource"
        );
    }

    #[test]
    fn budgets_default_to_minutes_and_apply_is_the_longest() {
        let b = RpcBudgets::default();
        assert!(b.apply > b.plan && b.plan >= b.read);
        assert_eq!(b.budget(Rpc::Apply), b.apply);
        assert_eq!(
            RpcBudgets::uniform(Duration::from_secs(1)).budget(Rpc::Import),
            Duration::from_secs(1)
        );
    }
}

/// The gRPC/tfplugin implementation of the provider contract.
///
/// Pure delegation to the inherent methods above — this adds no
/// behaviour, it only makes the EXISTING transport one implementation of
/// a contract rather than the only thing an engine can hold.
///
/// ── ★ WHY EVERY BODY IS FULLY QUALIFIED ──────────────────────────────
/// `ProviderConn::get_schema(self)`, not `self.get_schema()`. Both
/// resolve to the inherent method — inherent wins over trait — so the
/// short form compiles and works today. But it is one refactor away from
/// disaster: delete or rename the inherent method and `self.get_schema()`
/// silently rebinds to the TRAIT method, which is this function, and the
/// result is unbounded recursion at runtime rather than an error at
/// compile time. The qualified form cannot rebind: if the inherent method
/// stops existing, this stops compiling.
#[async_trait::async_trait]
impl Provider for ProviderConn {
    fn stopper(&self) -> Option<std::sync::Arc<dyn ProviderStop>> {
        Some(std::sync::Arc::new(ConnStop(self.client.clone())))
    }

    async fn get_schema(&mut self) -> Result<ProviderSchema, ProviderError> {
        ProviderConn::get_schema(self).await
    }

    async fn configure(
        &mut self,
        config: &DynamicValue,
        terraform_version: &str,
    ) -> Result<(), ProviderError> {
        ProviderConn::configure(self, config, terraform_version).await
    }

    async fn plan_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        proposed_new_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<PlannedChange, ProviderError> {
        ProviderConn::plan_resource_change(self, type_name, prior_state, proposed_new_state, config)
            .await
    }

    async fn apply_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        planned_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<DynamicValue, ProviderError> {
        ProviderConn::apply_resource_change(self, type_name, prior_state, planned_state, config)
            .await
    }

    async fn read_resource(
        &mut self,
        type_name: &str,
        current_state: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        ProviderConn::read_resource(self, type_name, current_state).await
    }

    async fn read_data_source(
        &mut self,
        type_name: &str,
        config: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        ProviderConn::read_data_source(self, type_name, config).await
    }

    async fn import_resource_state(
        &mut self,
        type_name: &str,
        id: &str,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        ProviderConn::import_resource_state(self, type_name, id).await
    }

    async fn upgrade_resource_state(
        &mut self,
        type_name: &str,
        stored_version: i64,
        raw_json: &[u8],
    ) -> Result<DynamicValue, ProviderError> {
        ProviderConn::upgrade_resource_state(self, type_name, stored_version, raw_json).await
    }
}
