//! magma-plan — plan algorithm: `Config × State → Plan`.
//!
//! The load-bearing semantics layer. Walks config + state, emits typed
//! `ResourceChange`s. M0 ships a config-subset drift heuristic for
//! resources present in both config and state: any config-declared
//! attribute that differs from the stored state value is classified
//! `Action::Update` + `ChangeReason::AttributeDrift`; attributes present
//! only in state (computed-only fields — `id`, `arn`, timestamps, ...)
//! are never inspected, so they can never cause a false positive. Full
//! schema-aware diffing — the Update-vs-Replace distinction
//! (`requires_replace` per attribute) and provider-typed comparison in
//! place of raw `serde_json::Value` equality — still requires provider
//! schema access via `PlanResourceChange` and lands in M0.x once
//! magma-protocol's gRPC bindings are wired in here. The apply-side RPC
//! plumbing for `Action::Update` already exists (see
//! `magma-apply`'s engine catch-all apply arm).
//!
//! OpenTofu has documented plan-diff
//! quirks. Magma matches bug-for-bug for M0–M2 — each documented
//! quirk is a `magma_known_quirk!` proptest case so regressions surface
//! immediately.
//!
//! On top of the config-subset heuristic, `subset_matches` /
//! `attribute_matches` absorb six confirmed, schema-free
//! false-positive classes plus one narrowly-scoped fix, all found via
//! direct Postgres inspection of a live production example-eks
//! `InfrastructureTemplate`'s plan output (54 real AWS resources) after
//! the interpolation-resolution and nested-object-recursion fixes above
//! had already closed the dominant causes, leaving 27 false-positive-
//! heavy "update" flags:
//!
//! 1. JSON-encoded string attributes (`assume_role_policy`) compare by
//!    parsed value, not literal string — AWS re-serializes with
//!    reordered keys.
//! 2. Scalar-only array attributes (`subnet_ids`, `route_table_ids`)
//!    compare as multisets, not ordered sequences — AWS returns them
//!    reordered.
//! 3. A `max_items = 1` nested block encoded as `[{...}]` in tfstate vs
//!    a bare `{...}` in Pangea's rendered config (`access_config`,
//!    `access_scope`, `scaling_config`, `update_config`) is unwrapped
//!    and compared as the same value.
//! 4. NACL-rule `protocol` values are canonicalized (`"tcp"` ==
//!    `"6"`) before comparing — AWS returns numeric codes, config
//!    declares names.
//! 5. NACL-rule `from_port`/`to_port` treat `null` (AWS, on an
//!    allow-all `-1` rule) and `0` (Pangea's declared value for the
//!    same rule) as equal, scoped to allow-all rules only.
//! 6. `aws_eks_addon.resolve_conflicts_on_{create,update}` — apply-time
//!    directives with no readable counterpart in `DescribeAddon` — are
//!    never compared at all (a named write-only-attribute exemption
//!    list).
//!
//! Plus two narrowly-scoped fixes outside that class:
//!
//! - `aws_iam_openid_connect_provider.url` compares with a leading
//!   `https://`/`http://` scheme stripped from both sides — a
//!   config-resolved reference to an EKS cluster's OIDC issuer carries
//!   the scheme, AWS's `DescribeOpenIDConnectProvider` strips it.
//! - BUG 7: a genuinely readable, bidirectional attribute that a
//!   separate, sibling controller mutates directly against the live
//!   provider API — Terraform's own `lifecycle.ignore_changes`
//!   semantic, address-scoped (never resource-type-scoped, unlike BUG
//!   6) via `EXTERNALLY_MANAGED_ATTRIBUTES`. Confirmed case:
//!   `example-eks_controllers_ng`'s `scaling_config`, live-owned by
//!   `breathe-controller`'s `EksNodegroupProvedor`.
//!
//! See the `BUG 3`–`BUG 8` regression tests below for the exact
//! confirmed-real before/after shapes.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use magma_attest::hash_plan_inputs;
use magma_config::Config;
use magma_types::{
    Action, ChangeReason, Plan, PlanId, ProviderInstance, ResourceAddress, ResourceChange,
    ResourceKind, ResourceMeta, State,
};

mod compliance;
pub use compliance::{
    ComplianceBaseline, ComplianceViolation, check_cache_encryption,
    check_database_public_accessibility, check_security_group_compliance, run_compliance_checks,
};

// ── Errors ─────────────────────────────────────────────────────────

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("config error: {0}")]
    Config(#[from] magma_config::ConfigError),
    #[error("moved: {0}")]
    Moved(#[from] magma_types::MovedError),
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("compliance violation — refusing to plan:\n{}", .0.iter().map(|v| format!("  - {v}")).collect::<Vec<_>>().join("\n"))]
    Compliance(Vec<ComplianceViolation>),
    /// A state row records a provider instance that is not a well-formed
    /// reference. Refused rather than resolved to the default instance —
    /// see [`deleted_provider_instance`], where degrading to the default
    /// would issue this resource's DESTROY against the wrong account.
    #[error(
        "state row `{address}`: {source} — refusing to plan its deletion rather than \
         destroying it through the default provider instance, which is a different \
         account or region than the one holding it"
    )]
    MalformedStateProvider {
        address: String,
        #[source]
        source: magma_types::ProviderInstanceError,
    },
}

// ── Declared-resource graph ────────────────────────────────────────

/// The dependency DAG over a set of DECLARED resources — the typed
/// door's counterpart to the apply engine's change graph.
///
/// This is the join a front end would otherwise hand-roll: the edge
/// derivation lives in `magma_config` (it needs the `${…}` scanner) and
/// the DAG lives in `magma_graph`, and this crate is the one that
/// already has both. Hand-rolling it a third time is how the two apply
/// engines came to carry two copies of the same loop.
///
/// Both edge sources apply — declared `depends_on` and interpolation —
/// so a `(definfra …)` form that expresses ordering either way gets the
/// same graph the apply engine would build for the resulting plan.
///
/// Cycles are NOT detected here. Ask the returned graph:
/// `ResourceGraph::waves` returns `GraphError::CycleDetected`, and
/// `detect_cycle` answers directly. Refusing here would give a front end
/// a graph it cannot inspect to explain the cycle it just wrote.
#[must_use]
pub fn resource_graph(resources: &[magma_types::Resource]) -> magma_graph::ResourceGraph {
    let nodes: Vec<magma_types::DependencyNode<'_>> = resources
        .iter()
        .map(magma_types::Resource::dependency_node)
        .collect();

    let mut graph = magma_graph::ResourceGraph::new();
    for r in resources {
        graph.add(r.address.clone());
    }
    for edge in magma_config::dependency_edges(&nodes) {
        graph.depend(edge.dependent, edge.dependency);
    }
    graph
}

// ── Plan ──────────────────────────────────────────────────────────

/// Compute a typed `Plan` from `config` against `state` — the M0
/// structural diff plus a config-subset drift heuristic for
/// in-both resources (see module docs). Full schema-aware diffing
/// still needs the `PlanResourceChange` provider RPC integration.
/// Split a resource block's meta-arguments out of its attributes.
///
/// Thin adapter over `magma_config::split_resource_body`, kept here so the
/// three construction sites in `plan` read identically and none of them can
/// forget the split. `None` (no config body) carries empty meta.
///
/// The error is deliberately propagated, not swallowed: an UNIMPLEMENTED
/// meta-argument (`count`, `lifecycle`, …), or a `provider` naming an
/// aliased instance the workspace does not declare, must stop the plan
/// rather than be silently dropped into a resource that then applies
/// through the wrong provider — which is the failure this whole split
/// exists to end.
fn split_meta(
    config: &Config,
    addr: &ResourceAddress,
    body: Option<serde_json::Value>,
) -> Result<(ResourceMeta, Option<serde_json::Value>), PlanError> {
    let Some(body) = body else {
        return Ok((ResourceMeta::default(), None));
    };
    // `ResourceAddress`'s own `Display`, not a hand-rolled
    // `format!("{}.{}", type_id.0, name)` — that shape silently drops
    // `kind`, `module` and `key`, so a refusal on `data.aws_vpc.main`
    // would name `aws_vpc.main` and read as a managed resource. See the
    // `Display` impl's doc in magma-types for the incident that rule
    // comes from.
    let label = addr.to_string();
    let (meta, attrs) = magma_config::split_resource_body(&label, &body)?;
    // A declared ALIASED provider instance must be one this workspace
    // configures. `split_resource_body` sees one block and cannot know;
    // the config does. Gated here as well as in `Config::resources_typed`
    // because these are the two doors a declared provider takes to reach
    // a `ResourceChange`, and a gate on only one of them is a gate the
    // other walks around.
    config.check_provider_instance(&label, &meta)?;
    Ok((meta, Some(attrs)))
}

/// The provider instance a DELETE must be issued through — the one the
/// STATE ROW records, never the one the resource type implies.
///
/// **A delete's provider is a state fact, not a config fact.** This
/// branch built an empty [`ResourceMeta`] on the reasoning that "a
/// delete has no config block left to carry meta-arguments", which is
/// true of `depends_on` and false of `provider`: the resource is being
/// deleted precisely because its config block is gone, so the only
/// surviving record of which instance holds it is the row in state —
/// and since `db764fa` that row records the alias.
///
/// Leaving it empty was harmless only while every row magma wrote
/// carried `alias: None`. Once an aliased row can exist it is the
/// original wrong-account defect in the one action that cannot be
/// undone: `magma_apply::engine::provider_for_change` falls back to the
/// TYPE PREFIX when a change names no provider, so a resource living in
/// `aws.us_east_2` and removed from config had its `ApplyResourceChange`
/// destroy issued through the DEFAULT `aws` instance. Either it fails
/// against an account that never held the resource — and the row is
/// dropped as already-gone, orphaning live infrastructure nothing tracks
/// any more — or it succeeds against a different resource that happens
/// to answer to the same id.
///
/// Only an ALIASED row yields a value. An alias-free row still returns
/// `None` so the type-prefix fallback runs exactly as it always has:
/// every row written before aliases existed takes the identical path,
/// byte for byte.
///
/// A row whose recorded alias is not a well-formed instance reference
/// REFUSES the plan rather than degrading to `None`, because `None` here
/// means "the default instance" — the precise wrong answer this function
/// exists to stop. Such a row cannot come from magma or from tofu (an
/// alias is an HCL identifier and cannot contain a `.`); it means the
/// state was corrupted or hand-edited, and a destroy is the last action
/// that should guess.
fn deleted_provider_instance(
    state: &State,
    addr: &ResourceAddress,
) -> Result<Option<ProviderInstance>, PlanError> {
    let Some(row) = state.resources.iter().find(|r| r.address == *addr) else {
        return Ok(None);
    };
    let Some(alias) = row.provider.alias.as_deref() else {
        return Ok(None);
    };
    ProviderInstance::aliased(&row.provider.name, alias)
        .map(Some)
        .map_err(|source| PlanError::MalformedStateProvider {
            address: addr.to_string(),
            source,
        })
}

pub fn plan_id(changes: &[ResourceChange], state: &State) -> Result<PlanId, PlanError> {
    let canonical = serde_json::to_vec(&PlanInputs {
        changes,
        state_serial: state.serial,
        state_lineage: state.lineage,
    })?;
    Ok(hash_plan_inputs(&canonical))
}

pub fn plan(config: &Config, state: &State) -> Result<Plan, PlanError> {
    plan_with_reads(config, state, &HashMap::new())
}

pub fn plan_with_reads(
    config: &Config,
    state: &State,
    reads: &HashMap<ResourceAddress, serde_json::Value>,
) -> Result<Plan, PlanError> {
    // Compliance gate — default-on, unbypassable (every architecture's
    // Ruby DSL choice converges here). Refuse to compute a plan at all
    // if the config violates the configured baseline (world-open
    // security-group ingress; at High, also public databases and
    // unencrypted caches). See compliance.rs.
    let baseline = ComplianceBaseline::from_env();
    let violations = run_compliance_checks(config, baseline);
    if !violations.is_empty() {
        return Err(PlanError::Compliance(violations));
    }

    let moves = config.moves()?;
    let moved_state;
    let state = if moves.is_empty() {
        state
    } else {
        let mut s = state.clone();
        s.apply_moved(&moves)?;
        moved_state = s;
        &moved_state
    };

    let config_addrs: HashSet<ResourceAddress> = config.resource_addresses().collect();
    let state_addrs: HashSet<ResourceAddress> =
        state.resources.iter().map(|r| r.address.clone()).collect();

    let mut changes: Vec<ResourceChange> = Vec::new();

    // Create: in config, not in state.
    //
    // A DATA SOURCE IS NEVER CREATED. `config.resource_addresses()` yields
    // managed resources and data sources into one address set, so a `data`
    // block with no state row is structurally identical here to a brand-new
    // managed resource — and until 2026-07-31 both came out as
    // `Action::Create`. `Action::Read` was declared in `magma_types::Action`
    // and constructed NOWHERE in this crate; the downstream mapping that
    // folds it away (`magma-converge::terraform`, `Read => NoOp`) was dead
    // code waiting for a producer.
    //
    // That is not cosmetic. Apply is kind-driven, so it did the right thing
    // regardless — but the PLAN is what the approval gate reads:
    // `magma_drift::classify` saw a Create, demanded approval, and counted the
    // read into `+N`. Measured on example-eks-cache-nlb-sg, whose rendered
    // tf.json holds exactly 3 `resource` entries and 1 `data` entry: the CR
    // reported `planSummary: +4 ~0 -0` with
    // `action: create / address: aws_security_group.vpn-hub_concentrator` — a
    // security group that workspace does not declare. An operator reading that
    // should refuse to approve, and did. The inverse is worse: once "some of
    // those creates are really data sources" becomes folklore, a genuine
    // unexpected create gets waved through.
    for addr in config_addrs.difference(&state_addrs) {
        let raw_after = lookup_config_value(config, addr);
        // Split meta-arguments OUT of the block before anything downstream
        // sees the attributes. A meta-argument left in `after` is handed to
        // the cty encoder (which silently drops unknown keys — so
        // `provider = "aws.x"` evaporated and the resource applied through
        // the DEFAULT provider) and counted as a declared attribute for
        // drift, which no provider ever returns — so the resource re-planned
        // as Update on EVERY cycle, forever.
        let (meta, after) = split_meta(config, addr, raw_after)?;
        let (action, reasons) = match addr.kind {
            ResourceKind::Data => (Action::Read, vec![ChangeReason::NewResource]),
            _ => (Action::Create, vec![ChangeReason::NewResource]),
        };
        changes.push(ResourceChange {
            address: addr.clone(),
            action,
            before: None,
            after,
            reasons,
            meta,
        });
    }

    // Delete: in state, not in config.
    for addr in state_addrs.difference(&config_addrs) {
        let before = lookup_state_value(state, addr);
        changes.push(ResourceChange {
            address: addr.clone(),
            action: Action::Delete,
            before,
            after: None,
            reasons: vec![ChangeReason::DeletedResource],
            // A delete has no config block left, so there is no
            // `depends_on` to carry — but the provider instance is NOT a
            // config fact here, it is a STATE fact, and the state row has
            // it. See `deleted_provider_instance`.
            meta: ResourceMeta {
                provider: deleted_provider_instance(state, addr)?,
                depends_on: vec![],
                // Nothing to ignore: `ignore_changes` scopes an attribute
                // COMPARISON, and a delete compares nothing. Listed
                // explicitly rather than `..Default::default()` so a new
                // meta-argument has to be considered for the delete path
                // instead of defaulting into it unread — which is exactly
                // how `provider` came to be empty here in the first place.
                ignore_changes: vec![],
            },
        });
    }

    // Resolution map (`{type → {name → attributes}}`, `data` nested one
    // level deeper) built from the full state — the plan-time counterpart
    // of `magma-apply::engine`'s apply-time `state_map`. Needed below to
    // resolve `${type.name.attr}` cross-resource references BEFORE
    // diffing a resource's declared config against its stored state: a
    // rendered config carries those references LITERALLY (Pangea emits
    // `vpc_id = "${aws_vpc.main.id}"` verbatim; real Terraform resolves
    // it against already-applied state before diffing) — comparing the
    // literal string to the concrete value already in state made every
    // resource with a cross-reference unconditionally report drift.
    let mut state_map = config.resolution_map(state)?;
    for (address, answer) in reads {
        magma_config::insert_into_resolution_map(&mut state_map, address, answer);
    }

    // Update: in both. Compare only the CONFIG-DECLARED attribute set.
    // `before` (state) is the full provider-schema-shaped attribute set,
    // including every computed field (id, arn, timestamps, ...); `after`
    // (config) is the raw user-declared JSON with no computed fields. A
    // whole-object `before != after` comparison would therefore be true
    // for essentially every real resource on every cycle — a structural
    // false positive, not an edge case. Scoping the comparison to
    // `after`'s keys makes that false positive impossible: a
    // computed-only key present solely in `before` is never inspected.
    for addr in config_addrs.intersection(&state_addrs) {
        let before = lookup_state_value(state, addr);
        // Same split as the create loop: a meta-argument must never reach the
        // attribute comparison, or the resource drifts against a key no
        // provider returns and re-plans as Update forever.
        let (meta, after) = split_meta(config, addr, lookup_config_value(config, addr))?;
        // Resolve interpolations in a THROWAWAY copy used ONLY for the
        // drift comparison below — the `after` stored on the emitted
        // `ResourceChange` stays raw/unresolved. `magma-apply::engine`'s
        // dependency-graph builder (`collect_refs`/`ref_target`) scans a
        // real change's `after` for literal `${type.name.attr}` strings
        // to compute apply order; resolving it here would erase those
        // edges and silently break apply ordering for every resource
        // this plan still classifies as a genuine change.
        //
        // A reference that fails to resolve (e.g. it targets a resource
        // this same plan only just created, so it has no prior state to
        // resolve against) falls back to the raw, unresolved value — the
        // pre-existing, safe-by-erring-toward-drift behavior. It never
        // silently degrades to NoOp on a resolution failure.
        let after_resolved = after
            .as_ref()
            .map(|v| magma_config::resolve_config(v, &state_map).unwrap_or_else(|_| v.clone()));
        let drifted = declared_attributes_drifted(
            &addr.type_id.0,
            &addr.name,
            &before,
            &after_resolved,
            &meta.ignore_changes,
        );
        // Same rule as the Create arm: a data source is never UPDATED either.
        // A `data` block whose filter changed needs re-reading, not mutating —
        // and apply already treats it that way (`partition_changes` routes by
        // `kind`, never by action). Emitting `Update` only ever inflated the
        // `~N` column of a summary a human approves against.
        //
        // The Delete arm above is deliberately NOT given this treatment: apply
        // relies on a data source removed from config arriving as
        // `Delete`/`Forget` so the `datas` loop FORGETS it rather than
        // re-reading it against config that no longer exists (see REACTION C in
        // `magma-apply::engine::run_plan_with_providers` — re-reading an orphan
        // is the documented crash trigger). Data reads are Read; data ORPHANS
        // stay Delete.
        let (action, reasons) = match (addr.kind, drifted) {
            // A data source ALREADY IN STATE and unchanged stays NoOp — it must
            // NOT be re-read at apply.
            //
            // This arm said `Read` unconditionally for one commit (2026-08-01)
            // and that was a REGRESSION, caught live on
            // example-eks-vpn-concentrator. `Read` bypasses the apply loop's
            // deliberate carry-forward fast path, whose comment predicts the
            // exact failure in advance: "the plan's `after` for a NoOp data
            // source is null, so a re-read would hand the provider a
            // null/empty config". Measured consequences, all from that one
            // word:
            //     reading SSM Parameter (): …      <- empty name
            //     multiple EC2 VPCs matched        <- empty filter matched all
            //     multiple EC2 Subnets matched
            // and, on a provider that nil-derefs instead of erroring, the
            // documented cloudflare SIGSEGV that once needed a manual Postgres
            // purge to recover.
            //
            // The original defect this whole change set fixes is narrower than
            // it first looked: a NEW data source (the `difference` loop above)
            // was labelled `Create`, inflating +N and making a READ of an
            // existing VPC read as "creating a VPC". That is fixed there, where
            // there is genuinely a first read to perform. Here there is not —
            // the value is already in `before`.
            (ResourceKind::Data, false) => (Action::NoOp, vec![]),
            // Config genuinely changed, so the cached read is stale and must be
            // re-taken. `Read` rather than the `Update` this used to emit: an
            // `Update` on a data source is meaningless (nothing is mutated),
            // and the apply loop routes on the action.
            (ResourceKind::Data, true) => (Action::Read, vec![ChangeReason::AttributeDrift]),
            (_, true) => (Action::Update, vec![ChangeReason::AttributeDrift]),
            (_, false) => (Action::NoOp, vec![]),
        };
        changes.push(ResourceChange {
            address: addr.clone(),
            action,
            before,
            after,
            reasons,
            meta,
        });
    }

    // Deterministic order — proptest needs stable plan output.
    changes.sort_by_key(|c| {
        (
            c.address.type_id.0.clone(),
            c.address.name.clone(),
            format!("{:?}", c.address.key),
        )
    });

    Ok(Plan {
        id: plan_id(&changes, state)?,
        created_at: Utc::now(),
        config_root: std::path::PathBuf::new(),
        variables: Default::default(),
        resource_changes: changes,
        output_changes: Vec::new(),
        // `plan` diffs config against whatever `state` it was handed and
        // never talks to a provider itself, so the honest trust record is
        // "nothing was observed". A caller that DID refresh first stamps
        // the real one — `magma_apply::engine::refresh_then_plan` is the
        // one place that does, and `Plan::with_observation` is the seam
        // for any other caller that runs its own refresh.
        observation: magma_types::Observation::unrefreshed(),
        probe_refusals: Vec::new(),
    })
}

/// The config block for `addr` — from `data:` for a data source, `resource:`
/// for a managed one.
///
/// THE KIND SPLIT IS LOAD-BEARING. This used to read `config.resources`
/// unconditionally, so every `ResourceKind::Data` address resolved to `None`
/// and its `ResourceChange.after` was null. A data source whose config never
/// reaches the plan is then READ WITH AN EMPTY CONFIG, and an empty filter
/// does not error — it MATCHES EVERYTHING:
///
/// ```text
/// multiple EC2 VPCs matched; use additional constraints ...
/// multiple EC2 Subnets matched ...
/// reading SSM Parameter (): ...                    <- empty name
/// ```
///
/// Measured 2026-08-01 on example-eks-vpn-concentrator, whose
/// `data.aws_vpc.example_eks` is `{"id": "vpc-0123456789abcdef0"}` — a fully
/// constrained, exact id that never reached the provider. The failure reads
/// like an under-constrained filter in the CONFIG, which is what makes it
/// expensive: the evidence points away from the defect.
///
/// It predates the Read/NoOp work and was merely hidden by it — while data
/// sources planned as `Create`/`NoOp` they were rarely re-read, so the null
/// `after` mostly went unnoticed.
fn lookup_config_value(config: &Config, addr: &ResourceAddress) -> Option<serde_json::Value> {
    // One home for the kind→table mapping, in the crate that owns the
    // container. This was a private copy here and a second one in
    // magma-config's typed door — two chances to disagree about where a
    // data source lives.
    config.resource_body(addr)
}

/// Look up the diffable attribute value for `addr`.
///
/// `magma-config::Config::resource_addresses()` never expands
/// `count`/`for_each` (neither Pangea nor magma's JSON config reader
/// supports either today), so every
/// config-declared address is inherently singular: at most one
/// `StateInstance` is ever the "right" one to diff against. A real,
/// pre-existing state file adopted from tofu/terraform CAN carry
/// multiple instances under one address (a resource originally
/// created with `count`/`for_each`); taking `.first()` unconditionally
/// would silently drop drift in every instance but the first — the
/// exact silent-corruption class this function must not produce.
/// Until config-side `count`/`for_each` expansion lands, magma still
/// diffs only the first instance (there is no config-side target for
/// the others to diff against), but a multi-instance match is surfaced
/// loudly via `tracing::warn!` instead of silently swallowed.
fn lookup_state_value(state: &State, addr: &ResourceAddress) -> Option<serde_json::Value> {
    let resource = state.resources.iter().find(|r| r.address == *addr)?;
    if resource.instances.len() > 1 {
        tracing::warn!(
            address = %format!("{}.{}", addr.type_id.0, addr.name),
            instance_count = resource.instances.len(),
            "state resource has multiple instances (count/for_each) but magma-config \
             does not expand count/for_each; diffing only the first instance — drift \
             in the remaining instances is not detected",
        );
    }
    resource.instances.first().map(|i| i.attributes.clone())
}

/// Config-subset drift comparison: `true` iff some attribute `after`
/// (config) actually declares differs from the matching attribute in
/// `before` (state). Keys present only in `before` — computed-only
/// fields the provider populates (`id`, `arn`, timestamps, ...) — are
/// never inspected, so they can never trigger a false positive.
///
/// The per-key comparison recurses into nested JSON objects with the
/// SAME subset semantics (`subset_matches`, below): a nested attribute
/// (`tags`, `vpc_config`, `scaling_config`, ...) is only drifted if a key
/// the config actually declares differs — extra keys a provider injects
/// into a nested map (e.g. AWS's auto-added `kubernetes.io/cluster/<name>`
/// tag alongside a config-declared `tags = { Name = "x" }`) are not
/// drift, matching real Terraform's own attribute-diff semantics (state
/// carrying MORE nested keys than config declares is never itself
/// treated as a change).
///
/// `resource_type` (`addr.type_id.0`, e.g. `"aws_network_acl_rule"`)
/// threads down to `attribute_matches` for the small set of comparisons
/// that need to know WHICH field or WHICH resource they're looking at
/// (protocol-name normalization, allow-all port nulling, the
/// write-only-attribute exemption list, the OIDC-provider URL-scheme
/// normalization) — none of which are expressible as a pure
/// `Value × Value → bool` heuristic. Confirmed live against a
/// production example-eks `InfrastructureTemplate`'s plan output (see
/// the BUG 3–8 regression tests below): six schema-free false-positive
/// classes plus one narrowly-scoped OIDC fix, none of which need the
/// bigger provider-schema (`PlanResourceChange`) M0.x work.
/// `ignored` is the resource's own `lifecycle.ignore_changes` list. It is
/// the AUTHOR-DECLARED form of the same exemption
/// `is_externally_managed_attribute` hardcodes: that function is a
/// hand-maintained table of address+attribute pairs magma happens to know
/// are written by a sibling controller, whereas this arrives from the
/// workspace itself and needs no magma-side edit to cover a new resource.
/// Both are consulted; the declared list is not a replacement for the table
/// (removing it would regress every workspace relying on it), it is the
/// general case the table was approximating.
fn declared_attributes_drifted(
    resource_type: &str,
    resource_name: &str,
    before: &Option<serde_json::Value>,
    after: &Option<serde_json::Value>,
    ignored: &[String],
) -> bool {
    let Some(after_val) = after else {
        // Nothing declared in config — nothing to compare.
        return false;
    };
    let Some(after_obj) = after_val.as_object() else {
        // Config value isn't a JSON object (unexpected shape for a
        // resource attribute map) — fall back to a whole-value
        // comparison rather than silently treating it as never-drifted.
        return before.as_ref() != Some(after_val);
    };
    match before.as_ref().and_then(|v| v.as_object()) {
        Some(before_obj) => after_obj.iter().any(|(k, after_v)| {
            // BUG 6: write-only / never-refreshable attributes (e.g.
            // `aws_eks_addon.resolve_conflicts_on_{create,update}`) have
            // no readable counterpart in the provider's Describe/Read
            // API — state is permanently unable to match config for
            // these keys, by design, so they never contribute to drift.
            if is_write_only_attribute(resource_type, k) {
                return false;
            }
            // BUG 7: an attribute that IS genuinely readable but is
            // authoritatively mutated by a separate, sibling controller
            // directly against the live API (bypassing Terraform/magma
            // state entirely) — Terraform's own `lifecycle.ignore_changes`
            // semantic. Unlike BUG 6 this is address-scoped, not
            // type-scoped: exempting it fleet-wide would silently hide
            // real drift on every OTHER resource of the same type that
            // ISN'T managed by that sibling controller.
            if is_externally_managed_attribute(resource_type, resource_name, k) {
                return false;
            }
            // The author's own `lifecycle { ignore_changes = [...] }`.
            if ignored.iter().any(|i| i == k) {
                return false;
            }
            !before_obj.get(k).is_some_and(|before_v| {
                attribute_matches(resource_type, k, before_v, after_v, before_obj, after_obj)
            })
        }),
        // State has no recorded instance attributes at all (or they
        // aren't an object) but config declares some — every declared
        // key is effectively new (still respecting the write-only and
        // externally-managed exemptions, for consistency with the
        // populated-state branch above).
        None => after_obj.keys().any(|k| {
            !is_write_only_attribute(resource_type, k)
                && !is_externally_managed_attribute(resource_type, resource_name, k)
                && !ignored.iter().any(|i| i == k)
        }),
    }
}

/// Field-name- and resource-type-aware dispatch sitting in front of the
/// generic `subset_matches`. Most attributes fall straight through to
/// `subset_matches`; a handful of confirmed AWS provider read/write
/// asymmetries need to know the specific field (and, for the OIDC case,
/// the specific resource type) they're comparing:
///
/// - `protocol` on any resource — AWS returns numeric protocol codes
///   (`"6"`), config declares names (`"tcp"`) — BUG 4.
/// - `from_port` / `to_port` on a rule whose `protocol` (either side)
///   is allow-all (`-1`) — AWS returns `null`, config declares `0` —
///   BUG 5. Scoped to allow-all only: a genuine port difference on a
///   normal rule still compares by equality.
/// - `aws_budgets_budget.limit_amount` — config declares `"100"`, AWS
///   returns `"100.0"`; compared as decimal numbers.
/// - `aws_iam_openid_connect_provider.url` — a config-resolved
///   reference to an EKS cluster's OIDC issuer carries the `https://`
///   scheme; AWS's `DescribeOpenIDConnectProvider` strips it on read.
fn attribute_matches(
    resource_type: &str,
    field_name: &str,
    before_v: &serde_json::Value,
    after_v: &serde_json::Value,
    before_obj: &serde_json::Map<String, serde_json::Value>,
    after_obj: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    if field_name == "protocol" {
        return protocol_values_match(before_v, after_v);
    }
    if (field_name == "from_port" || field_name == "to_port")
        && (is_allow_all_protocol(before_obj) || is_allow_all_protocol(after_obj))
    {
        return port_matches(before_v, after_v);
    }
    if resource_type == "aws_iam_openid_connect_provider" && field_name == "url" {
        return url_scheme_normalized_matches(before_v, after_v);
    }
    if resource_type == "aws_budgets_budget" && field_name == "limit_amount" {
        return decimal_string_matches(before_v, after_v);
    }
    if resource_type == "aws_ecs_task_definition" && field_name == "container_definitions" {
        return container_definitions_match(before_v, after_v);
    }
    subset_matches(before_v, after_v)
}

fn container_definitions_match(before_v: &serde_json::Value, after_v: &serde_json::Value) -> bool {
    let parsed = |v: &serde_json::Value| -> Option<Vec<serde_json::Value>> {
        let list = match v {
            serde_json::Value::String(s) => serde_json::from_str(s).ok()?,
            other => other.clone(),
        };
        list.as_array().cloned()
    };
    let (Some(before), Some(after)) = (parsed(before_v), parsed(after_v)) else {
        return before_v == after_v;
    };
    before.len() == after.len()
        && after.iter().all(|a| {
            before
                .iter()
                .any(|b| a.get("name") == b.get("name") && container_matches(b, a))
        })
}

fn container_matches(before_v: &serde_json::Value, after_v: &serde_json::Value) -> bool {
    let (Some(before), Some(after)) = (before_v.as_object(), after_v.as_object()) else {
        return before_v == after_v;
    };
    let ordered = |k: &str| k == "command" || k == "entryPoint";
    after.iter().all(|(k, a)| match before.get(k) {
        None => is_empty_value(a),
        Some(b) if ordered(k) => a == b,
        Some(b) if k == "healthCheck" => {
            a.get("command") == b.get("command") && subset_matches(b, a)
        }
        Some(b) => (is_empty_value(a) && is_empty_value(b)) || subset_matches(b, a),
    }) && before
        .iter()
        .all(|(k, b)| after.contains_key(k) || is_empty_value(b))
}

fn is_empty_value(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => true,
        serde_json::Value::Bool(b) => !b,
        serde_json::Value::Number(n) => n.as_f64() == Some(0.0),
        serde_json::Value::String(s) => s.is_empty(),
        serde_json::Value::Array(a) => a.is_empty(),
        serde_json::Value::Object(o) => o.is_empty(),
    }
}

/// `true` iff `after_v` (a config-declared value) subset-matches
/// `before_v` (the corresponding stored-state value). JSON objects
/// recurse with the same subset semantics used at the top level of
/// `declared_attributes_drifted` — every key `after_v` declares must be
/// present in `before_v` with a (recursively) subset-matching value; a
/// key present ONLY in `before_v`, at any nesting depth, is never drift.
///
/// Three schema-free structural/semantic relaxations apply before
/// falling back to whole-value equality (each confirmed against a real
/// example-eks plan false positive):
///
/// - **BUG 3** — a single-element array wrapping an object on one side
///   and a bare object on the other (`aws_eks_cluster.access_config`,
///   `aws_eks_node_group.scaling_config`/`update_config`) are the SAME
///   `max_items = 1` nested block; tfstate's array wrapper is unwrapped
///   before comparing, recursively, so a nested block's OWN nested
///   blocks get the same treatment.
/// - **BUG 2** — an array whose elements are all JSON scalars (never an
///   array of nested-block objects, which can carry real positional
///   meaning) compares as a multiset, not an ordered sequence
///   (`aws_network_acl.subnet_ids`, `aws_vpc_endpoint.route_table_ids`).
/// - **BUG 1** — a JSON-encoded string attribute (`assume_role_policy`)
///   compares by its PARSED value, not the literal string, so AWS
///   re-serializing the same policy with reordered keys doesn't drift.
///
/// - **Nested-block lists** — two equal-length arrays of objects match
///   when each config block subset-matches a distinct state block,
///   first by position, else by a one-to-one assignment. AWS returns
///   set-typed blocks (`aws_network_acl.ingress`, `aws_route_table.route`,
///   `aws_budgets_budget.notification`) in its own order and fills every
///   optional field, so whole-value equality re-planned those resources
///   as Update on every cycle (kensa-pentest on plo, 2026-11-12). A block
///   added, removed or changed still drifts; a pure reorder of an
///   order-sensitive block list does not, the same trade BUG 2 makes
///   for scalars.
///
/// Non-JSON strings still compare by whole-value equality.
fn subset_matches(before_v: &serde_json::Value, after_v: &serde_json::Value) -> bool {
    // BUG 3: max_items=1 nested-block shape mismatch — normalize
    // BEFORE the main dispatch so the unwrapped values still get the
    // full recursive treatment (a nested block's own nested blocks may
    // carry the same array-vs-object mismatch).
    if let Some(unwrapped_before) = unwrap_single_object_array(before_v) {
        if after_v.is_object() {
            return subset_matches(unwrapped_before, after_v);
        }
    }
    if let Some(unwrapped_after) = unwrap_single_object_array(after_v) {
        if before_v.is_object() {
            return subset_matches(before_v, unwrapped_after);
        }
    }

    match (before_v, after_v) {
        (serde_json::Value::Object(before_obj), serde_json::Value::Object(after_obj)) => after_obj
            .iter()
            .all(|(k, av)| before_obj.get(k).is_some_and(|bv| subset_matches(bv, av))),

        // BUG 2: scalar-only arrays compare as multisets.
        (serde_json::Value::Array(before_arr), serde_json::Value::Array(after_arr))
            if before_arr.iter().all(is_json_scalar) && after_arr.iter().all(is_json_scalar) =>
        {
            scalar_multiset_matches(before_arr, after_arr)
        }

        (serde_json::Value::Array(before_arr), serde_json::Value::Array(after_arr))
            if before_arr.len() == after_arr.len()
                && before_arr.iter().all(serde_json::Value::is_object)
                && after_arr.iter().all(serde_json::Value::is_object) =>
        {
            block_list_matches(before_arr, after_arr)
        }

        // BUG 1: JSON-encoded string attributes compare by parsed
        // value. A parse failure on either side (not JSON to begin
        // with — a genuine plain-string attribute) falls back to the
        // existing literal comparison below.
        (serde_json::Value::String(before_s), serde_json::Value::String(after_s)) => {
            match (
                serde_json::from_str::<serde_json::Value>(before_s),
                serde_json::from_str::<serde_json::Value>(after_s),
            ) {
                (Ok(before_parsed), Ok(after_parsed)) => before_parsed == after_parsed,
                _ => before_v == after_v,
            }
        }

        _ => before_v == after_v,
    }
}

fn block_list_matches(before_arr: &[serde_json::Value], after_arr: &[serde_json::Value]) -> bool {
    if before_arr
        .iter()
        .zip(after_arr)
        .all(|(b, a)| subset_matches(b, a))
    {
        return true;
    }
    let fits: Vec<Vec<usize>> = after_arr
        .iter()
        .map(|a| {
            before_arr
                .iter()
                .enumerate()
                .filter(|(_, b)| subset_matches(b, a))
                .map(|(i, _)| i)
                .collect()
        })
        .collect();
    let mut owner: Vec<Option<usize>> = vec![None; before_arr.len()];
    (0..after_arr.len()).all(|ai| {
        let mut seen = vec![false; before_arr.len()];
        claim_block(ai, &fits, &mut owner, &mut seen)
    })
}

fn claim_block(
    ai: usize,
    fits: &[Vec<usize>],
    owner: &mut [Option<usize>],
    seen: &mut [bool],
) -> bool {
    for &bi in &fits[ai] {
        if seen[bi] {
            continue;
        }
        seen[bi] = true;
        if owner[bi].is_none_or(|other| claim_block(other, fits, owner, seen)) {
            owner[bi] = Some(ai);
            return true;
        }
    }
    false
}

fn decimal_string_matches(before_v: &serde_json::Value, after_v: &serde_json::Value) -> bool {
    let parse = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        serde_json::Value::Number(n) => n.as_f64(),
        _ => None,
    };
    match (parse(before_v), parse(after_v)) {
        (Some(b), Some(a)) => b == a,
        _ => before_v == after_v,
    }
}

/// If `v` is a single-element JSON array whose sole element is an
/// object, return that object; otherwise `None`. tfstate encodes
/// Terraform `max_items = 1` nested blocks as `[{...}]`; Pangea's
/// rendered config JSON emits the equivalent block as a bare `{...}`
/// with no wrapping array — the two are the SAME semantic value, just
/// two different provider-vs-renderer serializations of one block.
fn unwrap_single_object_array(v: &serde_json::Value) -> Option<&serde_json::Value> {
    match v {
        serde_json::Value::Array(items) if items.len() == 1 && items[0].is_object() => {
            Some(&items[0])
        }
        _ => None,
    }
}

/// `true` iff `v` is never itself a container that can carry
/// per-position semantic meaning beyond "a set of values" — i.e. every
/// scalar (`String`/`Number`/`Bool`/`Null`), but never `Object` or
/// `Array`. Used to scope the BUG 2 multiset relief to lists that are,
/// in practice, sets: a list of nested-block objects (which CAN encode
/// real positional meaning) is deliberately excluded and keeps the
/// original ordered-equality behavior.
fn is_json_scalar(v: &serde_json::Value) -> bool {
    !matches!(
        v,
        serde_json::Value::Object(_) | serde_json::Value::Array(_)
    )
}

/// Compare two arrays of JSON scalars as multisets rather than ordered
/// sequences. AWS's `Describe*` APIs frequently return list-typed
/// attributes in a different order than the order a config declares
/// them in (`aws_network_acl.subnet_ids`, `aws_vpc_endpoint.route_table_ids`
/// — confirmed live, same elements, different order). Terraform's own
/// `TypeSet` vs `TypeList` split means SOME lists are genuinely
/// order-sensitive, but restricting this relief to scalar-only arrays
/// (see `is_json_scalar`) keeps the false-negative risk to "silently
/// swallows reordering-as-drift" — it can never silently swallow a
/// genuine element addition/removal/value-change, since the multiset
/// comparison still requires identical element multisets (duplicate
/// counts included, via a full sorted-string comparison).
fn scalar_multiset_matches(
    before_arr: &[serde_json::Value],
    after_arr: &[serde_json::Value],
) -> bool {
    let mut before_sorted: Vec<String> = before_arr.iter().map(canonical_scalar_key).collect();
    let mut after_sorted: Vec<String> = after_arr.iter().map(canonical_scalar_key).collect();
    before_sorted.sort();
    after_sorted.sort();
    before_sorted == after_sorted
}

/// Deterministic sort/equality key for a JSON scalar. `serde_json`
/// serializes a given scalar identically every time, so this stands in
/// for `Ord` (which `serde_json::Value` doesn't implement — `Number`
/// can't total-order `f64`/`NaN`).
fn canonical_scalar_key(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// Canonicalize an AWS NACL-rule `protocol` value to its numeric IP
/// protocol-number string. AWS's `DescribeNetworkAcls` always returns
/// the numeric string (`"6"`, `"17"`, `"-1"`); Pangea's rendered config
/// declares the human name (`"tcp"`, `"udp"`, `"all"`). `None` if `v`
/// isn't a string (e.g. `null` — the caller falls back to whole-value
/// equality in that case). Table is intentionally the confirmed set
/// only — extend with evidence, never a guess.
fn canonicalize_protocol_value(v: &serde_json::Value) -> Option<String> {
    let s = v.as_str()?;
    Some(match s.to_ascii_lowercase().as_str() {
        "tcp" => "6".to_string(),
        "udp" => "17".to_string(),
        "icmp" => "1".to_string(),
        "all" => "-1".to_string(),
        "-1" => "-1".to_string(),
        _ => s.to_string(),
    })
}

/// BUG 4: compare two `protocol` values after canonicalizing both to
/// the numeric-code form (`"tcp"` == `"6"`). Falls back to whole-value
/// equality when either side doesn't canonicalize (non-string / an
/// already-numeric code not in the table) — a genuinely different
/// protocol (`"tcp"` vs `"udp"`) still canonicalizes to different codes
/// and correctly reports drift.
fn protocol_values_match(before_v: &serde_json::Value, after_v: &serde_json::Value) -> bool {
    match (
        canonicalize_protocol_value(before_v),
        canonicalize_protocol_value(after_v),
    ) {
        (Some(b), Some(a)) => b == a,
        _ => before_v == after_v,
    }
}

/// `true` iff the resource's `protocol` attribute — checked in `obj`,
/// which the caller invokes for BOTH `before_obj` and `after_obj` since
/// state and config are being compared mid-transition — canonicalizes
/// to `"-1"` (all protocols/ports).
fn is_allow_all_protocol(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    obj.get("protocol")
        .and_then(canonicalize_protocol_value)
        .as_deref()
        == Some("-1")
}

/// `true` iff `v` is JSON `null` or the numeric zero.
fn is_null_or_zero(v: &serde_json::Value) -> bool {
    v.is_null() || v.as_i64() == Some(0) || v.as_f64() == Some(0.0)
}

/// BUG 5: AWS returns `null` for `from_port`/`to_port` when `protocol`
/// is `-1` (all protocols/ports); Pangea's rendered config declares `0`
/// for the same allow-all rule. The caller only invokes this once it
/// has confirmed the rule IS allow-all — `null` and `0` compare equal
/// in that case, but any other genuine difference (e.g. `0` vs `100`)
/// still falls through to whole-value equality and correctly reports
/// drift.
fn port_matches(before_v: &serde_json::Value, after_v: &serde_json::Value) -> bool {
    (is_null_or_zero(before_v) && is_null_or_zero(after_v)) || before_v == after_v
}

/// Apply-time-only Terraform AWS-provider directives with no
/// corresponding readable field in the provider's own `Describe`/`Read`
/// API — state is permanently unable to reflect a config-declared value
/// for these, by design, so they must never be compared for drift.
/// Confirmed cases only; extend with evidence, never a guess.
const WRITE_ONLY_ATTRIBUTES: &[(&str, &str)] = &[
    ("aws_eks_addon", "resolve_conflicts_on_create"),
    ("aws_eks_addon", "resolve_conflicts_on_update"),
];

fn is_write_only_attribute(resource_type: &str, attribute: &str) -> bool {
    WRITE_ONLY_ATTRIBUTES
        .iter()
        .any(|(rt, attr)| *rt == resource_type && *attr == attribute)
}

/// Terraform's `lifecycle.ignore_changes` semantic: a genuinely
/// readable, bidirectional attribute that a separate, sibling
/// controller mutates directly against the live provider API — not via
/// Terraform/magma at all — so config and state legitimately, durably
/// disagree on it without either side being wrong. Distinct from
/// `WRITE_ONLY_ATTRIBUTES` (which is never readable, by provider
/// design) and deliberately scoped to `(resource_type, resource_name,
/// attribute)`, never resource-type-only — exempting an attribute
/// fleet-wide would silently hide real drift on every other resource of
/// the same type that ISN'T under that sibling controller's ownership.
///
/// Confirmed case: `example-eks_controllers_ng`'s `scaling_config` is
/// live-mutated by `breathe-controller`'s `EksNodegroupProvedor`
/// (`update_nodegroup_config` against AWS directly, gated by its own
/// `BreatheCloudPool` CR) on every breathe reconcile tick — magma's
/// static `min_size`/`max_size`/`desired_size` declaration would
/// otherwise fight breathe's live scaling on every plan cycle.
/// `example-eks_system_ng` has no `BreatheCloudPool` targeting it, so
/// its `scaling_config` stays fully drift-checked, as does every other
/// node group in the fleet.
const EXTERNALLY_MANAGED_ATTRIBUTES: &[(&str, &str, &str)] = &[(
    "aws_eks_node_group",
    "example-eks_controllers_ng",
    "scaling_config",
)];

fn is_externally_managed_attribute(
    resource_type: &str,
    resource_name: &str,
    attribute: &str,
) -> bool {
    EXTERNALLY_MANAGED_ATTRIBUTES
        .iter()
        .any(|(rt, name, attr)| {
            *rt == resource_type && *name == resource_name && *attr == attribute
        })
}

/// `aws_iam_openid_connect_provider.url` — a config-resolved reference
/// to an EKS cluster's OIDC issuer (`aws_eks_cluster.*.identity[0].oidc[0].issuer`)
/// carries the `https://` scheme; AWS's `DescribeOpenIDConnectProvider`
/// strips the scheme on read, so state never carries it. Compare with a
/// leading scheme stripped from both sides — a genuinely different
/// issuer (different host or path) still compares unequal.
fn url_scheme_normalized_matches(
    before_v: &serde_json::Value,
    after_v: &serde_json::Value,
) -> bool {
    match (before_v.as_str(), after_v.as_str()) {
        (Some(b), Some(a)) => strip_url_scheme(b) == strip_url_scheme(a),
        _ => before_v == after_v,
    }
}

fn strip_url_scheme(s: &str) -> &str {
    s.strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s)
}

#[derive(serde::Serialize)]
struct PlanInputs<'a> {
    changes: &'a [ResourceChange],
    state_serial: u64,
    state_lineage: uuid::Uuid,
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use magma_types::{InstanceStatus, ProviderReference, StateInstance, StateResource};
    use serde_json::json;

    fn empty_state() -> State {
        State {
            version: 4,
            terraform_version: "1.7.0".into(),
            serial: 0,
            lineage: uuid::Uuid::new_v4(),
            outputs: Default::default(),
            resources: Vec::new(),
        }
    }

    // ── Meta-arguments end to end ──────────────────────────────────

    /// The plan is where a meta-argument stopped being distinguishable
    /// from an attribute: `lookup_config_value` returned the block
    /// verbatim, so `depends_on` travelled on as `after` and the apply
    /// engine's cty encoder dropped it without a word.
    #[test]
    fn a_declared_depends_on_reaches_the_plan_as_an_edge_and_never_as_an_attribute() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_iam_role": { "exec": { "name": "exec" } },
                "aws_lambda_function": {
                    "handler": {
                        "function_name": "handler",
                        "depends_on": ["aws_iam_role.exec"],
                    }
                }
            }
        }))
        .unwrap();
        let p = plan(&cfg, &empty_state()).expect("a declared depends_on must plan");
        let lambda = p
            .resource_changes
            .iter()
            .find(|c| c.address.type_id.0 == "aws_lambda_function")
            .expect("the lambda is planned");
        assert_eq!(
            lambda
                .meta
                .depends_on
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["aws_iam_role.exec"],
            "the declared ordering must survive into the plan",
        );
        assert_eq!(
            lambda.after.as_ref().unwrap(),
            &json!({ "function_name": "handler" }),
            "a meta-argument must never travel on as a provider attribute",
        );
    }

    /// A meta-argument counted as a config-declared key for drift, and
    /// no provider ever returns one in state — so any resource carrying
    /// one re-planned as `Update` on every single cycle, forever.
    #[test]
    fn a_meta_argument_never_reports_drift_against_a_matching_state() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_iam_role": { "exec": { "name": "exec" } },
                "aws_lambda_function": {
                    "handler": {
                        "function_name": "handler",
                        "depends_on": ["aws_iam_role.exec"],
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_iam_role",
            "exec",
            json!({ "id": "role-1", "name": "exec" }),
        ));
        st.resources.push(mk_state_resource(
            "aws_lambda_function",
            "handler",
            json!({ "id": "fn-1", "function_name": "handler" }),
        ));
        let p = plan(&cfg, &st).unwrap();
        let lambda = p
            .resource_changes
            .iter()
            .find(|c| c.address.type_id.0 == "aws_lambda_function")
            .unwrap();
        assert_eq!(
            lambda.action,
            Action::NoOp,
            "state matches config; the `depends_on` key must not manufacture drift",
        );
    }

    /// A config magma cannot honour must fail the PLAN, not reach an
    /// apply that quietly does something else. Here the workspace
    /// declares no `provider` block at all, so `aws.us_east_2` names an
    /// instance that does not exist.
    #[test]
    fn a_resource_pinned_to_an_undeclared_aliased_provider_fails_the_plan() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_instance": {
                    "web": { "provider": "aws.us_east_2", "ami": "ami-123" }
                }
            }
        }))
        .unwrap();
        let err = plan(&cfg, &empty_state())
            .expect_err("magma cannot dial an aliased provider, so the plan must refuse");
        assert!(
            matches!(err, PlanError::Config(_)),
            "must surface as the typed config refusal, got: {err}"
        );
    }

    fn cfg_with_vpc() -> Config {
        let json_v = json!({
            "resource": {
                "aws_vpc": {
                    "main": { "cidr_block": "10.0.0.0/16" }
                }
            }
        });
        Config::from_json(json_v).unwrap()
    }

    /// Build a single-instance `StateResource` — the boilerplate every
    /// hand-rolled `StateResource` literal in this module repeats.
    fn mk_state_resource(type_id: &str, name: &str, attrs: serde_json::Value) -> StateResource {
        StateResource {
            address: ResourceAddress {
                module: magma_types::ModulePath::root(),
                kind: magma_types::ResourceKind::Managed,
                type_id: magma_types::ResourceTypeId(type_id.into()),
                name: name.into(),
                key: None,
            },
            provider: ProviderReference {
                source: "hashicorp/aws".into(),
                name: "aws".into(),
                alias: None,
            },
            instances: vec![StateInstance {
                index_key: None,
                schema_version: 0,
                attributes: attrs,
                sensitive_attribute_paths: Vec::new(),
                private: Vec::new(),
                dependencies: Vec::new(),
                status: InstanceStatus::Ready,
            }],
        }
    }

    #[test]
    fn plan_refuses_a_world_open_security_group_rule() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_security_group_rule": {
                    "grafana_nodeport": {
                        "type": "ingress",
                        "from_port": 32714,
                        "to_port": 32714,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"]
                    }
                }
            }
        }))
        .unwrap();
        let st = empty_state();
        let err = plan(&cfg, &st).unwrap_err();
        assert!(matches!(err, PlanError::Compliance(_)));
    }

    #[test]
    fn empty_in_empty_out() {
        let cfg = Config::default();
        let st = empty_state();
        let p = plan(&cfg, &st).unwrap();
        assert!(p.resource_changes.is_empty());
    }

    /// A data source with no state row is a READ, never a CREATE.
    ///
    /// Regression for the example-eks-cache-nlb-sg mislabel (2026-07-31): that
    /// workspace declares 3 `resource` entries and 1 `data` entry, and the CR
    /// reported `planSummary: +4 ~0 -0` with
    /// `action: create / address: aws_security_group.vpn-hub_concentrator` — a
    /// security group it does not declare. `plan()` diffed config addresses
    /// against state addresses without ever inspecting `addr.kind`, so an
    /// unread `data` block was structurally identical to a new managed
    /// resource.
    ///
    /// This is the approval surface, so the mislabel is load-bearing:
    /// `magma_drift::classify` reads a Create and demands approval.
    #[test]
    fn a_data_source_absent_from_state_plans_as_read_not_create() {
        let cfg = Config::from_json(json!({
            "data": {
                "aws_security_group": {
                    "vpn-hub_concentrator": {
                        "filter": { "name": "tag:Name", "values": ["nope"] }
                    }
                }
            }
        }))
        .unwrap();
        let p = plan(&cfg, &empty_state()).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        let c = &p.resource_changes[0];
        assert_eq!(c.address.kind, ResourceKind::Data);
        assert_eq!(
            c.action,
            Action::Read,
            "a data source must never plan as {:?} — that inflates +N and trips the approval gate",
            c.action
        );
    }

    /// A data source's config must reach the plan's `after`.
    ///
    /// `lookup_config_value` read only `config.resources`, so every data
    /// source got `after = None` and was later READ WITH AN EMPTY CONFIG —
    /// and an empty filter does not error, it matches EVERYTHING
    /// ("multiple EC2 VPCs matched"). The failure blames the config's filter,
    /// which is exactly where the defect is NOT.
    #[test]
    fn a_data_sources_config_reaches_the_plan_not_just_a_resources_config() {
        let cfg = serde_json::from_value(serde_json::json!({
            "data": { "aws_vpc": { "example_eks": { "id": "vpc-0123456789abcdef0" } } }
        }))
        .unwrap();

        let p = plan(&cfg, &empty_state()).unwrap();
        let c = p
            .resource_changes
            .iter()
            .find(|c| c.address.kind == ResourceKind::Data)
            .expect("the data source must appear in the plan");
        let after = c.after.as_ref().expect(
            "a data source MUST carry its config as `after` — a null one is read \
                     with an empty filter, which matches every VPC in the account",
        );
        assert_eq!(
            after["id"], "vpc-0123456789abcdef0",
            "the exact filter must survive into the plan, got {after:?}"
        );
    }

    /// The REGRESSION guard. An in-state, unchanged data source must plan as
    /// NoOp, NOT Read — `Read` sends it down the apply-time re-read path,
    /// which hands the provider the plan's null `after` config. Live
    /// consequences on example 2026-08-01: `reading SSM Parameter ()` (empty
    /// name), `multiple EC2 VPCs matched` (empty filter matched everything),
    /// 20/20 nodes failed. Fixing the NEW-data-source label (Create -> Read)
    /// must not drag the already-read case along with it.
    #[test]
    fn an_unchanged_in_state_data_source_stays_noop_and_is_never_re_read() {
        let cfg = serde_json::from_value(serde_json::json!({
            "data": { "aws_vpc": { "main": { "id": "vpc-123" } } }
        }))
        .unwrap();

        // Same value in state as in config => not drifted.
        let mut st = empty_state();
        st.resources.push(magma_types::StateResource {
            address: ResourceAddress {
                module: magma_types::ModulePath::root(),
                kind: ResourceKind::Data,
                type_id: magma_types::ResourceTypeId("aws_vpc".to_string()),
                name: "main".to_string(),
                key: None,
            },
            provider: magma_types::ProviderReference {
                source: "hashicorp/aws".to_string(),
                name: "aws".to_string(),
                alias: None,
            },
            instances: vec![magma_types::StateInstance {
                index_key: None,
                schema_version: 0,
                attributes: serde_json::json!({ "id": "vpc-123" }),
                sensitive_attribute_paths: Vec::new(),
                private: vec![],
                dependencies: vec![],
                status: magma_types::InstanceStatus::Ready,
            }],
        });

        let p = plan(&cfg, &st).unwrap();
        let c = p
            .resource_changes
            .iter()
            .find(|c| c.address.kind == ResourceKind::Data)
            .expect("the data source must appear in the plan");
        assert_eq!(
            c.action,
            Action::NoOp,
            "an unchanged in-state data source must carry forward, not re-read; got {:?}",
            c.action
        );
    }

    /// The counting consequence, asserted directly: managed resources and data
    /// sources in one config must not produce one uniform action.
    ///
    /// Mirrors example-eks-cache-nlb-sg's real shape (N managed + 1 data). The
    /// bug made this report 2 creates; the truth is 1 create + 1 read.
    #[test]
    fn managed_and_data_in_one_config_do_not_share_an_action() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_security_group": {
                    "example-eks-cache-nlb-sg": { "name": "example-eks-cache-nlb-sg" }
                }
            },
            "data": {
                "aws_security_group": {
                    "vpn-hub_concentrator": {
                        "filter": { "name": "tag:Name", "values": ["vpn-concentrator-example-sg"] }
                    }
                }
            }
        }))
        .unwrap();
        let p = plan(&cfg, &empty_state()).unwrap();

        let creates: Vec<_> = p
            .resource_changes
            .iter()
            .filter(|c| c.action == Action::Create)
            .collect();
        let reads: Vec<_> = p
            .resource_changes
            .iter()
            .filter(|c| c.action == Action::Read)
            .collect();

        assert_eq!(creates.len(), 1, "exactly the one managed resource creates");
        assert_eq!(creates[0].address.kind, ResourceKind::Managed);
        assert_eq!(reads.len(), 1, "exactly the one data source reads");
        assert_eq!(reads[0].address.kind, ResourceKind::Data);
    }

    /// A data ORPHAN — in state, gone from config — must still plan as
    /// `Delete`, NOT `Read`.
    ///
    /// This is deliberately the opposite assertion from the two above, and it
    /// guards the fix from over-reaching. `magma-apply::engine` routes every
    /// Data change into the `datas` partition by KIND, where a `Delete`/`Forget`
    /// is FORGOTTEN (dropped from state) rather than re-read — because an
    /// orphan has no config left to read against, and re-reading it is the
    /// documented orphan-refresh crash trigger (REACTION C in
    /// `run_plan_with_providers`). Turning this arm into a Read would
    /// reintroduce that crash.
    #[test]
    fn a_data_source_removed_from_config_still_plans_as_delete() {
        let mut st = empty_state();
        // Reuse the module's own helper, then retag the address as a DATA
        // source — the helper builds Managed, which is the whole distinction
        // under test here.
        let mut orphan = mk_state_resource(
            "aws_security_group",
            "vpn-hub_concentrator",
            json!({ "id": "sg-dead" }),
        );
        orphan.address.kind = ResourceKind::Data;
        st.resources.push(orphan);

        let p = plan(&Config::default(), &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Delete,
            "a data orphan must stay Delete so apply FORGETS it instead of re-reading it"
        );
    }

    #[test]
    fn one_resource_creates() {
        let cfg = cfg_with_vpc();
        let st = empty_state();
        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(p.resource_changes[0].action, Action::Create);
        assert_eq!(p.resource_changes[0].address.type_id.0, "aws_vpc");
    }

    #[test]
    fn missing_in_config_deletes() {
        let cfg = Config::default();
        let mut st = empty_state();
        st.resources.push(StateResource {
            address: ResourceAddress {
                module: magma_types::ModulePath::root(),
                kind: magma_types::ResourceKind::Managed,
                type_id: magma_types::ResourceTypeId("aws_vpc".into()),
                name: "main".into(),
                key: None,
            },
            provider: ProviderReference {
                source: "hashicorp/aws".into(),
                name: "aws".into(),
                alias: None,
            },
            instances: vec![StateInstance {
                index_key: None,
                schema_version: 0,
                attributes: json!({"id": "vpc-abc"}),
                sensitive_attribute_paths: Vec::new(),
                private: Vec::new(),
                dependencies: Vec::new(),
                status: InstanceStatus::Ready,
            }],
        });
        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(p.resource_changes[0].action, Action::Delete);
    }

    #[test]
    fn identical_yields_noop() {
        let cfg = cfg_with_vpc();
        let mut st = empty_state();
        st.resources.push(StateResource {
            address: ResourceAddress {
                module: magma_types::ModulePath::root(),
                kind: magma_types::ResourceKind::Managed,
                type_id: magma_types::ResourceTypeId("aws_vpc".into()),
                name: "main".into(),
                key: None,
            },
            provider: ProviderReference {
                source: "hashicorp/aws".into(),
                name: "aws".into(),
                alias: None,
            },
            instances: vec![StateInstance {
                index_key: None,
                schema_version: 0,
                attributes: json!({"cidr_block": "10.0.0.0/16"}),
                sensitive_attribute_paths: Vec::new(),
                private: Vec::new(),
                dependencies: Vec::new(),
                status: InstanceStatus::Ready,
            }],
        });
        let p = plan(&cfg, &st).unwrap();
        // For M0, "in-both" is a NoOp pending provider RPC.
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(p.resource_changes[0].action, Action::NoOp);
    }

    #[test]
    fn computed_only_attribute_yields_noop() {
        // State carries a computed-only key (`id`) absent from config.
        // Every config-declared key matches → must NOT be classified as
        // drifted just because `before` is a superset of `after`.
        let cfg = cfg_with_vpc();
        let mut st = empty_state();
        st.resources.push(StateResource {
            address: ResourceAddress {
                module: magma_types::ModulePath::root(),
                kind: magma_types::ResourceKind::Managed,
                type_id: magma_types::ResourceTypeId("aws_vpc".into()),
                name: "main".into(),
                key: None,
            },
            provider: ProviderReference {
                source: "hashicorp/aws".into(),
                name: "aws".into(),
                alias: None,
            },
            instances: vec![StateInstance {
                index_key: None,
                schema_version: 0,
                attributes: json!({
                    "cidr_block": "10.0.0.0/16",
                    "id": "vpc-abc123",
                }),
                sensitive_attribute_paths: Vec::new(),
                private: Vec::new(),
                dependencies: Vec::new(),
                status: InstanceStatus::Ready,
            }],
        });
        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "a computed-only attribute present solely in state must never trigger drift"
        );
        assert!(p.resource_changes[0].reasons.is_empty());
    }

    #[test]
    fn declared_attribute_drift_yields_update() {
        // A config-declared key (`cidr_block`) genuinely differs between
        // state and config → must be classified Update/AttributeDrift.
        let cfg = cfg_with_vpc(); // declares cidr_block = 10.0.0.0/16
        let mut st = empty_state();
        st.resources.push(StateResource {
            address: ResourceAddress {
                module: magma_types::ModulePath::root(),
                kind: magma_types::ResourceKind::Managed,
                type_id: magma_types::ResourceTypeId("aws_vpc".into()),
                name: "main".into(),
                key: None,
            },
            provider: ProviderReference {
                source: "hashicorp/aws".into(),
                name: "aws".into(),
                alias: None,
            },
            instances: vec![StateInstance {
                index_key: None,
                schema_version: 0,
                attributes: json!({
                    "cidr_block": "10.0.0.0/8",
                    "id": "vpc-abc123",
                }),
                sensitive_attribute_paths: Vec::new(),
                private: Vec::new(),
                dependencies: Vec::new(),
                status: InstanceStatus::Ready,
            }],
        });
        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(p.resource_changes[0].action, Action::Update);
        assert_eq!(
            p.resource_changes[0].reasons,
            vec![ChangeReason::AttributeDrift]
        );
    }

    // ── BUG 1 regression: unresolved `${type.name.attr}` references ──
    //
    // Live incident: a production example-eks InfrastructureTemplate's
    // plan went from correctly showing 1 real drift to falsely showing
    // 53 of 54 resources as "update" the moment an unrelated
    // plan-diff hardcoded-NoOp bug was fixed earlier the same session —
    // every resource whose config referenced a sibling resource
    // (`vpc_id = "${aws_vpc.main.id}"`) was comparing that literal,
    // unresolved string against the sibling's concrete state value and
    // finding them unequal by construction.

    #[test]
    fn cross_reference_to_unchanged_value_is_noop_not_spurious_update() {
        // `aws_subnet.priv`'s config declares
        // `vpc_id = "${aws_vpc.main.id}"`. The VPC's real id (in state)
        // is exactly what that reference resolves to, and the subnet's
        // own stored `vpc_id` already matches it — nothing has actually
        // changed.
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_vpc": {
                    "main": { "cidr_block": "10.0.0.0/16" }
                },
                "aws_subnet": {
                    "priv": { "vpc_id": "${aws_vpc.main.id}" }
                }
            }
        }))
        .unwrap();

        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_vpc",
            "main",
            json!({ "cidr_block": "10.0.0.0/16", "id": "vpc-0123456789abcdef0" }),
        ));
        let subnet_before = json!({
            "vpc_id": "vpc-0123456789abcdef0",
            "id": "subnet-abc123",
        });
        st.resources.push(mk_state_resource(
            "aws_subnet",
            "priv",
            subnet_before.clone(),
        ));

        // Prove the OLD (pre-fix) bug shape directly: comparing the RAW,
        // unresolved config value against state's concrete value reports
        // drift even though nothing changed.
        let subnet_after_raw = Some(json!({ "vpc_id": "${aws_vpc.main.id}" }));
        assert!(
            declared_attributes_drifted(
                "aws_subnet",
                "priv",
                &Some(subnet_before),
                &subnet_after_raw,
                &[]
            ),
            "old code path (raw, unresolved comparison) must reproduce the spurious-drift bug shape"
        );

        // The FIXED pipeline resolves the reference against state before
        // comparing — the genuinely-unchanged cross-reference must be a
        // NoOp, not a spurious Update.
        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 2);
        let subnet_change = p
            .resource_changes
            .iter()
            .find(|c| c.address.type_id.0 == "aws_subnet")
            .unwrap();
        assert_eq!(
            subnet_change.action,
            Action::NoOp,
            "a config reference that resolves to the SAME value already in state must not report drift"
        );
        let vpc_change = p
            .resource_changes
            .iter()
            .find(|c| c.address.type_id.0 == "aws_vpc")
            .unwrap();
        assert_eq!(vpc_change.action, Action::NoOp);
    }

    #[test]
    fn cross_reference_to_genuinely_changed_value_still_reports_update() {
        // Inverse of the above: the reference target's value in state
        // genuinely differs from what the referencing resource has
        // stored (e.g. the VPC was recreated with a new id since the
        // subnet was last applied). The fix must not suppress ALL drift
        // detection for reference-shaped attributes — only the false
        // positive where the resolved value is unchanged.
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_vpc": {
                    "main": { "cidr_block": "10.0.0.0/16" }
                },
                "aws_subnet": {
                    "priv": { "vpc_id": "${aws_vpc.main.id}" }
                }
            }
        }))
        .unwrap();

        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_vpc",
            "main",
            json!({ "cidr_block": "10.0.0.0/16", "id": "vpc-newid00000000" }),
        ));
        st.resources.push(mk_state_resource(
            "aws_subnet",
            "priv",
            json!({ "vpc_id": "vpc-stale0000000", "id": "subnet-abc123" }),
        ));

        let p = plan(&cfg, &st).unwrap();
        let subnet_change = p
            .resource_changes
            .iter()
            .find(|c| c.address.type_id.0 == "aws_subnet")
            .unwrap();
        assert_eq!(
            subnet_change.action,
            Action::Update,
            "a config reference that resolves to a DIFFERENT value than what's stored must still report drift"
        );
        assert_eq!(subnet_change.reasons, vec![ChangeReason::AttributeDrift]);
    }

    // ── BUG 2 regression: nested object attributes, whole-value compare ──

    #[test]
    fn nested_object_attribute_with_extra_state_only_keys_is_noop() {
        // Config declares a SUBSET of a nested object's keys
        // (`tags = { Name = "x" }`); state carries an EXTRA
        // provider-injected key alongside it (AWS auto-adds
        // `kubernetes.io/cluster/<name>` tags to VPCs/subnets it
        // manages). Every config-declared key genuinely matches — this
        // must not be flagged as drift just because state's nested
        // object is a superset of config's.
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_vpc": {
                    "main": {
                        "cidr_block": "10.0.0.0/16",
                        "tags": { "Name": "example-eks-vpc" }
                    }
                }
            }
        }))
        .unwrap();

        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_vpc",
            "main",
            json!({
                "cidr_block": "10.0.0.0/16",
                "id": "vpc-0123456789abcdef0",
                "tags": {
                    "Name": "example-eks-vpc",
                    "kubernetes.io/cluster/example-eks": "owned"
                }
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "extra provider-injected keys inside a nested object must never trigger drift"
        );
    }

    #[test]
    fn nested_object_attribute_with_genuinely_different_declared_key_still_updates() {
        // The subset relief must not swallow real nested drift: a
        // config-declared key INSIDE the nested object genuinely
        // differs from state.
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_vpc": {
                    "main": {
                        "cidr_block": "10.0.0.0/16",
                        "tags": { "Name": "example-eks-vpc" }
                    }
                }
            }
        }))
        .unwrap();

        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_vpc",
            "main",
            json!({
                "cidr_block": "10.0.0.0/16",
                "id": "vpc-0123456789abcdef0",
                "tags": {
                    "Name": "old-name",
                    "kubernetes.io/cluster/example-eks": "owned"
                }
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(p.resource_changes[0].action, Action::Update);
        assert_eq!(
            p.resource_changes[0].reasons,
            vec![ChangeReason::AttributeDrift]
        );
    }

    #[test]
    fn plan_id_deterministic_for_same_inputs() {
        let cfg = cfg_with_vpc();
        let st = empty_state();
        let p1 = plan(&cfg, &st).unwrap();
        let p2 = plan(&cfg, &st).unwrap();
        // PlanId only depends on inputs + structural changes, not timestamp.
        assert_eq!(p1.id.0, p2.id.0);
    }

    // ── BUG 3 regression: JSON-encoded string attribute, key reorder ──
    //
    // Live incident: a production example-eks `InfrastructureTemplate`'s
    // plan carried 27 false-positive-heavy "update" flags after the
    // interpolation-resolution and nested-object-recursion fixes above
    // had already closed the dominant causes. `aws_iam_role.*.assume_role_policy`
    // is a JSON-encoded string; AWS re-serializes the policy document
    // with its own key order on read, and the raw-string comparison
    // reported drift on every cycle even though the policy never
    // actually changed.

    #[test]
    fn json_string_attribute_with_reordered_keys_is_noop_not_spurious_update() {
        // Hand-written raw strings, NOT `json!(..).to_string()` — this
        // crate's `serde_json::Map` is a `BTreeMap` (no `preserve_order`
        // feature), so two `json!()` values built from the SAME Rust
        // process always serialize with identical (alphabetically
        // sorted) key order regardless of literal source order. Real
        // AWS (its own JSON serializer) and Pangea's Ruby `to_json`
        // (insertion-ordered) are two independent, differently-ordered
        // serializers — reproduced here as two distinct string literals.
        let before_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"eks.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#.to_string();
        let after_policy = r#"{"Statement":[{"Action":"sts:AssumeRole","Principal":{"Service":"eks.amazonaws.com"},"Effect":"Allow"}],"Version":"2012-10-17"}"#.to_string();
        assert_ne!(
            before_policy, after_policy,
            "the two policy documents must be byte-different strings — exactly the \
             shape the old, unconditional `before_v == after_v` fallback misclassified"
        );

        let cfg = Config::from_json(json!({
            "resource": {
                "aws_iam_role": {
                    "eks_cluster_role": { "assume_role_policy": after_policy }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_iam_role",
            "eks_cluster_role",
            json!({ "assume_role_policy": before_policy, "id": "AROAEXAMPLE123" }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "a JSON policy re-serialized with reordered keys must not report drift"
        );
    }

    fn container_plan(stored: serde_json::Value, declared: serde_json::Value) -> Action {
        attribute_plan(
            "aws_ecs_task_definition",
            "container_definitions",
            stored,
            declared,
        )
    }

    fn attribute_plan(
        kind: &str,
        attribute: &str,
        stored: serde_json::Value,
        declared: serde_json::Value,
    ) -> Action {
        let cfg = Config::from_json(json!({
            "resource": { kind: { "this": { attribute: declared.to_string() } } }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            kind,
            "this",
            json!({ attribute: stored.to_string(), "id": "this" }),
        ));
        plan(&cfg, &st).unwrap().resource_changes[0].action.clone()
    }

    fn declared_container() -> serde_json::Value {
        json!([{
            "name": "app", "image": "app:1", "essential": true, "secrets": [],
            "environment": [{"name": "B", "value": "2"}, {"name": "A", "value": "1"}],
            "portMappings": [{"containerPort": 80}],
            "healthCheck": {"command": ["CMD-SHELL", "true"], "interval": 15}
        }])
    }

    fn stored_container() -> serde_json::Value {
        json!([{
            "name": "app", "image": "app:1", "essential": true, "cpu": 0,
            "environment": [{"name": "A", "value": "1"}, {"name": "B", "value": "2"}],
            "portMappings": [{"containerPort": 80, "hostPort": 80, "protocol": "tcp"}],
            "healthCheck": {"command": ["CMD-SHELL", "true"], "interval": 15, "retries": 3},
            "mountPoints": [], "volumesFrom": [], "systemControls": []
        }])
    }

    #[test]
    fn a_container_definition_the_cloud_filled_with_defaults_is_noop() {
        assert_eq!(
            container_plan(stored_container(), declared_container()),
            Action::NoOp
        );
    }

    #[test]
    fn a_container_definition_that_really_differs_still_updates() {
        let changed = |path: &str, v: serde_json::Value| {
            let mut c = declared_container();
            *c.pointer_mut(path).unwrap() = v;
            c
        };
        for (what, declared) in [
            ("image", changed("/0/image", json!("app:2"))),
            ("a value", changed("/0/environment/0/value", json!("3"))),
            (
                "a variable less",
                changed("/0/environment", json!([{"name": "A", "value": "1"}])),
            ),
            (
                "a secret",
                changed("/0/secrets", json!([{"name": "K", "valueFrom": "arn"}])),
            ),
            (
                "the order of a command",
                changed("/0/healthCheck/command", json!(["true", "CMD-SHELL"])),
            ),
        ] {
            assert_eq!(
                container_plan(stored_container(), declared),
                Action::Update,
                "{what}"
            );
        }
        let mut less = declared_container();
        less[0].as_object_mut().unwrap().remove("healthCheck");
        assert_eq!(
            container_plan(stored_container(), less),
            Action::Update,
            "a health check no longer declared"
        );
    }

    #[test]
    fn a_policy_with_a_statement_field_nobody_declared_still_updates() {
        let declared = json!({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject"}]});
        let stored =
            json!({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": []}]});
        assert_eq!(
            attribute_plan("aws_iam_policy", "policy", stored, declared),
            Action::Update
        );
    }

    #[test]
    fn json_string_attribute_with_genuinely_different_content_still_updates() {
        let before_policy = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": { "Service": "eks.amazonaws.com" }
            }]
        })
        .to_string();
        let after_policy = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Principal": { "Service": "eks.amazonaws.com" }
            }]
        })
        .to_string();

        let cfg = Config::from_json(json!({
            "resource": {
                "aws_iam_role": {
                    "eks_cluster_role": { "assume_role_policy": after_policy }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_iam_role",
            "eks_cluster_role",
            json!({ "assume_role_policy": before_policy, "id": "AROAEXAMPLE123" }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Update,
            "a genuinely different policy document (different Action) must still report drift"
        );
    }

    // ── BUG 4 regression: scalar-array reordering ──
    //
    // Live incident: `aws_network_acl.subnet_ids` and
    // `aws_vpc_endpoint.route_table_ids` — AWS returns the same
    // elements in a different order than Pangea's config declares them.

    #[test]
    fn scalar_array_attribute_reordered_is_noop_not_spurious_update() {
        let before_ids = json!(["subnet-b222", "subnet-a111", "subnet-c333"]);
        let after_ids = json!(["subnet-a111", "subnet-b222", "subnet-c333"]);
        assert_ne!(
            before_ids, after_ids,
            "same elements, different order — raw Value equality (the old fallback) \
             sees these as different"
        );

        let cfg = Config::from_json(json!({
            "resource": {
                "aws_network_acl": {
                    "main": { "subnet_ids": after_ids }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_network_acl",
            "main",
            json!({ "subnet_ids": before_ids, "id": "acl-abc123" }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "same subnet ids in a different order must not report drift"
        );
    }

    #[test]
    fn scalar_array_attribute_genuinely_different_element_still_updates() {
        let before_ids = json!(["subnet-a111", "subnet-b222", "subnet-c333"]);
        let after_ids = json!(["subnet-a111", "subnet-b222", "subnet-d444"]);

        let cfg = Config::from_json(json!({
            "resource": {
                "aws_network_acl": {
                    "main": { "subnet_ids": after_ids }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_network_acl",
            "main",
            json!({ "subnet_ids": before_ids, "id": "acl-abc123" }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Update,
            "a genuinely different subnet id (not just reordered) must still report drift"
        );
    }

    // ── BUG 5 regression: max_items=1 nested block, array vs bare object ──
    //
    // Live incident: `aws_eks_cluster.access_config`,
    // `aws_eks_access_policy_association.access_scope`,
    // `aws_eks_node_group.{scaling_config,update_config}` — tfstate
    // encodes a `max_items = 1` nested block as a single-element array
    // `[{...}]`; Pangea's rendered config JSON emits the equivalent
    // block as a bare `{...}`. Confirmed pure false positives — the
    // values underneath are identical.

    #[test]
    fn nested_block_array_of_one_object_vs_bare_object_is_noop() {
        let before_scaling = json!([{ "desired_size": 3, "max_size": 5, "min_size": 1 }]);
        let after_scaling = json!({ "desired_size": 3, "max_size": 5, "min_size": 1 });
        assert_ne!(
            before_scaling, after_scaling,
            "an Array and an Object are never `==` under raw serde_json::Value equality \
             (the old fallback) even when the values underneath are identical"
        );

        let cfg = Config::from_json(json!({
            "resource": {
                "aws_eks_node_group": {
                    "workers": { "scaling_config": after_scaling }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_eks_node_group",
            "workers",
            json!({ "scaling_config": before_scaling, "id": "example-eks:workers" }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "a max_items=1 block wrapped in an array (state) vs bare (config) must not report drift"
        );
    }

    #[test]
    fn nested_block_array_of_one_object_genuinely_different_value_still_updates() {
        let before_scaling = json!([{ "desired_size": 3, "max_size": 5, "min_size": 1 }]);
        let after_scaling = json!({ "desired_size": 4, "max_size": 5, "min_size": 1 });

        let cfg = Config::from_json(json!({
            "resource": {
                "aws_eks_node_group": {
                    "workers": { "scaling_config": after_scaling }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_eks_node_group",
            "workers",
            json!({ "scaling_config": before_scaling, "id": "example-eks:workers" }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Update,
            "a genuinely different desired_size inside the unwrapped block must still report drift"
        );
    }

    // ── BUG 6 regression: NACL-rule protocol name vs number ──
    //
    // Live incident: 10 of 14 `aws_network_acl_rule.*` resources
    // false-positived because AWS's `DescribeNetworkAcls` returns the
    // numeric IP protocol code while Pangea's config declares the name.

    #[test]
    fn nacl_rule_protocol_name_vs_number_is_noop() {
        let before_protocol = json!("6");
        let after_protocol = json!("tcp");
        assert_ne!(before_protocol, after_protocol);

        let cfg = Config::from_json(json!({
            "resource": {
                "aws_network_acl_rule": {
                    "allow_https": {
                        "rule_number": 100,
                        "egress": false,
                        "protocol": after_protocol,
                        "rule_action": "allow",
                        "cidr_block": "10.0.0.0/16",
                        "from_port": 443,
                        "to_port": 443
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_network_acl_rule",
            "allow_https",
            json!({
                "rule_number": 100,
                "egress": false,
                "protocol": before_protocol,
                "rule_action": "allow",
                "cidr_block": "10.0.0.0/16",
                "from_port": 443,
                "to_port": 443,
                "id": "nacl-abc123"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "protocol \"6\" (state) and \"tcp\" (config) name the same protocol and must not report drift"
        );
    }

    #[test]
    fn nacl_rule_genuinely_different_protocol_still_updates() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_network_acl_rule": {
                    "allow_https": {
                        "rule_number": 100,
                        "egress": false,
                        "protocol": "udp",
                        "rule_action": "allow",
                        "cidr_block": "10.0.0.0/16",
                        "from_port": 443,
                        "to_port": 443
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_network_acl_rule",
            "allow_https",
            json!({
                "rule_number": 100,
                "egress": false,
                "protocol": "6",
                "rule_action": "allow",
                "cidr_block": "10.0.0.0/16",
                "from_port": 443,
                "to_port": 443,
                "id": "nacl-abc123"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Update,
            "tcp (\"6\") vs udp (\"17\") are genuinely different protocols and must still report drift"
        );
    }

    // ── BUG 7 regression: allow-all NACL rule, null vs 0 ports ──
    //
    // Live incident: the 4 `protocol = "-1"` (allow-all) NACL rules —
    // AWS returns `null` for `from_port`/`to_port` on an allow-all
    // rule; Pangea's rendered config declares `0` for the same rule.

    #[test]
    fn nacl_rule_allow_all_null_vs_zero_ports_is_noop() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_network_acl_rule": {
                    "allow_all_egress": {
                        "rule_number": 200,
                        "egress": true,
                        "protocol": "all",
                        "rule_action": "allow",
                        "cidr_block": "0.0.0.0/0",
                        "from_port": 0,
                        "to_port": 0
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_network_acl_rule",
            "allow_all_egress",
            json!({
                "rule_number": 200,
                "egress": true,
                "protocol": "-1",
                "rule_action": "allow",
                "cidr_block": "0.0.0.0/0",
                "from_port": null,
                "to_port": null,
                "id": "nacl-def456"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "null (state) and 0 (config) for from_port/to_port on an allow-all rule must not report drift"
        );
    }

    #[test]
    fn nacl_rule_allow_all_genuinely_different_port_still_updates() {
        // Even under an allow-all protocol, a genuinely different
        // from_port value (not the null-vs-0 shape) must still surface
        // as drift — the relief is narrowly scoped, not "ignore ports
        // on allow-all rules".
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_network_acl_rule": {
                    "allow_all_egress": {
                        "rule_number": 200,
                        "egress": true,
                        "protocol": "all",
                        "rule_action": "allow",
                        "cidr_block": "0.0.0.0/0",
                        "from_port": 100,
                        "to_port": 100
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_network_acl_rule",
            "allow_all_egress",
            json!({
                "rule_number": 200,
                "egress": true,
                "protocol": "-1",
                "rule_action": "allow",
                "cidr_block": "0.0.0.0/0",
                "from_port": 0,
                "to_port": 0,
                "id": "nacl-def456"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Update,
            "a genuinely different from_port (0 vs 100) must still report drift even on an allow-all rule"
        );
    }

    // ── BUG 8 regression: write-only EKS-addon fields ──
    //
    // Live incident: `aws_eks_addon.resolve_conflicts_on_{create,update}`
    // are apply-time-only directives with no corresponding readable
    // field in AWS's `DescribeAddon` API — state is permanently `null`
    // for these regardless of what a correct refresh does.

    #[test]
    fn eks_addon_write_only_fields_never_report_drift() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_eks_addon": {
                    "vpc_cni": {
                        "cluster_name": "example-eks",
                        "addon_name": "vpc-cni",
                        "resolve_conflicts_on_create": "OVERWRITE",
                        "resolve_conflicts_on_update": "OVERWRITE"
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_eks_addon",
            "vpc_cni",
            json!({
                "cluster_name": "example-eks",
                "addon_name": "vpc-cni",
                "resolve_conflicts_on_create": null,
                "resolve_conflicts_on_update": null,
                "id": "example-eks:vpc-cni"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "null (state, unreadable) vs \"OVERWRITE\" (config, write-only) must never report drift"
        );
    }

    #[test]
    fn eks_addon_other_attribute_genuinely_different_still_updates() {
        // The write-only exemption must be narrowly scoped to the two
        // named keys — a genuinely different, REAL attribute on the
        // same resource (`addon_version`) must still report drift.
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_eks_addon": {
                    "vpc_cni": {
                        "cluster_name": "example-eks",
                        "addon_name": "vpc-cni",
                        "addon_version": "v1.18.0-eksbuild.1",
                        "resolve_conflicts_on_create": "OVERWRITE",
                        "resolve_conflicts_on_update": "OVERWRITE"
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_eks_addon",
            "vpc_cni",
            json!({
                "cluster_name": "example-eks",
                "addon_name": "vpc-cni",
                "addon_version": "v1.15.4-eksbuild.1",
                "resolve_conflicts_on_create": null,
                "resolve_conflicts_on_update": null,
                "id": "example-eks:vpc-cni"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Update,
            "a genuinely different addon_version must still report drift even though the \
             write-only fields on the same resource are exempt"
        );
    }

    // ── BUG 7 regression: address-scoped externally-managed attribute
    //    (breathe-controller vs magma on example-eks_controllers_ng's
    //    scaling_config) ──
    //
    // Live incident: `breathe-controller`'s `EksNodegroupProvedor` calls
    // `UpdateNodegroupConfig` directly against AWS on every reconcile
    // tick, gated by a live `BreatheCloudPool` CR targeting
    // `example-eks_controllers_ng` — bypassing Terraform/magma state
    // entirely. Pangea's static `scaling_config` declaration would
    // otherwise fight breathe's live scaling on every plan cycle.

    #[test]
    fn externally_managed_scaling_config_on_named_resource_never_reports_drift() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_eks_node_group": {
                    "example-eks_controllers_ng": {
                        "cluster_name": "example-eks",
                        "node_group_name": "example-eks-controllers",
                        "scaling_config": { "min_size": 1, "max_size": 4, "desired_size": 1 }
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_eks_node_group",
            "example-eks_controllers_ng",
            json!({
                "cluster_name": "example-eks",
                "node_group_name": "example-eks-controllers",
                "scaling_config": { "min_size": 1, "max_size": 5, "desired_size": 5 },
                "id": "example-eks:example-eks-controllers"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "example-eks_controllers_ng's scaling_config is breathe-owned — a live disagreement \
             with magma's static declaration must never report drift"
        );
    }

    #[test]
    fn externally_managed_scaling_config_exemption_does_not_leak_to_other_resources() {
        // The exemption is address-scoped, not resource-type-scoped —
        // a DIFFERENT aws_eks_node_group (no BreatheCloudPool targets
        // it) with the exact same scaling_config disagreement must
        // still report drift. This is the safety-critical test: it
        // proves the fix can't silently widen into a fleet-wide
        // scaling_config blind spot.
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_eks_node_group": {
                    "example-eks_system_ng": {
                        "cluster_name": "example-eks",
                        "node_group_name": "example-eks-system",
                        "scaling_config": { "min_size": 1, "max_size": 4, "desired_size": 1 }
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_eks_node_group",
            "example-eks_system_ng",
            json!({
                "cluster_name": "example-eks",
                "node_group_name": "example-eks-system",
                "scaling_config": { "min_size": 1, "max_size": 5, "desired_size": 5 },
                "id": "example-eks:example-eks-system"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Update,
            "example-eks_system_ng has no BreatheCloudPool owner — its scaling_config drift \
             must still be reported, proving the exemption is address-scoped, not type-scoped"
        );
    }

    // ── OIDC-provider issuer URL regression (narrowly-scoped, not
    //    part of the 6-class family) ──
    //
    // Live incident: `aws_iam_openid_connect_provider.example-eks_oidc`'s
    // `url` resolves (via
    // `${aws_eks_cluster.main.identity[0].oidc[0].issuer}`) to a value
    // WITH the `https://` scheme; AWS's `DescribeOpenIDConnectProvider`
    // strips the scheme on read, so state never carries it.

    #[test]
    fn oidc_provider_url_scheme_prefix_is_noop() {
        let before_url = json!("oidc.eks.us-east-2.amazonaws.com/id/ABCDEF0123456789");
        let after_url = json!("https://oidc.eks.us-east-2.amazonaws.com/id/ABCDEF0123456789");
        assert_ne!(before_url, after_url);

        let cfg = Config::from_json(json!({
            "resource": {
                "aws_iam_openid_connect_provider": {
                    "example-eks_oidc": { "url": after_url }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_iam_openid_connect_provider",
            "example-eks_oidc",
            json!({
                "url": before_url,
                "id": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-2.amazonaws.com/id/ABCDEF0123456789"
            }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::NoOp,
            "the same issuer URL with vs without an https:// scheme must not report drift"
        );
    }

    #[test]
    fn oidc_provider_url_genuinely_different_issuer_still_updates() {
        let cfg = Config::from_json(json!({
            "resource": {
                "aws_iam_openid_connect_provider": {
                    "example-eks_oidc": {
                        "url": "https://oidc.eks.us-east-2.amazonaws.com/id/DIFFERENT9999999"
                    }
                }
            }
        }))
        .unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_iam_openid_connect_provider",
            "example-eks_oidc",
            json!({ "url": "oidc.eks.us-east-2.amazonaws.com/id/ABCDEF0123456789" }),
        ));

        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        assert_eq!(
            p.resource_changes[0].action,
            Action::Update,
            "a genuinely different OIDC issuer id must still report drift regardless of scheme normalization"
        );
    }

    // ── The typed door, end to end ─────────────────────────────────
    //
    // What a NEW dialect (a blue `(definfra …)` form) actually needs: to
    // build resource nodes in Rust, get correct ordering out, and reach a
    // Plan — with no Terraform JSON text authored, emitted or parsed
    // anywhere in the path.

    fn declared(type_id: &str, name: &str, attrs: serde_json::Value) -> magma_types::Resource {
        magma_types::Resource::new(
            ResourceAddress {
                module: magma_types::ModulePath::root(),
                kind: ResourceKind::Managed,
                type_id: magma_types::ResourceTypeId(type_id.to_string()),
                name: name.to_string(),
                key: None,
            },
            attrs,
        )
        .expect("no meta-argument among the attributes")
    }

    /// The edge source interpolation structurally cannot see. Nothing in
    /// this config contains a `${…}` anywhere, so the ordering exists
    /// only because `depends_on` is a first-class edge source.
    #[test]
    fn a_front_end_gets_correct_waves_from_a_declared_dependency_alone() {
        let resources = vec![
            declared("aws_lambda_function", "handler", json!({ "memory": 512 }))
                .depending_on([declared("aws_iam_role", "exec", json!({})).address]),
            declared("aws_iam_role", "exec", json!({ "name": "exec" })),
        ];
        let graph = resource_graph(&resources);
        let waves = graph.waves().expect("no cycle");

        assert_eq!(waves.len(), 2, "the role must precede the function");
        assert_eq!(waves[0].len(), 1);
        assert_eq!(waves[0][0].name, "exec");
        assert_eq!(waves[1][0].name, "handler");
        assert!(graph.depends_on(&resources[0].address, &resources[1].address));
    }

    /// Two independent nodes are ONE wave — the parallelism a front end
    /// would lose if the graph were built by declaration order.
    #[test]
    fn independent_declared_resources_share_a_wave() {
        let resources = vec![
            declared("aws_iam_role", "a", json!({})),
            declared("aws_iam_role", "b", json!({})),
        ];
        let waves = resource_graph(&resources).waves().expect("no cycle");
        assert_eq!(waves.len(), 1);
        assert_eq!(waves[0].len(), 2);
    }

    /// A cycle is the graph's to report, not this function's to refuse —
    /// a front end needs the graph in order to explain what it wrote.
    #[test]
    fn a_declared_cycle_is_reported_by_the_graph_rather_than_refused_at_construction() {
        let a_addr = declared("aws_iam_role", "a", json!({})).address;
        let b_addr = declared("aws_iam_role", "b", json!({})).address;
        let resources = vec![
            declared("aws_iam_role", "a", json!({})).depending_on([b_addr]),
            declared("aws_iam_role", "b", json!({})).depending_on([a_addr]),
        ];
        let graph = resource_graph(&resources);
        assert!(graph.detect_cycle().is_some());
        assert!(matches!(
            graph.waves(),
            Err(magma_graph::GraphError::CycleDetected(_))
        ));
    }

    /// The whole path: typed nodes → `Config` → `plan`, no JSON text.
    /// The declared meta survives onto the emitted `ResourceChange`,
    /// which is what makes the apply engine order it.
    #[test]
    fn typed_resources_reach_a_plan_with_their_meta_intact_and_no_json_authored() {
        let resources = vec![
            declared("aws_iam_role", "exec", json!({ "name": "exec" })),
            declared("aws_lambda_function", "handler", json!({ "memory": 512 }))
                .with_provider(magma_types::ProviderInstance::try_from("aws".to_string()).unwrap())
                .depending_on([declared("aws_iam_role", "exec", json!({})).address]),
        ];
        let cfg = Config::from_resources(resources).expect("representable");
        let p = plan(&cfg, &empty_state()).expect("plans");

        let handler = p
            .resource_changes
            .iter()
            .find(|c| c.address.name == "handler")
            .expect("planned");
        assert_eq!(handler.action, Action::Create);
        assert_eq!(
            handler.meta.provider.as_ref().map(|p| p.name()),
            Some("aws")
        );
        assert_eq!(handler.meta.depends_on.len(), 1);
        assert_eq!(handler.meta.depends_on[0].name, "exec");
        // The meta never reached the attributes handed to the provider.
        assert_eq!(handler.after, Some(json!({ "memory": 512 })));
    }

    // ── Aliased provider instances at the plan door ────────────────
    //
    // `Config::resources_typed` is not the only way a declared provider
    // reaches a `ResourceChange`: `plan` reads the raw JSON container and
    // splits the meta itself. A gate on only one of those doors is a gate
    // the other walks around, so both are pinned.

    #[test]
    fn a_declared_aliased_instance_reaches_the_plan_as_a_typed_instance() {
        let cfg = Config::from_json(json!({
            "provider": {
                "aws": [
                    { "region": "us-east-1" },
                    { "alias": "us_east_2", "region": "us-east-2" }
                ]
            },
            "resource": {
                "aws_instance": {
                    "web": { "provider": "aws.us_east_2", "ami": "ami-1" }
                }
            }
        }))
        .expect("parses");
        let p = plan(&cfg, &empty_state()).expect("plans");
        let web = &p.resource_changes[0];
        let instance = web.meta.provider.as_ref().expect("declared");
        assert_eq!(instance.name(), "aws");
        assert_eq!(instance.alias(), Some("us_east_2"));
        // …and it never reached the attributes handed to the provider.
        assert_eq!(web.after, Some(json!({ "ami": "ami-1" })));
    }

    #[test]
    fn the_plan_door_refuses_an_undeclared_aliased_instance() {
        let cfg = Config::from_json(json!({
            "provider": { "aws": { "region": "us-east-1" } },
            "resource": {
                "aws_instance": {
                    "web": { "provider": "aws.us_east_2", "ami": "ami-1" }
                }
            }
        }))
        .expect("parses");
        let err = plan(&cfg, &empty_state())
            .expect_err("planning must stop rather than route this to the default account");
        let msg = err.to_string();
        assert!(
            msg.contains("aws.us_east_2") && msg.contains("account or region"),
            "must name the instance and the consequence: {msg}"
        );
    }

    // ── The DELETE half of instance selection ──────────────────────
    //
    // A delete is the one action where the provider instance cannot come
    // from config — the config block is gone, which is WHY the resource
    // is being deleted. It comes from the state row, and the state row
    // has recorded the alias since alias support landed. This branch
    // built an empty `ResourceMeta` on the reasoning that a delete has no
    // meta-arguments left to carry, which is true of `depends_on` and
    // false of `provider`.

    /// Build a state row bound to an ALIASED provider instance — the
    /// shape `insert_resource` now writes, and the shape tofu writes as
    /// `provider["registry.opentofu.org/hashicorp/aws"].us_east_2`.
    fn aliased_state_row(type_id: &str, name: &str, alias: &str) -> StateResource {
        let mut row = mk_state_resource(type_id, name, json!({ "id": "i-1" }));
        row.provider.alias = Some(alias.into());
        row
    }

    /// THE destroy-in-the-wrong-account defect. A resource living in an
    /// aliased instance and removed from config planned as a `Delete`
    /// carrying NO provider, and `provider_for_change` falls back to the
    /// type prefix — so the destroy RPC went to the DEFAULT instance.
    /// That either fails against an account that never held the resource
    /// (and the row is dropped as already-gone, orphaning live
    /// infrastructure) or succeeds against something else answering to
    /// the same id.
    #[test]
    fn a_delete_is_issued_through_the_instance_the_state_row_records() {
        let cfg = Config::from_json(json!({})).expect("an empty config deletes everything");
        let mut st = empty_state();
        st.resources
            .push(aliased_state_row("aws_instance", "web", "us_east_2"));

        let p = plan(&cfg, &st).expect("plans");
        let del = p
            .resource_changes
            .iter()
            .find(|c| c.action == Action::Delete)
            .expect("the row is not in config, so it is deleted");
        let instance = del
            .meta
            .provider
            .as_ref()
            .expect("a delete must name the instance holding the resource");
        assert_eq!(instance.name(), "aws");
        assert_eq!(
            instance.alias(),
            Some("us_east_2"),
            "the alias the state row records is the only surviving record of \
             which account holds this resource",
        );
    }

    /// The alias-free row — every row magma wrote before aliases existed
    /// — must keep taking the identical path: no declared provider, so
    /// apply falls back to the type prefix exactly as it always has.
    #[test]
    fn a_delete_of_an_unaliased_row_still_declares_no_provider() {
        let cfg = Config::from_json(json!({})).expect("parses");
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "aws_instance",
            "web",
            json!({ "id": "i-1" }),
        ));

        let p = plan(&cfg, &st).expect("plans");
        let del = &p.resource_changes[0];
        assert_eq!(del.action, Action::Delete);
        assert!(
            del.meta.provider.is_none(),
            "an unaliased row must not start declaring a provider — the type-prefix \
             fallback is the unchanged path for every row written before aliases",
        );
    }

    /// A recorded alias that is not a well-formed instance reference
    /// cannot come from magma or from tofu (an alias is an HCL identifier
    /// and cannot contain a `.`), so it means the state was corrupted or
    /// hand-edited. Degrading to `None` would mean "the default
    /// instance", which is precisely the wrong answer — and a destroy is
    /// the last action that should guess.
    #[test]
    fn a_state_row_naming_a_malformed_instance_refuses_the_plan_rather_than_defaulting() {
        let cfg = Config::from_json(json!({})).expect("parses");
        let mut st = empty_state();
        st.resources
            .push(aliased_state_row("aws_instance", "web", "us.east.2"));

        let err = plan(&cfg, &st)
            .expect_err("a destroy must not be routed to the default account on a guess");
        assert!(
            matches!(err, PlanError::MalformedStateProvider { .. }),
            "must be the typed state-provider refusal, got: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("aws_instance.web") && msg.contains("account or region"),
            "must name the row and the consequence: {msg}"
        );
    }

    fn rename_config(with_moved: bool) -> Config {
        let mut v = json!({
            "resource": {
                "github_repository": {
                    "ensaio_akeyless": { "name": "ensaio-akeyless" }
                }
            }
        });
        if with_moved {
            v["moved"] = json!([{ "from": "github_repository.ensaio", "to": "github_repository.ensaio_akeyless" }]);
        }
        Config::from_json(v).unwrap()
    }

    fn renamed_state() -> State {
        let mut st = empty_state();
        st.resources.push(mk_state_resource(
            "github_repository",
            "ensaio",
            json!({ "id": "ensaio", "name": "ensaio" }),
        ));
        st
    }

    #[test]
    fn a_moved_rename_plans_an_update_in_place_and_no_destroy() {
        let p = plan(&rename_config(true), &renamed_state()).unwrap();
        let changed: Vec<_> = p
            .resource_changes
            .iter()
            .filter(|c| c.action != Action::NoOp)
            .collect();
        assert_eq!(changed.len(), 1, "{:?}", p.resource_changes);
        assert_eq!(
            changed[0].address.to_string(),
            "github_repository.ensaio_akeyless"
        );
        assert_eq!(changed[0].action, Action::Update);
        assert!(
            p.resource_changes
                .iter()
                .all(|c| c.action != Action::Delete && c.action != Action::Create)
        );
    }

    #[test]
    fn without_moved_the_same_rename_is_a_destroy_and_a_create() {
        let p = plan(&rename_config(false), &renamed_state()).unwrap();
        assert!(
            p.resource_changes
                .iter()
                .any(|c| c.action == Action::Delete)
        );
        assert!(
            p.resource_changes
                .iter()
                .any(|c| c.action == Action::Create)
        );
    }

    #[test]
    fn a_moved_target_that_is_not_declared_is_refused_at_load() {
        let err = Config::from_json(json!({
            "resource": { "github_repository": { "a": { "name": "a" } } },
            "moved": [{ "from": "github_repository.old", "to": "github_repository.b" }]
        }))
        .unwrap_err();
        assert!(err.to_string().contains("not declared"), "{err}");
    }

    #[test]
    fn a_moved_onto_an_occupied_address_is_refused() {
        let mut st = renamed_state();
        st.resources.push(mk_state_resource(
            "github_repository",
            "ensaio_akeyless",
            json!({ "id": "x" }),
        ));
        let err = plan(&rename_config(true), &st).unwrap_err();
        assert!(matches!(err, PlanError::Moved(_)), "{err}");
    }

    #[test]
    fn moves_are_idempotent_on_state() {
        let moves = rename_config(true).moves().unwrap();
        let mut st = renamed_state();
        assert_eq!(st.apply_moved(&moves).unwrap().len(), 1);
        assert!(st.apply_moved(&moves).unwrap().is_empty());
        assert_eq!(
            st.resources[0].address.to_string(),
            "github_repository.ensaio_akeyless"
        );
    }

    fn action_for(type_id: &str, declared: serde_json::Value, stored: serde_json::Value) -> Action {
        let cfg = Config::from_json(json!({ "resource": { type_id: { "r": declared } } })).unwrap();
        let mut st = empty_state();
        st.resources.push(mk_state_resource(type_id, "r", stored));
        let p = plan(&cfg, &st).unwrap();
        assert_eq!(p.resource_changes.len(), 1);
        p.resource_changes[0].action
    }

    fn nacl_rule(protocol: &str, rule_no: u64, from: u64, to: u64) -> serde_json::Value {
        json!({
            "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": from,
            "icmp_code": 0, "icmp_type": 0, "ipv6_cidr_block": "",
            "protocol": protocol, "rule_no": rule_no, "to_port": to
        })
    }

    fn nacl_declared(protocol: &str, rule_no: u64, from: u64, to: u64) -> serde_json::Value {
        json!({
            "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": from,
            "protocol": protocol, "rule_no": rule_no, "to_port": to
        })
    }

    #[test]
    fn set_typed_blocks_in_provider_order_with_filled_fields_are_noop() {
        let declared = json!({
            "ingress": [nacl_declared("6", 100, 1024, 65535), nacl_declared("17", 110, 1024, 65535)],
            "egress": [nacl_declared("-1", 100, 0, 0)]
        });
        let stored = json!({
            "id": "acl-1",
            "ingress": [nacl_rule("17", 110, 1024, 65535), nacl_rule("6", 100, 1024, 65535)],
            "egress": [nacl_rule("-1", 100, 0, 0)]
        });
        assert_eq!(
            action_for("aws_network_acl", declared, stored),
            Action::NoOp
        );
    }

    #[test]
    fn a_changed_block_in_a_set_typed_list_still_updates() {
        let declared = json!({
            "ingress": [nacl_declared("6", 100, 1024, 65535), nacl_declared("17", 110, 2048, 65535)]
        });
        let stored = json!({
            "ingress": [nacl_rule("17", 110, 1024, 65535), nacl_rule("6", 100, 1024, 65535)]
        });
        assert_eq!(
            action_for("aws_network_acl", declared, stored),
            Action::Update
        );
    }

    #[test]
    fn an_added_block_still_updates() {
        let declared = json!({
            "ingress": [nacl_declared("6", 100, 1024, 65535), nacl_declared("17", 110, 1024, 65535)]
        });
        let stored = json!({ "ingress": [nacl_rule("6", 100, 1024, 65535)] });
        assert_eq!(
            action_for("aws_network_acl", declared, stored),
            Action::Update
        );
    }

    #[test]
    fn two_declared_blocks_cannot_claim_one_stored_block() {
        let declared = json!({
            "ingress": [json!({ "rule_no": 100 }), json!({ "rule_no": 100, "protocol": "6" })]
        });
        let stored = json!({
            "ingress": [nacl_rule("6", 100, 1024, 65535), nacl_rule("17", 110, 1024, 65535)]
        });
        assert_eq!(
            action_for("aws_network_acl", declared, stored),
            Action::Update
        );
    }

    #[test]
    fn the_matching_reassigns_a_greedy_first_claim() {
        let declared = json!({
            "ingress": [json!({ "rule_no": 100 }), json!({ "rule_no": 100, "protocol": "17" })]
        });
        let stored = json!({
            "ingress": [nacl_rule("17", 100, 0, 0), nacl_rule("6", 100, 0, 0)]
        });
        assert_eq!(
            action_for("aws_network_acl", declared, stored),
            Action::NoOp
        );
    }

    #[test]
    fn nested_single_blocks_inside_a_block_list_are_noop() {
        let declared = json!({
            "bucket": "b",
            "rule": [{
                "expiration": { "days": 90 }, "filter": {}, "id": "expire",
                "noncurrent_version_expiration": { "noncurrent_days": 90 }, "status": "Enabled"
            }]
        });
        let stored = json!({
            "bucket": "b", "expected_bucket_owner": "", "id": "b",
            "rule": [{
                "abort_incomplete_multipart_upload": [],
                "expiration": [{ "date": null, "days": 90, "expired_object_delete_marker": false }],
                "filter": [{ "and": [], "object_size_greater_than": null, "object_size_less_than": null, "prefix": "", "tag": [] }],
                "id": "expire",
                "noncurrent_version_expiration": [{ "newer_noncurrent_versions": null, "noncurrent_days": 90 }],
                "noncurrent_version_transition": [], "prefix": "", "status": "Enabled", "transition": []
            }]
        });
        assert_eq!(
            action_for("aws_s3_bucket_lifecycle_configuration", declared, stored),
            Action::NoOp
        );
    }

    #[test]
    fn a_changed_nested_value_inside_a_block_list_still_updates() {
        let declared = json!({
            "rule": [{ "apply_server_side_encryption_by_default": { "sse_algorithm": "aws:kms" } }]
        });
        let stored = json!({
            "rule": [{
                "apply_server_side_encryption_by_default": [{ "kms_master_key_id": "", "sse_algorithm": "AES256" }],
                "bucket_key_enabled": false
            }]
        });
        assert_eq!(
            action_for(
                "aws_s3_bucket_server_side_encryption_configuration",
                declared,
                stored
            ),
            Action::Update
        );
    }

    #[test]
    fn a_budget_limit_written_as_an_integer_matches_its_decimal_read() {
        let stored = json!({ "limit_amount": "100.0", "limit_unit": "USD" });
        assert_eq!(
            action_for(
                "aws_budgets_budget",
                json!({ "limit_amount": "100" }),
                stored.clone()
            ),
            Action::NoOp
        );
        assert_eq!(
            action_for(
                "aws_budgets_budget",
                json!({ "limit_amount": 100 }),
                stored.clone()
            ),
            Action::NoOp
        );
        assert_eq!(
            action_for(
                "aws_budgets_budget",
                json!({ "limit_amount": "none" }),
                json!({ "limit_amount": "none" })
            ),
            Action::NoOp
        );
        assert_eq!(
            action_for(
                "aws_budgets_budget",
                json!({ "limit_amount": "200" }),
                stored
            ),
            Action::Update
        );
    }
}
