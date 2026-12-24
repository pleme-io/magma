mod client;
mod schema;

use std::collections::BTreeMap;

use magma_cty::{CtyType, CtyValue, DynamicValue};
use magma_provider_api::{Diag, PlannedChange, Provider, ProviderError, ProviderSchema, Severity};
use serde_json::{Map, Value, json};

use client::Client;
pub use client::Environment;
pub use schema::{ACCOUNT, ACCOUNT_CONFIGURATION, ACCOUNT_ID, WATCHLIST, schema};

type Attrs = BTreeMap<String, CtyValue>;

#[derive(Default)]
pub struct AlpacaProvider {
    endpoint: Option<String>,
    client: Option<Client>,
}

impl AlpacaProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_endpoint(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: Some(endpoint.into()),
            client: None,
        }
    }

    fn client(&self) -> Result<&Client, ProviderError> {
        self.client.as_ref().ok_or_else(|| {
            refused(
                "alpaca provider is not configured",
                "configure must run before any call to the account",
            )
        })
    }
}

pub(crate) fn refused(summary: impl Into<String>, detail: impl Into<String>) -> ProviderError {
    ProviderError::Diagnostics(vec![Diag {
        severity: Severity::Error,
        summary: summary.into(),
        detail: detail.into(),
    }])
}

fn unsupported(op: &str, type_name: &str) -> ProviderError {
    refused(
        format!("alpaca: {op} is not served for {type_name:?}"),
        format!(
            "served resources: {ACCOUNT_CONFIGURATION}, {WATCHLIST}; served data source: {ACCOUNT}. Orders and positions are actions, not state, so no resource declares them"
        ),
    )
}

fn codec(e: &magma_cty::CtyError) -> ProviderError {
    refused("alpaca: value does not match the schema", e.to_string())
}

fn resource_type(op: &str, type_name: &str) -> Result<CtyType, ProviderError> {
    schema()
        .resource(type_name)
        .cloned()
        .ok_or_else(|| unsupported(op, type_name))
}

fn attrs_of(value: &DynamicValue, ty: &CtyType) -> Result<Option<Attrs>, ProviderError> {
    match value.to_value(ty).map_err(|e| codec(&e))? {
        CtyValue::Object(m) | CtyValue::Map(m) => Ok(Some(m)),
        _ => Ok(None),
    }
}

fn is_set(value: Option<&CtyValue>) -> bool {
    !matches!(value, None | Some(CtyValue::Null | CtyValue::Unknown))
}

fn string_of<'a>(attrs: &'a Attrs, key: &str) -> Option<&'a str> {
    match attrs.get(key) {
        Some(CtyValue::String(s)) => Some(s),
        _ => None,
    }
}

fn state_from(remote: &Value, ty: &CtyType) -> Result<DynamicValue, ProviderError> {
    let CtyType::Object(fields) = ty else {
        return Err(refused("alpaca: schema is not an object", ""));
    };
    let kept: Map<String, Value> = fields
        .keys()
        .map(|k| (k.clone(), remote.get(k).cloned().unwrap_or(Value::Null)))
        .collect();
    DynamicValue::from_json(&Value::Object(kept), ty).map_err(|e| codec(&e))
}

fn validate(type_name: &str, config: &Attrs) -> Result<(), ProviderError> {
    let bad = |key: &str, legal: &str| {
        Err(refused(
            format!("{type_name}.{key} is not a legal value"),
            format!("legal: {legal}"),
        ))
    };
    if type_name == ACCOUNT_CONFIGURATION {
        if let Some(v) = string_of(config, "max_margin_multiplier")
            && !["1", "2", "4"].contains(&v)
        {
            return bad("max_margin_multiplier", r#""1", "2", "4""#);
        }
        if let Some(v) = string_of(config, "trade_confirm_email")
            && !["all", "none"].contains(&v)
        {
            return bad("trade_confirm_email", r#""all", "none""#);
        }
        if let Some(CtyValue::Number(n)) = config.get("max_options_trading_level")
            && !n.as_i64().is_some_and(|n| (0..=3).contains(&n))
        {
            return bad("max_options_trading_level", "0, 1, 2, 3");
        }
        return Ok(());
    }
    match config.get("name") {
        Some(CtyValue::Unknown) => {}
        Some(CtyValue::String(s)) if (1..=64).contains(&s.chars().count()) => {}
        _ => return bad("name", "1 to 64 characters, required"),
    }
    if let Some(CtyValue::List(symbols)) = config.get("symbols") {
        let mut seen = std::collections::BTreeSet::new();
        for symbol in symbols {
            let CtyValue::String(s) = symbol else {
                continue;
            };
            if s.is_empty() || s.chars().any(|c| c.is_ascii_lowercase()) || !seen.insert(s) {
                return bad("symbols", "upper-case symbols, each named once");
            }
        }
    }
    Ok(())
}

fn declared_settings(planned: &Attrs, config: &Attrs) -> Value {
    let mut body = Map::new();
    for key in schema::SETTINGS {
        if !is_set(config.get(*key)) {
            continue;
        }
        if let Some(v) = planned.get(*key).filter(|v| is_set(Some(v))) {
            body.insert((*key).to_string(), magma_cty::to_json(v));
        }
    }
    Value::Object(body)
}

fn watchlist_body(planned: &Attrs) -> Value {
    json!({
        "name": string_of(planned, "name"),
        "symbols": planned.get("symbols").filter(|v| is_set(Some(v))).map_or_else(|| json!([]), magma_cty::to_json),
    })
}

fn watchlist_state(remote: &Value, ty: &CtyType) -> Result<DynamicValue, ProviderError> {
    let symbols: Vec<Value> = remote
        .get("assets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|a| a.get("symbol").cloned())
        .collect();
    state_from(
        &json!({ "id": remote.get("id"), "name": remote.get("name"), "symbols": symbols }),
        ty,
    )
}

fn settings_state(mut remote: Value, ty: &CtyType) -> Result<DynamicValue, ProviderError> {
    if let Some(m) = remote.as_object_mut() {
        m.insert("id".into(), json!(ACCOUNT_ID));
    }
    state_from(&remote, ty)
}

fn not_taken(asked: &Value, remote: &Value) -> Vec<Diag> {
    asked
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, v)| remote.get(k.as_str()) != Some(v))
        .map(|(k, v)| Diag {
            severity: Severity::Error,
            summary: format!("alpaca accepted the change but did not apply {k}"),
            detail: format!(
                "asked for {v}, the account reports {}",
                remote.get(k.as_str()).unwrap_or(&Value::Null)
            ),
        })
        .collect()
}

#[async_trait::async_trait]
impl Provider for AlpacaProvider {
    async fn get_schema(&mut self) -> Result<ProviderSchema, ProviderError> {
        Ok(schema())
    }

    async fn configure(&mut self, config: &DynamicValue, _: &str) -> Result<(), ProviderError> {
        let attrs = attrs_of(config, &schema().provider_config)?.unwrap_or_default();
        let environment = Environment::parse(string_of(&attrs, "environment"))?;
        let need = |key: &str| {
            string_of(&attrs, key)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    refused(
                        format!("alpaca provider: {key} is missing"),
                        "set spec.providerCredentials.alpaca.secretRef on the template",
                    )
                })
        };
        self.client = Some(Client::new(
            self.endpoint
                .clone()
                .unwrap_or_else(|| environment.endpoint().to_string()),
            &need("key_id")?,
            &need("secret_key")?,
        )?);
        Ok(())
    }

    async fn plan_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        proposed_new_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<PlannedChange, ProviderError> {
        let ty = resource_type("plan", type_name)?;
        let Some(mut planned) = attrs_of(proposed_new_state, &ty)? else {
            return Ok(PlannedChange {
                state: proposed_new_state.clone(),
                requires_replace: Vec::new(),
            });
        };
        let config = attrs_of(config, &ty)?.unwrap_or_default();
        validate(type_name, &config)?;
        let prior = attrs_of(prior_state, &ty)?;
        let CtyType::Object(fields) = &ty else {
            return Err(unsupported("plan", type_name));
        };
        for key in fields.keys() {
            let value = match config.get(key) {
                Some(v) if !matches!(v, CtyValue::Null) => v.clone(),
                _ => prior
                    .as_ref()
                    .and_then(|p| p.get(key))
                    .cloned()
                    .unwrap_or(CtyValue::Unknown),
            };
            planned.insert(key.clone(), value);
        }
        if type_name == WATCHLIST && !is_set(config.get("symbols")) {
            planned.insert("symbols".into(), CtyValue::List(Vec::new()));
        }
        Ok(PlannedChange {
            state: DynamicValue::marshal(&CtyValue::Object(planned), &ty).map_err(|e| codec(&e))?,
            requires_replace: Vec::new(),
        })
    }

    async fn apply_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        planned_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<DynamicValue, ProviderError> {
        let ty = resource_type("apply", type_name)?;
        let client = self.client()?;
        let prior = attrs_of(prior_state, &ty)?;
        let prior_id = prior.as_ref().and_then(|p| string_of(p, "id"));

        let Some(planned) = attrs_of(planned_state, &ty)? else {
            if let (WATCHLIST, Some(id)) = (type_name, prior_id) {
                client.delete_watchlist(id).await?;
            }
            return Ok(planned_state.clone());
        };

        if type_name == ACCOUNT_CONFIGURATION {
            let config = attrs_of(config, &ty)?.unwrap_or_default();
            let asked = declared_settings(&planned, &config);
            let remote = if asked.as_object().is_some_and(Map::is_empty) {
                client.settings().await?
            } else {
                client.set_settings(&asked).await?
            };
            let diags = not_taken(&asked, &remote);
            let state = settings_state(remote, &ty)?;
            return if diags.is_empty() {
                Ok(state)
            } else {
                Err(ProviderError::PartiallyApplied {
                    diags,
                    state: Box::new(state),
                })
            };
        }

        let body = watchlist_body(&planned);
        let remote = match prior_id {
            Some(id) => client.update_watchlist(id, &body).await?,
            None => client.create_watchlist(&body).await?,
        };
        watchlist_state(&remote, &ty)
    }

    async fn read_resource(
        &mut self,
        type_name: &str,
        current_state: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        let ty = resource_type("read", type_name)?;
        let client = self.client()?;
        if type_name == ACCOUNT_CONFIGURATION {
            return settings_state(client.settings().await?, &ty).map(Some);
        }
        let attrs = attrs_of(current_state, &ty)?.unwrap_or_default();
        let Some(id) = string_of(&attrs, "id") else {
            return Ok(None);
        };
        match client.watchlist(id).await? {
            Some(remote) => watchlist_state(&remote, &ty).map(Some),
            None => Ok(None),
        }
    }

    async fn read_data_source(
        &mut self,
        type_name: &str,
        _: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        let ty = schema()
            .data_source(type_name)
            .cloned()
            .ok_or_else(|| unsupported("read_data_source", type_name))?;
        state_from(&self.client()?.account().await?, &ty).map(Some)
    }

    async fn import_resource_state(
        &mut self,
        type_name: &str,
        id: &str,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        let ty = resource_type("import", type_name)?;
        if type_name == ACCOUNT_CONFIGURATION && id != ACCOUNT_ID {
            return Err(refused(
                format!("{ACCOUNT_CONFIGURATION} has one import id"),
                format!("legal: {ACCOUNT_ID:?}"),
            ));
        }
        let seed = state_from(&json!({ "id": id }), &ty)?;
        self.read_resource(type_name, &seed).await
    }

    async fn upgrade_resource_state(
        &mut self,
        type_name: &str,
        _: i64,
        raw_json: &[u8],
    ) -> Result<DynamicValue, ProviderError> {
        let ty = resource_type("upgrade", type_name)?;
        let stored: Value = serde_json::from_slice(raw_json)
            .map_err(|e| refused("alpaca: stored state is not JSON", e.to_string()))?;
        state_from(&stored, &ty)
    }
}
