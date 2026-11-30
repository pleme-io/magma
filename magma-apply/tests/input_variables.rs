use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use magma_apply::engine::{ApplyContext, RoutingProviderFactory, run_plan_with_providers};
use magma_cty::{CtyType, DynamicValue};
use magma_plugin::provider::{PlannedChange, Provider, ProviderError, ProviderSchema};
use magma_types::{Action, State};
use serde_json::{Value, json};

fn section_type() -> CtyType {
    CtyType::Object(BTreeMap::from([
        ("id".to_string(), CtyType::String),
        (
            "values".to_string(),
            CtyType::Map(Box::new(CtyType::String)),
        ),
    ]))
}

struct Recording(Arc<Mutex<Vec<Value>>>);

#[async_trait::async_trait]
impl Provider for Recording {
    async fn get_schema(&mut self) -> Result<ProviderSchema, ProviderError> {
        Ok(ProviderSchema {
            provider_config: CtyType::Object(BTreeMap::new()),
            resources: BTreeMap::from([("openwrt_uci_section".to_string(), section_type())]),
            data_sources: BTreeMap::new(),
            resource_versions: BTreeMap::new(),
        })
    }
    async fn configure(&mut self, _: &DynamicValue, _: &str) -> Result<(), ProviderError> {
        Ok(())
    }
    async fn plan_resource_change(
        &mut self,
        _: &str,
        _: &DynamicValue,
        proposed: &DynamicValue,
        _: &DynamicValue,
    ) -> Result<PlannedChange, ProviderError> {
        Ok(PlannedChange {
            state: proposed.clone(),
            requires_replace: vec![],
        })
    }
    async fn apply_resource_change(
        &mut self,
        _: &str,
        _: &DynamicValue,
        planned: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<DynamicValue, ProviderError> {
        self.0
            .lock()
            .unwrap()
            .push(config.to_json(&section_type()).unwrap());
        let mut out = planned.to_json(&section_type()).unwrap();
        out["id"] = json!("wlan0");
        Ok(DynamicValue::from_json(&out, &section_type()).unwrap())
    }
    async fn read_resource(
        &mut self,
        _: &str,
        current: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        Ok(Some(current.clone()))
    }
    async fn read_data_source(
        &mut self,
        _: &str,
        _: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        Ok(None)
    }
    async fn import_resource_state(
        &mut self,
        _: &str,
        _: &str,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        Ok(None)
    }
    async fn upgrade_resource_state(
        &mut self,
        _: &str,
        _: i64,
        _: &[u8],
    ) -> Result<DynamicValue, ProviderError> {
        Err(ProviderError::NoNewState)
    }
}

fn bound_config() -> magma_config::Config {
    magma_config::Config::from_json(json!({
        "terraform": { "required_providers": { "openwrt": { "source": "pleme-io/openwrt" } } },
        "variable": { "wifi_psk_0": { "type": "string", "sensitive": true } },
        "resource": { "openwrt_uci_section": { "wlan0": {
            "values": { "key": "${var.wifi_psk_0}", "ssid": "home-${var.wifi_psk_0}" }
        } } }
    }))
    .unwrap()
    .bind_variables(BTreeMap::from([(
        "wifi_psk_0".to_string(),
        json!("correct-horse"),
    )]))
    .unwrap()
}

fn empty_state() -> State {
    State {
        version: 4,
        terraform_version: "1.9.0".into(),
        serial: 0,
        lineage: uuid::Uuid::nil(),
        outputs: Default::default(),
        resources: vec![],
    }
}

#[tokio::test]
async fn a_bound_variable_reaches_the_provider_and_never_the_plan() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&seen);
    let cfg = bound_config();
    let mut state = empty_state();
    let plan = magma_plan::plan(&cfg, &state).unwrap();
    assert!(
        !serde_json::to_string(&plan)
            .unwrap()
            .contains("correct-horse")
    );

    let td = tempfile::tempdir().unwrap();
    let ctx = ApplyContext::new(td.path().to_path_buf())
        .without_pacer()
        .with_provider_factory(Arc::new(
            RoutingProviderFactory::new().with_native("openwrt", move || {
                Box::new(Recording(Arc::clone(&recorder))) as Box<dyn Provider>
            }),
        ))
        .with_variables(cfg.variable_values().unwrap());
    let outcome = run_plan_with_providers(&plan, &mut state, &ctx).await;
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);

    let received = seen.lock().unwrap().clone();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0]["values"]["key"], json!("correct-horse"));
    assert_eq!(received[0]["values"]["ssid"], json!("home-correct-horse"));

    let replan = magma_plan::plan(&cfg, &outcome.state).unwrap();
    assert!(
        replan
            .resource_changes
            .iter()
            .all(|c| c.action == Action::NoOp)
    );
}

#[test]
fn a_plan_of_a_config_missing_a_declared_variable_is_refused() {
    let cfg = magma_config::Config::from_json(json!({
        "variable": { "wifi_psk_0": { "type": "string" } },
        "resource": { "openwrt_uci_section": { "wlan0": { "values": { "key": "${var.wifi_psk_0}" } } } }
    }))
    .unwrap();
    let err = magma_plan::plan(&cfg, &empty_state()).expect_err("missing variable");
    assert!(err.to_string().contains("wifi_psk_0"), "{err}");
}
