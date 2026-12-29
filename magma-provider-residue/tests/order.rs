use std::sync::{Arc, Mutex};

use magma_apply::engine::{ApplyContext, RoutingProviderFactory, run_plan_with_providers};
use magma_cty::{CtyType, DynamicValue};
use magma_provider_api::{PlannedChange, Provider, ProviderError, ProviderSchema};
use magma_provider_residue::{ENTRY, ResidueProvider};
use magma_types::{
    Action, ChangeReason, ModulePath, Observation, Plan, PlanId, ResourceAddress, ResourceChange,
    ResourceKind, ResourceTypeId, State,
};
use serde_json::{Value, json};
use wiremock::matchers::{any, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SERVICE: &str = "app_service";

struct App(Arc<Mutex<Vec<String>>>);

#[async_trait::async_trait]
impl Provider for App {
    async fn get_schema(&mut self) -> Result<ProviderSchema, ProviderError> {
        let text = |k: &str| (k.to_string(), CtyType::String);
        Ok(ProviderSchema {
            provider_config: CtyType::object([]),
            resources: [(
                SERVICE.to_string(),
                CtyType::object([text("id"), text("name"), text("leaves")]),
            )]
            .into(),
            data_sources: [].into(),
            resource_versions: [].into(),
        })
    }
    async fn configure(&mut self, _: &DynamicValue, _: &str) -> Result<(), ProviderError> {
        Ok(())
    }
    async fn plan_resource_change(
        &mut self,
        _: &str,
        _: &DynamicValue,
        new: &DynamicValue,
        _: &DynamicValue,
    ) -> Result<PlannedChange, ProviderError> {
        Ok(PlannedChange {
            state: new.clone(),
            requires_replace: Vec::new(),
        })
    }
    async fn apply_resource_change(
        &mut self,
        kind: &str,
        _: &DynamicValue,
        planned: &DynamicValue,
        _: &DynamicValue,
    ) -> Result<DynamicValue, ProviderError> {
        self.0.lock().unwrap().push(kind.to_string());
        Ok(planned.clone())
    }
    async fn read_resource(
        &mut self,
        _: &str,
        now: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        Ok(Some(now.clone()))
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
        unreachable!()
    }
}

fn gone(kind: &str, before: Value) -> ResourceChange {
    ResourceChange {
        address: ResourceAddress {
            module: ModulePath::root(),
            kind: ResourceKind::Managed,
            type_id: ResourceTypeId(kind.into()),
            name: "this".into(),
            key: None,
        },
        action: Action::Delete,
        before: Some(before),
        after: None,
        reasons: vec![ChangeReason::DeletedResource],
        meta: Default::default(),
    }
}

async fn destroy(status: u16) -> (Vec<String>, Vec<String>, Vec<String>) {
    let server = MockServer::start().await;
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    Mock::given(path("/list"))
        .respond_with(move |_: &wiremock::Request| {
            seen.lock().unwrap().push("list".to_string());
            ResponseTemplate::new(status).set_body_json(json!({"all": []}))
        })
        .mount(&server)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let entry = json!({
        "id": "name/part-one", "name": "name/part-one", "endpoint": server.uri(),
        "find_path": "/list", "find_body": "{}", "find_list": "all", "find_key": "key", "find_ends": "/ours/part-one",
        "drop_path": "/drop", "drop_body": r#"{"which":"{found}"}"#, "wait_seconds": 1, "every_seconds": 1,
        "sign_in_path": null, "sign_in_body": null, "sign_in_token": null
    });
    let plan = Plan {
        id: PlanId([0u8; 32]),
        created_at: chrono::Utc::now(),
        config_root: "/ws".into(),
        variables: Default::default(),
        resource_changes: vec![
            gone(ENTRY, entry),
            gone(
                SERVICE,
                json!({"id": "svc-1", "name": "part-one", "leaves": "name/part-one"}),
            ),
        ],
        output_changes: vec![],
        observation: Observation::unrefreshed(),
        probe_refusals: vec![],
    };
    let mut state = State {
        version: 4,
        terraform_version: "1.9.0".into(),
        serial: 1,
        lineage: uuid::Uuid::nil(),
        outputs: Default::default(),
        resources: vec![],
    };
    let made = calls.clone();
    let router = RoutingProviderFactory::new()
        .with_native("residue", || Box::new(ResidueProvider::default()))
        .with_native("app", move || Box::new(App(made.clone())));
    let ctx = ApplyContext::new("/ws".into()).with_provider_factory(Arc::new(router));
    let out = run_plan_with_providers(&plan, &mut state, &ctx).await;
    let kinds = |all: Vec<&ResourceAddress>| all.iter().map(|a| a.type_id.0.clone()).collect();
    let calls = calls.lock().unwrap().clone();
    (
        calls,
        kinds(out.applied.iter().map(|c| &c.address).collect()),
        kinds(out.failed.iter().map(|c| &c.address).collect()),
    )
}

#[tokio::test]
async fn the_part_that_writes_an_entry_goes_before_the_entry() {
    let (calls, applied, failed) = destroy(200).await;
    assert_eq!(calls, [SERVICE, "list"]);
    assert_eq!(applied, [SERVICE, ENTRY]);
    assert!(failed.is_empty(), "{failed:?}");
}

#[tokio::test]
async fn an_api_that_is_away_keeps_only_the_entry_never_the_part_that_costs() {
    for status in [503, 403] {
        let (_, applied, failed) = destroy(status).await;
        assert_eq!(applied, [SERVICE], "{status}");
        assert_eq!(failed, [ENTRY], "{status}");
    }
}
