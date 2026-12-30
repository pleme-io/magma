use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use magma_config::Config;
use magma_cty::{CtyType, DynamicValue};
use magma_plugin::provider::{
    Diag, PlannedChange, Provider, ProviderError, ProviderSchema, ProviderStop, Severity,
};
use magma_types::{
    Action, InstanceStatus, ModulePath, Plan, ResourceAddress, ResourceKind, ResourceTypeId, State,
    StateInstance, StateResource,
};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::engine::{
    ApplyContext, DialRequest, EngineError, InProcessTransport, LiveProvider, ProviderFactory,
};
use crate::provider_reference_for;

pub(super) type Asked = Arc<Mutex<Vec<String>>>;

fn thing() -> CtyType {
    CtyType::object([
        ("id".to_string(), CtyType::String),
        ("name".to_string(), CtyType::String),
        ("policy".to_string(), CtyType::String),
    ])
}

fn lookup() -> CtyType {
    CtyType::object([
        ("key".to_string(), CtyType::String),
        ("answer".to_string(), CtyType::String),
    ])
}

fn schema() -> ProviderSchema {
    ProviderSchema {
        provider_config: CtyType::Object(BTreeMap::new()),
        resources: BTreeMap::from([("aws_thing".to_string(), thing())]),
        data_sources: BTreeMap::from([("aws_lookup".to_string(), lookup())]),
        resource_versions: BTreeMap::new(),
    }
}

struct Lookups {
    asked: Asked,
    stopped: Arc<Notify>,
}

struct Halt {
    asked: Asked,
    stopped: Arc<Notify>,
}

#[async_trait::async_trait]
impl ProviderStop for Halt {
    async fn stop(&self) -> Result<(), ProviderError> {
        self.asked.lock().unwrap().push("stop".to_string());
        self.stopped.notify_one();
        Ok(())
    }
}

impl Lookups {
    fn log(&self, line: String) {
        self.asked.lock().unwrap().push(line);
    }
}

#[async_trait::async_trait]
impl Provider for Lookups {
    fn stopper(&self) -> Option<Arc<dyn ProviderStop>> {
        Some(Arc::new(Halt {
            asked: Arc::clone(&self.asked),
            stopped: Arc::clone(&self.stopped),
        }))
    }
    async fn get_schema(&mut self) -> Result<ProviderSchema, ProviderError> {
        Ok(schema())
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
            requires_replace: Vec::new(),
        })
    }
    async fn apply_resource_change(
        &mut self,
        _: &str,
        _: &DynamicValue,
        planned: &DynamicValue,
        _: &DynamicValue,
    ) -> Result<DynamicValue, ProviderError> {
        let mut row = planned.to_json(&thing()).unwrap();
        let name = row["name"].as_str().unwrap_or("?").to_string();
        let policy = row["policy"].as_str().unwrap_or("").to_string();
        self.log(format!("apply {name} {policy}"));
        if policy == "refused" {
            return Err(ProviderError::Transport("refused".into()));
        }
        row["id"] = json!(format!("id-{name}"));
        let made = DynamicValue::from_json(&row, &thing()).unwrap();
        if policy == "slow" {
            self.stopped.notified().await;
            return Err(ProviderError::PartiallyApplied {
                diags: vec![Diag {
                    severity: Severity::Error,
                    summary: "waiting".into(),
                    detail: "context canceled".into(),
                }],
                state: Box::new(made),
            });
        }
        Ok(made)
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
        config: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        let mut row = config.to_json(&lookup()).unwrap();
        let key = row["key"].as_str().unwrap_or("nothing").to_string();
        self.log(format!("read {key}"));
        if key == "silent" {
            return Ok(None);
        }
        row["answer"] = json!(format!("answer-{key}"));
        Ok(Some(DynamicValue::from_json(&row, &lookup()).unwrap()))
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

struct LookupsFactory {
    asked: Asked,
}

#[async_trait::async_trait]
impl ProviderFactory for LookupsFactory {
    async fn dial(&self, _: DialRequest<'_>) -> Result<LiveProvider, EngineError> {
        Ok(LiveProvider {
            transport: Box::new(InProcessTransport),
            conn: Box::new(Lookups {
                asked: Arc::clone(&self.asked),
                stopped: Arc::default(),
            }),
            schema: schema(),
            abandoned: None,
        })
    }
}

pub(super) fn provider() -> (ApplyContext, Asked) {
    let asked = Asked::default();
    let ctx = ApplyContext::new(PathBuf::from("/ws"))
        .without_pacer()
        .with_provider_factory(Arc::new(LookupsFactory {
            asked: Arc::clone(&asked),
        }));
    (ctx, asked)
}

pub(super) fn state(things: &[(&str, &str)]) -> State {
    let resources = things
        .iter()
        .map(|(name, policy)| {
            let address = ResourceAddress {
                module: ModulePath::root(),
                kind: ResourceKind::Managed,
                type_id: ResourceTypeId("aws_thing".into()),
                name: (*name).into(),
                key: None,
            };
            StateResource {
                provider: provider_reference_for(&address, None),
                address,
                instances: vec![StateInstance {
                    index_key: None,
                    schema_version: 0,
                    attributes: json!({ "id": format!("id-{name}"), "name": name, "policy": policy }),
                    sensitive_attribute_paths: Vec::new(),
                    private: vec![],
                    dependencies: vec![],
                    status: InstanceStatus::Ready,
                }],
            }
        })
        .collect();
    State {
        version: 4,
        terraform_version: "1.9.0".into(),
        serial: 1,
        lineage: uuid::Uuid::nil(),
        outputs: Default::default(),
        resources,
    }
}

pub(super) fn config(body: Value) -> Config {
    Config::from_json(body).expect("valid config")
}

pub(super) fn action(plan: &Plan, name: &str) -> Action {
    plan.resource_changes
        .iter()
        .find(|c| c.address.kind == ResourceKind::Managed && c.address.name == name)
        .expect("the resource is in the plan")
        .action
}

pub(super) fn asked(log: &Asked) -> Vec<String> {
    std::mem::take(&mut *log.lock().unwrap())
}
