use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use magma_config::Config;
use magma_cty::{CtyType, DynamicValue};
use magma_plugin::provider::{PlannedChange, Provider, ProviderError, ProviderSchema};
use magma_types::{
    Action, InstanceStatus, ModulePath, Plan, ResourceAddress, ResourceKind, ResourceTypeId, State,
    StateInstance, StateResource,
};
use serde_json::{Value, json};

use crate::engine::{
    ApplyContext, DataAtPlan, DialRequest, EngineError, InProcessTransport, LiveProvider,
    ProviderFactory, refresh_then_plan,
};
use crate::provider_reference_for;

type Asked = Arc<Mutex<Vec<String>>>;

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
}

#[async_trait::async_trait]
impl Provider for Lookups {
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
        Ok(planned.clone())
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
        self.asked.lock().unwrap().push(key.clone());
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
            }),
            schema: schema(),
            abandoned: None,
        })
    }
}

fn provider() -> (ApplyContext, Asked) {
    let asked = Asked::default();
    let ctx = ApplyContext::new(PathBuf::from("/ws"))
        .without_pacer()
        .with_provider_factory(Arc::new(LookupsFactory {
            asked: Arc::clone(&asked),
        }));
    (ctx, asked)
}

fn state(things: &[(&str, &str)]) -> State {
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

fn config(body: Value) -> Config {
    Config::from_json(body).expect("valid config")
}

fn action(plan: &Plan, name: &str) -> Action {
    plan.resource_changes
        .iter()
        .find(|c| c.address.kind == ResourceKind::Managed && c.address.name == name)
        .expect("the resource is in the plan")
        .action
}

fn asked(log: &Asked) -> Vec<String> {
    std::mem::take(&mut *log.lock().unwrap())
}

fn role(answer_of: &str) -> Value {
    json!({
        "data": { "aws_lookup": { answer_of: { "key": answer_of } } },
        "resource": { "aws_thing": { "role": {
            "name": "role",
            "policy": format!("${{data.aws_lookup.{answer_of}.answer}}")
        } } }
    })
}

#[tokio::test]
async fn a_part_whose_lookup_still_answers_the_same_is_not_changed() {
    let (ctx, log) = provider();
    let mut st = state(&[("role", "answer-trust")]);
    let (plan, report) = refresh_then_plan(&config(role("trust")), &mut st, Some(&ctx))
        .await
        .unwrap();
    assert_eq!(action(&plan, "role"), Action::NoOp);
    assert_eq!(asked(&log), ["trust"]);
    let report = report.unwrap();
    assert_eq!((report.data_read, report.data_unread), (1, 0));
}

#[tokio::test]
async fn a_part_whose_lookup_answers_something_new_is_changed() {
    let (ctx, _) = provider();
    let mut st = state(&[("role", "answer-of-yesterday")]);
    let (plan, report) = refresh_then_plan(&config(role("trust")), &mut st, Some(&ctx))
        .await
        .unwrap();
    assert_eq!(action(&plan, "role"), Action::Update);
    assert_eq!(report.unwrap().replacements_not_asked, 0);
}

#[tokio::test]
async fn a_lookup_that_asks_with_the_answer_of_another_is_read_after_it() {
    let (ctx, log) = provider();
    let mut st = state(&[("role", "answer-answer-first")]);
    let cfg = config(json!({
        "data": { "aws_lookup": {
            "a_second": { "key": "${data.aws_lookup.first.answer}" },
            "first": { "key": "first" }
        } },
        "resource": { "aws_thing": { "role": {
            "name": "role", "policy": "${data.aws_lookup.a_second.answer}"
        } } }
    }));
    let (plan, _) = refresh_then_plan(&cfg, &mut st, Some(&ctx)).await.unwrap();
    assert_eq!(action(&plan, "role"), Action::NoOp);
    assert_eq!(asked(&log), ["first", "answer-first"]);
}

#[tokio::test]
async fn a_lookup_waits_when_the_part_it_asks_about_is_about_to_change() {
    for link in [
        json!({ "key": "${aws_thing.base.name}" }),
        json!({ "key": "base", "depends_on": ["aws_thing.base"] }),
    ] {
        let (ctx, log) = provider();
        let mut st = state(&[("base", "old"), ("role", "answer-base")]);
        let cfg = config(json!({
            "data": { "aws_lookup": { "about_base": link } },
            "resource": { "aws_thing": {
                "base": { "name": "base", "policy": "new" },
                "role": { "name": "role", "policy": "${data.aws_lookup.about_base.answer}" }
            } }
        }));
        let (plan, report) = refresh_then_plan(&cfg, &mut st, Some(&ctx)).await.unwrap();
        assert_eq!(action(&plan, "base"), Action::Update);
        assert_eq!(action(&plan, "role"), Action::Update);
        assert!(asked(&log).is_empty());
        assert_eq!(report.unwrap().data_unread, 1);
    }
}

#[tokio::test]
async fn a_lookup_about_a_part_that_stays_is_read() {
    let (ctx, log) = provider();
    let mut st = state(&[("base", "same"), ("role", "answer-base")]);
    let cfg = config(json!({
        "data": { "aws_lookup": { "about_base": { "key": "${aws_thing.base.name}" } } },
        "resource": { "aws_thing": {
            "base": { "name": "base", "policy": "same" },
            "role": { "name": "role", "policy": "${data.aws_lookup.about_base.answer}" }
        } }
    }));
    let (plan, _) = refresh_then_plan(&cfg, &mut st, Some(&ctx)).await.unwrap();
    assert_eq!(action(&plan, "role"), Action::NoOp);
    assert_eq!(asked(&log), ["base"]);
}

#[tokio::test]
async fn a_lookup_that_does_not_answer_is_asked_once_and_leaves_the_part_changed() {
    let (ctx, log) = provider();
    let mut st = state(&[("role", "answer-silent"), ("other", "answer-trust")]);
    let mut body = role("silent");
    body["data"]["aws_lookup"]["trust"] = json!({ "key": "trust" });
    body["resource"]["aws_thing"]["other"] =
        json!({ "name": "other", "policy": "${data.aws_lookup.trust.answer}" });
    let (plan, report) = refresh_then_plan(&config(body), &mut st, Some(&ctx))
        .await
        .unwrap();
    assert_eq!(action(&plan, "role"), Action::Update);
    assert_eq!(action(&plan, "other"), Action::NoOp);
    let mut keys = asked(&log);
    keys.sort();
    assert_eq!(keys, ["silent", "trust"]);
    let report = report.unwrap();
    assert_eq!((report.data_read, report.data_unread), (1, 1));
}

#[tokio::test]
async fn reading_at_the_plan_can_be_switched_off() {
    let (ctx, log) = provider();
    let ctx = ctx.with_data_at_plan(DataAtPlan::Skip);
    let mut st = state(&[("role", "answer-trust")]);
    let (plan, _) = refresh_then_plan(&config(role("trust")), &mut st, Some(&ctx))
        .await
        .unwrap();
    assert_eq!(action(&plan, "role"), Action::Update);
    assert!(asked(&log).is_empty());
}

#[tokio::test]
async fn the_answer_never_enters_the_state() {
    let (ctx, _) = provider();
    let mut st = state(&[("role", "answer-trust")]);
    refresh_then_plan(&config(role("trust")), &mut st, Some(&ctx))
        .await
        .unwrap();
    assert_eq!(st.resources.len(), 1);
}
