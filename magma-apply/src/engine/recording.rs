use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use magma_types::{ImportedInstance, Plan, ProviderInstance, State};
use serde_json::{Value, json};

use crate::checkpoint::{CheckpointError, CheckpointSink};
use crate::cursor::ApplyCursor;
use crate::engine::lookup_fixture::{Asked, asked, config, provider, state};
use crate::engine::{ApplyContext, refresh_then_plan, run_plan_with_providers_resumable};
use crate::import_prepass::ImportEnvironment;
use crate::intent::{Answer, Found, Intent, PartFinder, Settlement, settle};

#[derive(Default)]
struct Book {
    open: Mutex<Vec<Intent>>,
    lines: Mutex<Vec<String>>,
    broken: bool,
}

#[async_trait]
impl CheckpointSink for Book {
    async fn checkpoint(&self, _: &State, _: &ApplyCursor) -> Result<(), CheckpointError> {
        Ok(())
    }
    async fn sending(&self, intent: &Intent) -> Result<(), CheckpointError> {
        if self.broken {
            return Err(CheckpointError::new("the store is away"));
        }
        self.open.lock().unwrap().push(intent.clone());
        Ok(())
    }
    async fn answered(
        &self,
        intent: &Intent,
        answer: Answer,
        state: &State,
        _: &ApplyCursor,
    ) -> Result<(), CheckpointError> {
        let saved = intent.is_answered_by(state);
        self.lines
            .lock()
            .unwrap()
            .push(format!("{} {answer:?} {saved}", intent.address.name));
        self.open.lock().unwrap().retain(|i| i != intent);
        Ok(())
    }
}

async fn planned(things: Value, st: &mut State) -> (Plan, ApplyContext, Asked) {
    let (ctx, log) = provider();
    let body = json!({ "resource": { "aws_thing": things } });
    let (plan, _) = refresh_then_plan(&config(body), st, Some(&ctx))
        .await
        .unwrap();
    asked(&log);
    (plan, ctx, log)
}

#[tokio::test]
async fn a_create_that_is_cut_leaves_its_record_open() {
    let mut st = state(&[]);
    let things = json!({ "slow": { "name": "slow", "policy": "slow" } });
    let (plan, ctx, log) = planned(things, &mut st).await;
    let book = Book::default();
    let cut = tokio::time::timeout(
        Duration::from_millis(300),
        run_plan_with_providers_resumable(&plan, &mut st, &ctx, None, None, Some(&book)),
    )
    .await;
    assert!(cut.is_err());
    assert_eq!(asked(&log), ["apply slow slow"]);
    let open = book.open.lock().unwrap().clone();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].address.to_string(), "aws_thing.slow");
    assert_eq!(open[0].prior_id, None);
}

#[tokio::test]
async fn the_answer_is_handed_over_with_the_state_that_holds_it() {
    let mut st = state(&[]);
    let things = json!({ "a": { "name": "a", "policy": "p" } });
    let (plan, ctx, _log) = planned(things, &mut st).await;
    let book = Book::default();
    run_plan_with_providers_resumable(&plan, &mut st, &ctx, None, None, Some(&book)).await;
    assert_eq!(*book.lines.lock().unwrap(), ["a Made true"]);
    assert!(book.open.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_update_is_not_recorded_as_a_create() {
    let mut st = state(&[("a", "old")]);
    let things = json!({ "a": { "name": "a", "policy": "new" } });
    let (plan, ctx, log) = planned(things, &mut st).await;
    let book = Book::default();
    run_plan_with_providers_resumable(&plan, &mut st, &ctx, None, None, Some(&book)).await;
    assert_eq!(asked(&log), ["apply a new"]);
    assert!(book.lines.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_lost_connection_is_not_read_as_not_made() {
    let mut st = state(&[]);
    let things = json!({ "a": { "name": "a", "policy": "refused" } });
    let (plan, ctx, _log) = planned(things, &mut st).await;
    let book = Book::default();
    run_plan_with_providers_resumable(&plan, &mut st, &ctx, None, None, Some(&book)).await;
    assert_eq!(*book.lines.lock().unwrap(), ["a Unknown false"]);
}

#[tokio::test]
async fn a_create_that_cannot_be_written_down_is_not_sent() {
    let mut st = state(&[]);
    let things = json!({ "a": { "name": "a", "policy": "p" } });
    let (plan, ctx, log) = planned(things, &mut st).await;
    let book = Book {
        broken: true,
        ..Book::default()
    };
    let outcome =
        run_plan_with_providers_resumable(&plan, &mut st, &ctx, None, None, Some(&book)).await;
    assert!(asked(&log).is_empty());
    let failed = outcome.into_outcome().failed;
    assert_eq!(failed.len(), 1);
    assert!(failed[0].reason.contains("the store is away"));
}

struct Cloud {
    parts: HashMap<String, Value>,
}

impl Cloud {
    fn with(parts: &[(&str, Value)]) -> Self {
        Self {
            parts: parts
                .iter()
                .map(|(id, v)| ((*id).to_string(), v.clone()))
                .collect(),
        }
    }
}

#[async_trait]
impl ImportEnvironment for Cloud {
    async fn import_resource_state(
        &self,
        type_name: &str,
        id: &str,
        _: &ProviderInstance,
    ) -> Result<Vec<ImportedInstance>, String> {
        let attributes = self.parts.get(id).cloned().ok_or("no such part")?;
        Ok(vec![ImportedInstance {
            type_name: type_name.to_string(),
            attributes,
            private: Vec::new(),
        }])
    }
    async fn read_data_source(
        &self,
        _: &str,
        _: &Value,
        _: &ProviderInstance,
    ) -> Result<Option<Value>, String> {
        Ok(None)
    }
}

#[async_trait]
impl PartFinder for Cloud {
    async fn find(&self, intent: &Intent, declared: &Value, _: &ProviderInstance) -> Found {
        if intent.address.type_id.0 != "aws_thing" {
            return Found::NoRule("no rule".into());
        }
        if declared["name"] == "dark" {
            return Found::Unanswered("access denied".into());
        }
        let mut ids: Vec<String> = self
            .parts
            .iter()
            .filter(|(_, v)| v["name"] == declared["name"] && v["policy"] == declared["policy"])
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        if ids.is_empty() {
            Found::Nothing
        } else {
            Found::These(ids)
        }
    }
}

fn part(id: &str, name: &str, policy: &str) -> (&'static str, Value) {
    let v = json!({ "id": id, "name": name, "policy": policy });
    (Box::leak(id.to_string().into_boxed_str()), v)
}

fn open(names: &[&str], st: &State) -> Vec<Intent> {
    names
        .iter()
        .map(|n| Intent::of(&state(&[(n, "")]).resources[0].address, st))
        .collect()
}

async fn settled(cloud: &Cloud, things: Value, st: &mut State, open: &[Intent]) -> Settlement {
    let cfg = config(json!({ "resource": { "aws_thing": things } }));
    settle(cloud, cloud, &cfg, &BTreeMap::new(), st, open).await
}

#[tokio::test]
async fn the_one_part_that_matches_is_taken_in_and_so_is_its_child() {
    let mut st = state(&[]);
    let cloud = Cloud::with(&[part("id-1", "top", "p"), part("id-2", "child", "id-1")]);
    let things = json!({
        "a_child": { "name": "child", "policy": "${aws_thing.b_top.id}" },
        "b_top": { "name": "top", "policy": "p" }
    });
    let open = open(&["a_child", "b_top"], &st);
    let out = settled(&cloud, things, &mut st, &open).await;
    assert_eq!(out.taken_in.len(), 2, "{out:?}");
    assert!(out.refused.is_empty() && out.unknown.is_empty());
    let mut ids: Vec<_> = st
        .resources
        .iter()
        .map(|r| r.instances[0].attributes["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, ["id-1", "id-2"]);
}

#[tokio::test]
async fn two_matches_are_named_and_nothing_is_taken_in() {
    let mut st = state(&[]);
    let cloud = Cloud::with(&[part("id-1", "a", "p"), part("id-2", "a", "p")]);
    let open = open(&["a"], &st);
    let things = json!({ "a": { "name": "a", "policy": "p" } });
    let out = settled(&cloud, things, &mut st, &open).await;
    assert_eq!(out.refused.len(), 1);
    assert_eq!(out.refused[0].matched_ids, ["id-1", "id-2"]);
    assert!(out.is_open(&open[0].address));
    assert!(st.resources.is_empty());
}

#[tokio::test]
async fn a_failed_lookup_refuses_and_an_empty_one_lets_it_be_made() {
    let mut st = state(&[]);
    let cloud = Cloud::with(&[]);
    let open = open(&["dark", "gone"], &st);
    let things = json!({
        "dark": { "name": "dark", "policy": "p" },
        "gone": { "name": "gone", "policy": "p" }
    });
    let out = settled(&cloud, things, &mut st, &open).await;
    assert_eq!(out.refused.len(), 1);
    assert!(out.refused[0].reason.contains("access denied"));
    assert_eq!(out.closed, [open[1].address.clone()]);
}

#[tokio::test]
async fn a_type_with_no_rule_and_a_part_no_longer_declared_are_named() {
    let mut st = state(&[]);
    let mut open = open(&["odd", "left"], &st);
    open[0].address.type_id.0 = "aws_odd".into();
    let cfg = config(json!({ "resource": { "aws_odd": { "odd": { "name": "odd" } } } }));
    let cloud = Cloud::with(&[]);
    let out = settle(&cloud, &cloud, &cfg, &BTreeMap::new(), &mut st, &open).await;
    assert_eq!(out.unknown.len(), 2, "{out:?}");
    assert!(out.refused.is_empty());
}

#[tokio::test]
async fn a_replacement_that_was_cut_names_the_new_part_and_keeps_the_old() {
    let mut st = state(&[("a", "p")]);
    let cloud = Cloud::with(&[part("id-a", "a", "p"), part("id-new", "a", "p")]);
    let open = open(&["a"], &st);
    assert_eq!(open[0].prior_id.as_deref(), Some("id-a"));
    let things = json!({ "a": { "name": "a", "policy": "p" } });
    let out = settled(&cloud, things, &mut st, &open).await;
    assert_eq!(out.refused[0].matched_ids, ["id-new"]);
    assert_eq!(st.resources[0].instances[0].attributes["id"], "id-a");
}

#[tokio::test]
async fn a_record_whose_answer_was_saved_is_closed_without_a_lookup() {
    let before = state(&[]);
    let open = open(&["dark"], &before);
    let mut st = state(&[("dark", "p")]);
    let things = json!({ "dark": { "name": "dark", "policy": "p" } });
    let out = settled(&Cloud::with(&[]), things, &mut st, &open).await;
    assert_eq!(out.closed.len(), 1);
    assert!(out.refused.is_empty());
}
