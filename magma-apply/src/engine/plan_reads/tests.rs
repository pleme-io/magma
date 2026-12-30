use magma_types::Action;
use serde_json::{Value, json};

use crate::engine::lookup_fixture::{action, asked, config, provider, state};
use crate::engine::{DataAtPlan, refresh_then_plan};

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
    assert_eq!(asked(&log), ["read trust"]);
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
    assert_eq!(asked(&log), ["read first", "read answer-first"]);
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
    assert_eq!(asked(&log), ["read base"]);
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
    assert_eq!(keys, ["read silent", "read trust"]);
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
