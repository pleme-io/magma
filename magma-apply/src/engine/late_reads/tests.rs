use magma_types::Action;
use serde_json::{Value, json};

use crate::ApplyOutcome;
use crate::engine::lookup_fixture::{asked, config, provider, state};
use crate::engine::{refresh_then_plan, run_plan_with_providers};

async fn applied(body: Value, things: &[(&str, &str)]) -> (ApplyOutcome, Vec<String>) {
    let (ctx, log) = provider();
    let mut st = state(things);
    let (plan, _) = refresh_then_plan(&config(body), &mut st, Some(&ctx))
        .await
        .unwrap();
    asked(&log);
    let outcome = run_plan_with_providers(&plan, &mut st, &ctx).await;
    (outcome, asked(&log))
}

fn login(anchor: &str, link: Value) -> Value {
    json!({
        "data": { "aws_lookup": { "trust": link } },
        "resource": { "aws_thing": {
            "anchor": { "name": "anchor", "policy": anchor },
            "a_role": { "name": "a_role", "policy": "${data.aws_lookup.trust.answer}" }
        } }
    })
}

#[tokio::test]
async fn a_lookup_about_a_new_part_is_read_after_that_part_is_made() {
    for (link, read) in [
        (json!({ "key": "${aws_thing.anchor.id}" }), "id-anchor"),
        (
            json!({ "key": "fixed", "depends_on": ["aws_thing.anchor"] }),
            "fixed",
        ),
    ] {
        let (outcome, log) = applied(login("p", link), &[]).await;
        assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
        assert_eq!(
            log,
            [
                "apply anchor p".to_string(),
                format!("read {read}"),
                format!("apply a_role answer-{read}"),
            ]
        );
    }
}

#[tokio::test]
async fn a_lookup_about_a_part_that_changes_is_read_after_the_change() {
    let (outcome, log) = applied(
        login("new", json!({ "key": "${aws_thing.anchor.policy}" })),
        &[("anchor", "old"), ("a_role", "answer-old")],
    )
    .await;
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    assert_eq!(
        log,
        ["apply anchor new", "read new", "apply a_role answer-new"]
    );
}

#[tokio::test]
async fn a_part_is_not_sent_when_its_lookup_waits_for_a_part_that_failed() {
    let (outcome, log) = applied(
        login("refused", json!({ "key": "${aws_thing.anchor.id}" })),
        &[],
    )
    .await;
    assert_eq!(log, ["apply anchor refused"]);
    let role = outcome
        .failed
        .iter()
        .find(|f| f.address.name == "a_role")
        .expect("the role is reported");
    assert!(
        role.reason.contains("waits for aws_thing.anchor"),
        "{}",
        role.reason
    );
}

#[tokio::test]
async fn a_chain_of_lookups_about_a_new_part_is_read_in_order() {
    let mut body = login("p", json!({ "key": "${data.aws_lookup.z_first.answer}" }));
    body["data"]["aws_lookup"]["z_first"] = json!({ "key": "${aws_thing.anchor.id}" });
    let (outcome, log) = applied(body, &[]).await;
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    assert_eq!(
        log,
        [
            "apply anchor p",
            "read id-anchor",
            "read answer-id-anchor",
            "apply a_role answer-answer-id-anchor"
        ]
    );
}

#[tokio::test]
async fn one_lookup_two_parts_need_is_read_once() {
    let mut body = login("p", json!({ "key": "${aws_thing.anchor.id}" }));
    body["resource"]["aws_thing"]["b_role"] =
        json!({ "name": "b_role", "policy": "${data.aws_lookup.trust.answer}" });
    let (outcome, log) = applied(body, &[]).await;
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    assert_eq!(log.iter().filter(|l| l.starts_with("read")).count(), 1);
    let reads = outcome.applied.iter().filter(|a| a.action == Action::Read);
    assert_eq!(reads.count(), 1);
}

#[tokio::test]
async fn a_lookup_that_does_not_answer_holds_only_the_part_that_needs_it() {
    let mut body = login(
        "p",
        json!({ "key": "silent", "depends_on": ["aws_thing.anchor"] }),
    );
    body["resource"]["aws_thing"]["other"] = json!({ "name": "other", "policy": "x" });
    let (outcome, log) = applied(body, &[]).await;
    assert_eq!(outcome.failed.len(), 1);
    assert_eq!(outcome.failed[0].address.name, "a_role");
    assert!(log.contains(&"apply other x".to_string()));
    assert!(!log.iter().any(|l| l.starts_with("apply a_role")));
}

#[tokio::test]
async fn a_lookup_that_asks_with_the_answer_of_another_is_read_after_it() {
    let mut body = login("p", json!({ "key": "${data.aws_lookup.z_first.answer}" }));
    body["data"]["aws_lookup"]["z_first"] = json!({ "key": "first" });
    let (outcome, log) = applied(body, &[]).await;
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    let reads: Vec<_> = log.iter().filter(|l| l.starts_with("read")).collect();
    assert_eq!(reads, ["read first", "read answer-first"]);
}
