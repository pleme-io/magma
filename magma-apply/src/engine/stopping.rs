use std::time::Duration;

use magma_types::{Plan, State};
use serde_json::{Value, json};

use crate::cursor::CycleOutcome;
use crate::engine::lookup_fixture::{Asked, asked, config, provider, state};
use crate::engine::{
    ApplyContext, refresh_then_plan, run_plan_with_providers, run_plan_with_providers_resumable,
};
use crate::stop::Stopper;

async fn planned(things: Value, st: &mut State) -> (Plan, ApplyContext, Asked, Stopper) {
    let (ctx, log) = provider();
    let body = json!({ "resource": { "aws_thing": things } });
    let (plan, _) = refresh_then_plan(&config(body), st, Some(&ctx))
        .await
        .unwrap();
    asked(&log);
    let stopper = Stopper::default();
    let ctx = ctx.with_stop(stopper.signal(), Duration::from_secs(1));
    (plan, ctx, log, stopper)
}

fn names(st: &State) -> Vec<&str> {
    st.resources
        .iter()
        .map(|r| r.address.name.as_str())
        .collect()
}

async fn until_sent(log: &Asked) {
    while log.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test]
async fn a_stop_keeps_the_id_of_the_part_being_made_and_starts_no_other() {
    let mut st = state(&[]);
    let things = json!({
        "a_slow": { "name": "a_slow", "policy": "slow" },
        "b_next": { "name": "b_next", "policy": "p" }
    });
    let (plan, ctx, log, stopper) = planned(things, &mut st).await;
    let run = run_plan_with_providers_resumable(&plan, &mut st, &ctx, None, None, None);
    let halt = async {
        until_sent(&log).await;
        stopper.raise();
    };
    let (outcome, ()) =
        tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(run, halt) })
            .await
            .expect("a stop ends the apply");
    assert!(!matches!(outcome, CycleOutcome::Completed { .. }));
    assert_eq!(asked(&log), ["apply a_slow slow", "stop"]);
    assert_eq!(names(&st), ["a_slow"]);
    assert_eq!(st.resources[0].instances[0].attributes["id"], "id-a_slow");
}

#[tokio::test]
async fn nothing_is_sent_after_a_stop() {
    let mut st = state(&[]);
    let things = json!({ "a": { "name": "a", "policy": "p" } });
    let (plan, ctx, log, stopper) = planned(things, &mut st).await;
    stopper.raise();
    let outcome = run_plan_with_providers_resumable(&plan, &mut st, &ctx, None, None, None).await;
    let CycleOutcome::Stalled { stats, .. } = outcome else {
        panic!("a stop before the first part is no progress");
    };
    assert_eq!(stats.nodes_attempted, 0);
    assert!(asked(&log).is_empty());
    assert!(st.resources.is_empty());
}

#[tokio::test]
async fn an_apply_nobody_stops_runs_to_its_end() {
    let mut st = state(&[]);
    let things = json!({ "a": { "name": "a", "policy": "p" } });
    let (plan, ctx, log, _stopper) = planned(things, &mut st).await;
    let outcome = run_plan_with_providers(&plan, &mut st, &ctx).await;
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    assert_eq!(asked(&log), ["apply a p"]);
}

#[tokio::test]
async fn what_hangs_on_a_failed_part_is_not_sent_and_names_it() {
    let mut st = state(&[]);
    let things = json!({
        "a_listener": { "name": "a_listener", "policy": "refused" },
        "b_group": { "name": "b_group", "policy": "${aws_thing.a_listener.id}" },
        "c_deep": { "name": "c_deep", "policy": "${aws_thing.b_group.id}" },
        "d_other": { "name": "d_other", "policy": "p" }
    });
    let (plan, ctx, log, _stopper) = planned(things, &mut st).await;
    let outcome = run_plan_with_providers(&plan, &mut st, &ctx).await;
    let mut sent = asked(&log);
    sent.sort();
    assert_eq!(sent, ["apply a_listener refused", "apply d_other p"]);
    for (name, waits) in [("b_group", "a_listener"), ("c_deep", "b_group")] {
        let failed = outcome.failed.iter().find(|f| f.address.name == name);
        let reason = &failed.expect("it is reported").reason;
        assert!(
            reason.contains(&format!("waits for aws_thing.{waits}")),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn a_failed_change_of_a_part_that_exists_does_not_hold_what_hangs_on_it() {
    let mut st = state(&[("a", "old")]);
    let things = json!({
        "a": { "name": "a", "policy": "refused" },
        "b": { "name": "b", "policy": "${aws_thing.a.id}" }
    });
    let (plan, ctx, log, _stopper) = planned(things, &mut st).await;
    let outcome = run_plan_with_providers(&plan, &mut st, &ctx).await;
    assert_eq!(outcome.failed.len(), 1, "{:?}", outcome.failed);
    assert!(asked(&log).contains(&"apply b id-a".to_string()));
}
