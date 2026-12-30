use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use magma_apply::cursor::CycleOutcome;
use magma_apply::engine::{ApplyContext, run_plan_with_providers_resumable};
use magma_apply::guard::{ProgressBeacon, RpcDeadlines, RpcGuard};
use magma_apply::stop::Stopper;
use magma_state::empty_state;
use magma_types::{
    Action, ChangeReason, ModulePath, Plan, PlanId, ResourceAddress, ResourceChange, ResourceKind,
    ResourceTypeId,
};

fn workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let providers = dir.path().join(".terraform").join("providers");
    std::fs::create_dir_all(&providers).expect("mkdir providers");
    let dest = providers.join("terraform-provider-mock");
    std::fs::copy(PathBuf::from(env!("CARGO_BIN_EXE_mock_provider")), &dest).expect("copy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    dir
}

fn create(name: &str) -> ResourceChange {
    ResourceChange {
        address: ResourceAddress {
            module: ModulePath::root(),
            kind: ResourceKind::Managed,
            type_id: ResourceTypeId("mock_resource".into()),
            name: name.into(),
            key: None,
        },
        action: Action::Create,
        before: None,
        after: Some(serde_json::json!({ "id": format!("made-{name}"), "name": name })),
        reasons: vec![ChangeReason::NewResource],
        meta: Default::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_over_the_real_protocol_keeps_the_id_of_the_part_being_made() {
    let ws = workspace();
    let guard = Arc::new(RpcGuard::new(
        RpcDeadlines::default(),
        Arc::new(ProgressBeacon::new()),
    ));
    let stopper = Stopper::default();
    let ctx = ApplyContext::new(ws.path().to_path_buf())
        .without_pacer()
        .with_rpc_guard(Arc::clone(&guard))
        .with_stop(stopper.signal(), Duration::from_secs(5));
    let plan = Plan {
        probe_refusals: Vec::new(),
        id: PlanId([7; 32]),
        created_at: chrono::Utc::now(),
        config_root: ws.path().to_path_buf(),
        variables: Default::default(),
        resource_changes: vec![create("a-slow-create"), create("b-next")],
        output_changes: vec![],
        observation: Default::default(),
    };
    let mut st = empty_state();
    let run = run_plan_with_providers_resumable(&plan, &mut st, &ctx, None, None, None);
    let halt = async {
        while !guard
            .beacon
            .in_flight()
            .iter()
            .any(|f| f.op == "apply_resource_change")
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        stopper.raise();
    };
    let (outcome, ()) =
        tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(run, halt) })
            .await
            .expect("a stop ends the apply");
    assert!(!matches!(outcome, CycleOutcome::Completed { .. }));
    let kept: Vec<_> = st
        .resources
        .iter()
        .map(|r| r.instances[0].attributes["id"].clone())
        .collect();
    assert_eq!(kept, ["made-a-slow-create"]);
}
