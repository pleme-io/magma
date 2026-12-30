use std::collections::{HashMap, HashSet};

use magma_config::Config;
use magma_types::{Action, Plan, ResourceAddress, ResourceChange, ResourceKind, State};
use serde_json::Value;

use super::{ApplyContext, RefreshReport, Registry, read_data_source_one, resolve_change};

pub(super) async fn read_data(
    cfg: &Config,
    state: &State,
    ctx: &ApplyContext,
    report: &mut RefreshReport,
) -> Result<HashMap<ResourceAddress, Value>, magma_plan::PlanError> {
    let mut reads = HashMap::new();
    let mut failed: HashSet<ResourceAddress> = HashSet::new();
    let mut registry = Registry::new(ctx);
    loop {
        let plan = magma_plan::plan_with_reads(cfg, state, &reads)?;
        let known = known_values(cfg, state, ctx, &reads)?;
        let ready: Vec<ResourceChange> = plan
            .resource_changes
            .iter()
            .filter(|c| is_unread(c) && !reads.contains_key(&c.address))
            .filter(|c| !failed.contains(&c.address) && is_settled(c, &plan, &reads))
            .filter_map(|c| {
                let (resolved, unresolved) = resolve_change(c, &known);
                unresolved.is_empty().then_some(resolved)
            })
            .collect();
        if ready.is_empty() {
            report.data_read = reads.len();
            report.data_unread = plan
                .resource_changes
                .iter()
                .filter(|c| is_unread(c) && !reads.contains_key(&c.address))
                .count();
            return Ok(reads);
        }
        for change in ready {
            if let Some(beacon) = ctx.progress() {
                beacon.note_subject(change.address.to_string());
            }
            match read_data_source_one(&change, &mut registry).await {
                Ok(answer) => {
                    reads.insert(change.address, answer);
                }
                Err(e) => {
                    tracing::warn!(
                        address = %change.address,
                        error = %e,
                        "magma plan: a data source did not answer, what refers to it plans as changed"
                    );
                    failed.insert(change.address);
                }
            }
        }
    }
}

fn known_values(
    cfg: &Config,
    state: &State,
    ctx: &ApplyContext,
    reads: &HashMap<ResourceAddress, Value>,
) -> Result<HashMap<String, Value>, magma_plan::PlanError> {
    let mut known = cfg.resolution_map(state)?;
    magma_config::insert_variables_into_resolution_map(&mut known, &ctx.variables);
    for (address, answer) in reads {
        magma_config::insert_into_resolution_map(&mut known, address, answer);
    }
    Ok(known)
}

fn is_unread(change: &ResourceChange) -> bool {
    change.address.kind == ResourceKind::Data
        && change.action == Action::Read
        && change.after.is_some()
}

fn is_settled(
    change: &ResourceChange,
    plan: &Plan,
    reads: &HashMap<ResourceAddress, Value>,
) -> bool {
    let referred = change
        .after
        .iter()
        .flat_map(magma_config::collect_refs)
        .filter_map(|r| magma_types::ref_address(&r));
    referred
        .chain(change.meta.depends_on.iter().cloned())
        .all(|address| {
            reads.contains_key(&address)
                || plan
                    .resource_changes
                    .iter()
                    .filter(|c| c.address == address)
                    .all(|c| c.action == Action::NoOp)
        })
}

#[cfg(test)]
mod tests;
