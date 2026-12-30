use std::collections::{HashMap, HashSet};

use magma_types::{Action, ResourceAddress, ResourceChange, ResourceKind};

pub(super) type Late<'a> = HashMap<ResourceAddress, &'a ResourceChange>;

pub(super) fn referred(change: &ResourceChange) -> Vec<ResourceAddress> {
    change
        .after
        .iter()
        .flat_map(magma_config::collect_refs)
        .filter_map(|r| address_of(&r))
        .chain(change.meta.depends_on.iter().cloned())
        .collect()
}

fn address_of(reference: &str) -> Option<ResourceAddress> {
    let mut segments: Vec<&str> = reference.split('.').collect();
    let mut head = 0;
    while segments.get(head) == Some(&"module") {
        head += 2;
    }
    if segments.get(head) != Some(&"data") {
        return magma_types::ref_address(reference);
    }
    segments.remove(head);
    magma_types::ref_address(&segments.join(".")).map(|address| ResourceAddress {
        kind: ResourceKind::Data,
        ..address
    })
}

pub(super) fn in_reading_order<'a>(datas: &[&'a ResourceChange]) -> Vec<&'a ResourceChange> {
    let mut waiting: Vec<&ResourceChange> = datas.to_vec();
    let mut ordered = Vec::with_capacity(datas.len());
    while !waiting.is_empty() {
        let open: HashSet<ResourceAddress> = waiting.iter().map(|c| c.address.clone()).collect();
        let (ready, rest): (Vec<_>, Vec<_>) = waiting.iter().copied().partition(|c| {
            !referred(c)
                .iter()
                .any(|a| *a != c.address && open.contains(a))
        });
        if ready.is_empty() {
            ordered.extend(rest);
            break;
        }
        ordered.extend(ready);
        waiting = rest;
    }
    ordered
}

pub(super) fn late<'a>(datas: &[&'a ResourceChange], pending: &[&ResourceChange]) -> Late<'a> {
    let mut unsettled: HashSet<ResourceAddress> = pending
        .iter()
        .filter(|c| !matches!(c.action, Action::Delete | Action::Forget | Action::NoOp))
        .map(|c| c.address.clone())
        .collect();
    let mut late = Late::new();
    for data in in_reading_order(datas) {
        if data.action == Action::Read && referred(data).iter().any(|a| unsettled.contains(a)) {
            unsettled.insert(data.address.clone());
            late.insert(data.address.clone(), data);
        }
    }
    late
}

pub(super) fn needed_by<'a>(change: &ResourceChange, late: &Late<'a>) -> Vec<&'a ResourceChange> {
    let mut found: Late<'a> = Late::new();
    let mut open = referred(change);
    while let Some(address) = open.pop() {
        if let Some(data) = late.get(&address) {
            if found.insert(address, data).is_none() {
                open.extend(referred(data));
            }
        }
    }
    let mut found: Vec<&ResourceChange> = found.into_values().collect();
    found.sort_by_key(|c| c.address.to_string());
    in_reading_order(&found)
}

pub(super) fn edges(
    pending: &[&ResourceChange],
    late: &Late<'_>,
) -> Vec<(ResourceAddress, ResourceAddress)> {
    let known: HashSet<&ResourceAddress> = pending.iter().map(|c| &c.address).collect();
    pending
        .iter()
        .flat_map(|c| {
            needed_by(c, late)
                .into_iter()
                .flat_map(referred)
                .filter(|a| known.contains(a) && *a != c.address)
                .map(|a| (c.address.clone(), a))
        })
        .collect()
}

#[cfg(test)]
mod tests;
