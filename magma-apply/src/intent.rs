use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use magma_types::{Action, ProbeRefusal, ProviderInstance, ResourceAddress, ResourceChange, State};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::import_prepass::{ImportEnvironment, absorb, adoptable};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Intent {
    pub address: ResourceAddress,
    pub sent_at: DateTime<Utc>,
    #[serde(default)]
    pub prior_id: Option<String>,
}

impl Intent {
    #[must_use]
    pub fn of(address: &ResourceAddress, state: &State) -> Self {
        Self {
            address: address.clone(),
            sent_at: Utc::now(),
            prior_id: id_in(state, address),
        }
    }

    #[must_use]
    pub fn is_answered_by(&self, state: &State) -> bool {
        id_in(state, &self.address).is_some_and(|id| Some(&id) != self.prior_id.as_ref())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Made,
    NotMade,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Nothing,
    These(Vec<String>),
    NoRule(String),
    Unanswered(String),
}

#[async_trait]
pub trait PartFinder: Send + Sync {
    async fn find(&self, intent: &Intent, declared: &Value, provider: &ProviderInstance) -> Found;
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settlement {
    pub closed: Vec<ResourceAddress>,
    pub taken_in: Vec<(ResourceAddress, String)>,
    pub refused: Vec<ProbeRefusal>,
    pub unknown: Vec<(ResourceAddress, String)>,
}

impl Settlement {
    #[must_use]
    pub fn is_open(&self, address: &ResourceAddress) -> bool {
        !self.closed.contains(address) && !self.taken_in.iter().any(|(a, _)| a == address)
    }
}

#[must_use]
pub fn sends_a_create(action: Action) -> bool {
    matches!(
        action,
        Action::Create | Action::Replace | Action::DeleteThenCreate | Action::CreateThenDelete
    )
}

fn id_in(state: &State, address: &ResourceAddress) -> Option<String> {
    state
        .resources
        .iter()
        .find(|r| r.address == *address)?
        .instances
        .first()?
        .attributes
        .get("id")?
        .as_str()
        .map(str::to_string)
}

struct Declared {
    attrs: Value,
    provider: ProviderInstance,
}

fn declared(
    cfg: &magma_config::Config,
    address: &ResourceAddress,
    known: &HashMap<String, Value>,
) -> Result<Declared, String> {
    let body = cfg
        .resource_body(address)
        .ok_or("it is no longer declared, so there is nothing to look for")?;
    let (meta, mut attrs) = magma_config::split_resource_body(&address.to_string(), &body)
        .map_err(|e| e.to_string())?;
    if let Some(open) = crate::engine::unresolved_after(&mut attrs, known) {
        return Err(format!("it refers to {open}, which is not known"));
    }
    Ok(Declared {
        attrs,
        provider: meta
            .provider
            .unwrap_or_else(|| ProviderInstance::implied_by_type(&address.type_id.0)),
    })
}

fn refusal(intent: &Intent, ids: &[String], why: &str) -> ProbeRefusal {
    ProbeRefusal {
        address: intent.address.to_string(),
        matched_ids: ids.to_vec(),
        reason: format!(
            "{} was sent to be made at {} and the answer was never saved; {why}; not made again",
            intent.address,
            intent.sent_at.to_rfc3339()
        ),
    }
}

async fn take_in<E: ImportEnvironment>(
    env: &E,
    state: &mut State,
    address: &ResourceAddress,
    id: &str,
    what: &Declared,
) -> Result<(), String> {
    let instances = env
        .import_resource_state(&address.type_id.0, id, &what.provider)
        .await?;
    let chosen = adoptable(address, &instances).ok_or("the import returned no usable state")?;
    let change = ResourceChange {
        address: address.clone(),
        action: Action::Create,
        before: None,
        after: Some(what.attrs.clone()),
        reasons: Vec::new(),
        meta: Default::default(),
    };
    crate::natural_id::verify_identity(&change, Some(&what.attrs), &chosen.attributes).map_err(
        |m| {
            format!(
                "`{}` differs: declared {:?}, found {:?}",
                m.attr, m.planned, m.imported
            )
        },
    )?;
    absorb(state, address, chosen, &what.provider);
    Ok(())
}

enum Step {
    Closed,
    TakenIn(String),
    Refused(ProbeRefusal),
    Unknown(String),
}

async fn settle_one<E: ImportEnvironment>(
    env: &E,
    finder: &dyn PartFinder,
    cfg: &magma_config::Config,
    known: &HashMap<String, Value>,
    state: &mut State,
    intent: &Intent,
) -> Step {
    if intent.is_answered_by(state) {
        return Step::Closed;
    }
    let what = match declared(cfg, &intent.address, known) {
        Ok(what) => what,
        Err(why) => return Step::Unknown(why),
    };
    let found = finder.find(intent, &what.attrs, &what.provider).await;
    let old = id_in(state, &intent.address);
    match found {
        Found::NoRule(why) => Step::Unknown(why),
        Found::Unanswered(why) => {
            Step::Refused(refusal(intent, &[], &format!("the lookup failed ({why})")))
        }
        Found::Nothing => Step::Closed,
        Found::These(ids) => {
            let new: Vec<String> = ids
                .into_iter()
                .filter(|id| Some(id) != old.as_ref())
                .collect();
            match (new.as_slice(), old) {
                ([], _) => Step::Closed,
                ([id], None) => match take_in(env, state, &intent.address, id, &what).await {
                    Ok(()) => Step::TakenIn(id.clone()),
                    Err(why) => {
                        let why = format!("{id} matches but could not be taken in ({why})");
                        Step::Refused(refusal(intent, &new, &why))
                    }
                },
                _ => {
                    let why = format!("{} match: {}", new.len(), new.join(", "));
                    Step::Refused(refusal(intent, &new, &why))
                }
            }
        }
    }
}

pub async fn settle<E: ImportEnvironment>(
    env: &E,
    finder: &dyn PartFinder,
    cfg: &magma_config::Config,
    variables: &std::collections::BTreeMap<String, Value>,
    state: &mut State,
    open: &[Intent],
) -> Settlement {
    let mut out = Settlement::default();
    let mut waiting: Vec<&Intent> = open.iter().collect();
    while !waiting.is_empty() {
        let mut known = match cfg.resolution_map(state) {
            Ok(known) => known,
            Err(e) => {
                out.unknown.extend(
                    waiting
                        .into_iter()
                        .map(|i| (i.address.clone(), e.to_string())),
                );
                return out;
            }
        };
        magma_config::insert_variables_into_resolution_map(&mut known, variables);
        let before = out.taken_in.len();
        let mut unknown = Vec::new();
        for intent in std::mem::take(&mut waiting) {
            match settle_one(env, finder, cfg, &known, state, intent).await {
                Step::Closed => out.closed.push(intent.address.clone()),
                Step::TakenIn(id) => out.taken_in.push((intent.address.clone(), id)),
                Step::Refused(r) => out.refused.push(r),
                Step::Unknown(why) => unknown.push((intent, why)),
            }
        }
        if out.taken_in.len() > before {
            waiting = unknown.into_iter().map(|(i, _)| i).collect();
        } else {
            out.unknown
                .extend(unknown.into_iter().map(|(i, why)| (i.address.clone(), why)));
        }
    }
    for (address, id) in &out.taken_in {
        tracing::info!(%address, %id, "a part whose answer was never saved is taken in");
    }
    for (address, why) in &out.unknown {
        tracing::warn!(%address, %why, "a create was sent and its answer never saved; look for a leftover");
    }
    out
}
