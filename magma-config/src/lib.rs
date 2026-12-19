//! magma-config — Terraform JSON → typed `magma_types::Config`
//! conversion + the small `${resource.attribute}` interpolation
//! resolver needed for Pangea-rendered JSON.
//!
//! Magma does **not** implement HCL. The full HCL2 expression language,
//! the ~150-function library, dynamic blocks, etc. are out of scope. Pangea Ruby evaluates all HCL-equivalent
//! expressions at render time; magma sees only flat resource definitions
//! plus the narrow `${aws_vpc.main.id}` style references that Terraform
//! resolves at apply time using state data.
//!
//! This crate owns:
//!
//! 1. **JSON → typed Config** — parses the rendered Terraform JSON
//!    surface (`resource`, `data`, `output`, `module`, `provider`, `terraform`
//!    top-level blocks) into typed magma-types values.
//! 2. **Interpolation resolver** — given a `${a.b.c}` string and a state
//!    map, resolves to a concrete value. The state map is built by
//!    `magma-state`; the resolver is called during plan/apply.

use std::collections::{BTreeMap, HashMap};

use magma_types::{
    DependencyNode, ProviderInstance, ProviderInstanceError, ProviderReference, Ref, Resource,
    ResourceAddress, ResourceEdge, ResourceError, ResourceKind, ResourceMeta, ResourceTypeId,
    State,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

// ── Errors ─────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("malformed Terraform JSON: {0}")]
    Malformed(String),
    #[error("unknown interpolation reference: {0:?}")]
    UnknownReference(String),
    #[error("serialization: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("moved block: {0}")]
    Moved(String),
    /// A `provider = …` meta-argument magma cannot read. See
    /// [`magma_types::ProviderInstanceError`] — a malformed reference,
    /// not a valid one magma declines to honour.
    #[error("resource `{address}`: {source}")]
    ProviderMeta {
        address: String,
        #[source]
        source: ProviderInstanceError,
    },
    /// A resource names a provider instance this configuration declares
    /// no block for.
    ///
    /// **This replaces the blanket refusal of every alias, and it is the
    /// gate that lets the rest be honoured.** An alias exists precisely
    /// to name a NON-default account or region; resolving an undeclared
    /// one to the default instance is the original defect — real
    /// infrastructure in the wrong account, reported as success. The
    /// default instance is exempt: a resource declaring `provider =
    /// "aws"` with no `provider "aws" {}` block is what almost every
    /// config in the field looks like, and terraform reads it as "the
    /// default instance, configured from the environment".
    #[error(
        "resource `{address}`: `provider = \"{instance}\"` names an aliased provider instance \
         this configuration does not declare (declared: {declared}). An alias exists to name a \
         DIFFERENT account or region than the default, so resolving it to the default instance \
         would apply this resource somewhere other than where it says. Declare \
         `provider \"{name}\" {{ alias = \"{alias}\" … }}` or drop the alias."
    )]
    UndeclaredProviderInstance {
        address: String,
        instance: String,
        name: String,
        alias: String,
        declared: String,
    },
    /// A `provider` entry in the Terraform JSON container was not shaped
    /// the way Terraform defines it.
    #[error("provider `{name}`: {detail}")]
    MalformedProviderBlock { name: String, detail: String },
    /// A `provider` container key is not a usable provider local name.
    #[error("provider block `{name}`: {source}")]
    ProviderBlockName {
        name: String,
        #[source]
        source: ProviderInstanceError,
    },
    /// Two `provider` blocks declare one instance. In a `HashMap`-keyed
    /// container the second silently replaced the first; here it is
    /// refused, because which of the two configures the provider would
    /// otherwise be decided by iteration order.
    #[error(
        "duplicate provider instance `{instance}`: two provider blocks declare it, and only \
         one can configure the provider"
    )]
    DuplicateProviderInstance { instance: String },
    /// A meta-argument magma recognises but does not implement.
    /// Refused, never ignored — see [`split_resource_body`].
    #[error(
        "resource `{address}`: the `{key}` meta-argument is not implemented by magma. \
         {consequence} Refusing rather than applying a configuration whose declared \
         meaning magma cannot honour."
    )]
    UnimplementedMeta {
        address: String,
        key: &'static str,
        consequence: &'static str,
    },
    /// A meta-argument was present but not shaped the way Terraform
    /// defines it (`provider` must be a string, `depends_on` a list of
    /// address strings).
    #[error("resource `{address}`: malformed `{key}` meta-argument: {detail}")]
    MalformedMeta {
        address: String,
        key: &'static str,
        detail: String,
    },
    /// A typed [`Resource`] could not be built from a parsed block, or a
    /// caller handed [`Config::from_resources`] one that was already
    /// invalid.
    #[error(transparent)]
    Resource(#[from] ResourceError),
    #[error("variable `{name}` is declared with no default and no value was supplied for it")]
    MissingVariable { name: String },
    #[error(
        "a value was supplied for variable `{name}`, which this configuration does not \
         declare; declare it in a `variable` block or remove the supplied value"
    )]
    UndeclaredVariable { name: String },
    #[error("`{reference}` names variable `{name}`, which this configuration does not declare")]
    UndeclaredVariableReference { name: String, reference: String },
    #[error("the value supplied for variable `{name}` is not convertible to type `{expected}`")]
    VariableType { name: String, expected: String },
    /// [`Config::from_resources`] was handed an address the Terraform
    /// JSON container structurally cannot hold — see that method's doc.
    #[error(
        "resource `{address}`: {detail} \
         magma's Terraform JSON container cannot represent it, so accepting it here \
         would silently drop the part it cannot hold. Refusing instead."
    )]
    UnrepresentableAddress { address: String, detail: String },
    /// Two declared resources share one `(kind, type, name)` slot. In the
    /// JSON container the second would overwrite the first with no error.
    #[error(
        "duplicate resource address `{address}`: two declarations occupy one slot. \
         The Terraform JSON container is a map, so one would silently replace the other."
    )]
    DuplicateAddress { address: String },
    /// A typed [`magma_types::Ref`] names a resource this configuration
    /// does not declare.
    #[error(
        "resource `{address}`: the reference `{reference}` targets `{target}`, which this \
         configuration does not declare. Nothing would apply it, so the reference resolves \
         to nothing and orders against nothing. This is the check a reference spelled as a \
         string could never get: a mistyped `${{…}}` is not a parse error, it is a \
         dependency edge that silently is not there — and the resource applies early, \
         against a prerequisite that does not exist yet."
    )]
    DanglingReference {
        address: String,
        reference: String,
        target: String,
    },
}

// ── Top-level config (Pangea-rendered + tiny subset) ──────────────

/// The typed image of a Pangea-rendered Terraform JSON workspace.
/// Field renames preserve the Terraform JSON singular-form keys
/// (`resource`, `provider`, `output`, `module`) while exposing
/// idiomatic plural identifiers in Rust.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub terraform: TerraformBlock,
    /// The declared provider INSTANCES, keyed by typed
    /// [`ProviderInstance`] — `(name, alias)`, never a flattened
    /// `"aws.us_east_2"` string.
    ///
    /// **This key is the root of alias support.** A `HashMap<String, _>`
    /// keyed by bare provider name structurally cannot hold two blocks
    /// for one provider, so a multi-region or multi-account estate could
    /// not be *expressed*, let alone applied — which is why an aliased
    /// `provider = …` meta-argument was refused at the boundary rather
    /// than honoured. The key had to change before anything downstream
    /// could.
    ///
    /// The Terraform JSON container is unchanged in both directions —
    /// see [`provider_blocks`] for the two shapes (`{aws: {…}}` for a
    /// provider with one instance, `{aws: [{…}, {alias: …, …}]}` for one
    /// with several) and for why a config that declares no alias
    /// serializes byte-identically to what the `HashMap` emitted.
    #[serde(default, rename = "provider", with = "provider_blocks")]
    pub providers: BTreeMap<ProviderInstance, ProviderConfig>,
    /// `resource: { aws_vpc: { foo: { ... } } }`
    #[serde(default, rename = "resource")]
    pub resources: HashMap<String, HashMap<String, serde_json::Value>>,
    /// `data: { aws_caller_identity: { current: { ... } } }`
    #[serde(default)]
    pub data: HashMap<String, HashMap<String, serde_json::Value>>,
    #[serde(default, rename = "output")]
    pub outputs: HashMap<String, OutputDecl>,
    #[serde(
        default,
        rename = "variable",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub variables: BTreeMap<String, VariableDecl>,
    #[serde(skip)]
    bound_variables: Option<BTreeMap<String, serde_json::Value>>,
    /// Module calls — we don't process module SOURCES (Pangea Ruby owns
    /// module expansion), but module BLOCKS in rendered JSON are still
    /// represented for graph + output tracking.
    #[serde(default, rename = "module")]
    pub modules: HashMap<String, serde_json::Value>,
    /// Typed references carried by resources declared through
    /// [`Config::from_resources`], keyed by rendered address.
    ///
    /// **`#[serde(skip)]`, and that is the whole point.** The Terraform
    /// JSON container has no slot for a typed reference — a reference
    /// survives it as the rendered `${…}` string and nothing else. Rather
    /// than let the typed door silently degrade on the way through,
    /// `from_resources` parks its references here and `resources_typed`
    /// hands them back, so the documented round trip
    /// `from_resources(rs)?.resources_typed()? == rs` keeps holding for
    /// everything `from_resources` accepts.
    ///
    /// Skipped from serde in both directions, so
    /// [`Config::from_json`](Config::from_json) reads exactly what it
    /// read before and a serialized `Config` carries exactly the fields
    /// it carried before. A `Config` that has been through JSON therefore
    /// has an empty table and its resources take the scanning path —
    /// which yields the same edges (that is `Resource`'s invariant 2), so
    /// the degradation is in the typing, never in the graph.
    #[serde(skip)]
    typed_refs: HashMap<String, Vec<Ref>>,
    /// Top-level `moved` blocks: `[{"from": "type.old", "to": "type.new"}]`.
    /// Read through [`Config::moves`], which types and validates them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moved: Vec<MovedBlock>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub module_scoped: BTreeMap<String, ModuleTables>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleTables {
    #[serde(default, rename = "resource")]
    pub resources: HashMap<String, HashMap<String, serde_json::Value>>,
    #[serde(default)]
    pub data: HashMap<String, HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovedBlock {
    pub from: String,
    pub to: String,
}

fn moved_address(raw: &str) -> Result<ResourceAddress, ConfigError> {
    let mut parts = raw.split('.');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(ty), Some(name), None)
            if !ty.is_empty()
                && !name.is_empty()
                && ty != "data"
                && ty != "module"
                && !name.contains('[') =>
        {
            Ok(ResourceAddress {
                module: Default::default(),
                kind: ResourceKind::Managed,
                type_id: ResourceTypeId(ty.to_string()),
                name: name.to_string(),
                key: None,
            })
        }
        _ => Err(ConfigError::Moved(format!(
            "`{raw}` is not a root-module managed resource address (type.name)"
        ))),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TerraformBlock {
    #[serde(default)]
    pub required_providers: HashMap<String, RequiredProvider>,
    #[serde(default)]
    pub backend: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub required_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequiredProvider {
    pub source: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderConfig {
    #[serde(flatten)]
    pub fields: HashMap<String, serde_json::Value>,
}

impl ProviderConfig {
    /// The provider attributes of one `provider` block — everything
    /// except [`provider_blocks::ALIAS_KEY`], which names the instance
    /// rather than configuring it.
    #[must_use]
    fn from_fields(fields: serde_json::Map<String, serde_json::Value>) -> Self {
        Self {
            fields: fields.into_iter().collect(),
        }
    }
}

/// Terraform JSON's `provider` container ⇄ a map keyed by typed
/// [`ProviderInstance`].
///
/// Terraform writes a provider's instances one of two ways, and which
/// one is not a semantic difference — it is only whether there is more
/// than one block to hold:
///
/// ```json
/// "provider": { "aws": { "region": "us-east-1" } }
/// "provider": { "aws": [ { "region": "us-east-1" },
///                        { "alias": "us_east_2", "region": "us-east-2" } ] }
/// ```
///
/// **Byte-identity for every current consumer.** Each consumer authors
/// JSON today, and none of them can declare a second instance — the
/// `HashMap<String, ProviderConfig>` this replaces had no slot for one.
/// So every config in the field has exactly one instance per provider,
/// and this module emits the OBJECT form for exactly that case: the same
/// bytes, key for key. The list form appears only once a config declares
/// something the old type could not represent at all.
///
/// `alias` is lifted out of the block because it is not a provider
/// attribute — it is the block's identity. Handing it to
/// `ConfigureProvider` alongside `region` would make it drift the same
/// way the `provider` meta-argument did before `2e418ca`. It is written
/// back on serialize, so the round trip is lossless.
mod provider_blocks {
    use std::collections::BTreeMap;

    use magma_types::ProviderInstance;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

    use super::{ConfigError, ProviderConfig};

    /// The one key inside a `provider` block that names the instance
    /// instead of configuring it.
    pub(super) const ALIAS_KEY: &str = "alias";

    type Blocks = BTreeMap<ProviderInstance, ProviderConfig>;

    pub(super) fn serialize<S: Serializer>(map: &Blocks, s: S) -> Result<S::Ok, S::Error> {
        // Group by local name. The source map is a `BTreeMap` keyed by
        // `(name, alias)` with `None` ordering first, so each group is
        // already default-instance-first.
        let mut by_name: BTreeMap<&str, Vec<serde_json::Value>> = BTreeMap::new();
        for (instance, config) in map {
            by_name
                .entry(instance.name())
                .or_default()
                .push(block_value(instance, config).map_err(ser::Error::custom)?);
        }

        let mut out = serde_json::Map::with_capacity(by_name.len());
        for (name, mut blocks) in by_name {
            // ONE instance ⇒ the object form. This is the branch every
            // config in the field takes, and it is what makes the
            // serialized container byte-identical to the pre-alias one.
            let value = if blocks.len() == 1 {
                blocks.remove(0)
            } else {
                serde_json::Value::Array(blocks)
            };
            out.insert(name.to_string(), value);
        }
        serde_json::Value::Object(out).serialize(s)
    }

    /// One `provider` block as JSON: its attributes, plus the `alias` key
    /// when the instance has one. Every value is constructed, never
    /// `format!`ed (★★ TYPED EMISSION).
    fn block_value(
        instance: &ProviderInstance,
        config: &ProviderConfig,
    ) -> Result<serde_json::Value, ConfigError> {
        let mut block = match serde_json::to_value(config)? {
            serde_json::Value::Object(o) => o,
            other => {
                return Err(ConfigError::Malformed(format!(
                    "provider `{instance}` config serialized as {}, not an object",
                    super::kind_of(&other),
                )));
            }
        };
        if let Some(alias) = instance.alias() {
            block.insert(
                ALIAS_KEY.to_string(),
                serde_json::Value::String(alias.to_string()),
            );
        }
        Ok(serde_json::Value::Object(block))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Blocks, D::Error> {
        let raw = BTreeMap::<String, serde_json::Value>::deserialize(d)?;
        let mut out = Blocks::new();
        for (name, value) in raw {
            let blocks = match value {
                serde_json::Value::Object(o) => vec![o],
                serde_json::Value::Array(items) => items
                    .into_iter()
                    .map(|item| match item {
                        serde_json::Value::Object(o) => Ok(o),
                        other => Err(ConfigError::MalformedProviderBlock {
                            name: name.clone(),
                            detail: {
                                let mut s =
                                    String::from("a provider block must be an object, found ");
                                s.push_str(super::kind_of(&other));
                                s
                            },
                        }),
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(de::Error::custom)?,
                other => {
                    return Err(de::Error::custom(ConfigError::MalformedProviderBlock {
                        name,
                        detail: {
                            let mut s = String::from(
                                "a provider entry must be one block object or a list of them, \
                                 found ",
                            );
                            s.push_str(super::kind_of(&other));
                            s
                        },
                    }));
                }
            };
            for mut block in blocks {
                let alias = match block.remove(ALIAS_KEY) {
                    None => None,
                    Some(serde_json::Value::String(a)) => Some(a),
                    Some(other) => {
                        return Err(de::Error::custom(ConfigError::MalformedProviderBlock {
                            name,
                            detail: {
                                let mut s = String::from("`alias` must be a string, found ");
                                s.push_str(super::kind_of(&other));
                                s
                            },
                        }));
                    }
                };
                let instance = match alias {
                    Some(a) => ProviderInstance::aliased(&name, a),
                    None => ProviderInstance::default_instance(&name),
                }
                .map_err(|source| {
                    de::Error::custom(ConfigError::ProviderBlockName {
                        name: name.clone(),
                        source,
                    })
                })?;
                if out
                    .insert(instance.clone(), ProviderConfig::from_fields(block))
                    .is_some()
                {
                    return Err(de::Error::custom(ConfigError::DuplicateProviderInstance {
                        instance: instance.to_string(),
                    }));
                }
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariableDecl {
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_constraint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullable: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputDecl {
    pub value: serde_json::Value,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub description: Option<String>,
}

impl Config {
    /// Parse a rendered Terraform JSON `serde_json::Value` into a typed
    /// `Config`. Accepts the top-level shape that Pangea's renderer +
    /// `tofu show -json` both emit.
    pub fn from_json(v: serde_json::Value) -> Result<Self, ConfigError> {
        let config: Self = serde_json::from_value(v).map_err(ConfigError::from)?;
        for prefix in config.module_scoped.keys() {
            match magma_types::ModulePath::parse_prefix(prefix) {
                Some(path) if !path.is_root() => {}
                _ => {
                    return Err(ConfigError::Malformed(format!(
                        "module_scoped key `{prefix}` is not a module.<name>[.module.<name>]* path"
                    )))
                }
            }
        }
        config.moves()?;
        Ok(config)
    }

    pub fn bind_variables(
        mut self,
        supplied: BTreeMap<String, serde_json::Value>,
    ) -> Result<Self, ConfigError> {
        if let Some(name) = supplied.keys().find(|n| !self.variables.contains_key(*n)) {
            return Err(ConfigError::UndeclaredVariable { name: name.clone() });
        }
        self.check_variable_references()?;
        let mut bound = BTreeMap::new();
        for (name, value) in supplied {
            let decl = &self.variables[&name];
            let converted = convert_variable(&name, decl.type_constraint.as_deref(), value)?;
            bound.insert(name, converted);
        }
        self.bound_variables = Some(bound);
        self.variable_values()?;
        Ok(self)
    }

    pub fn variable_values(&self) -> Result<BTreeMap<String, serde_json::Value>, ConfigError> {
        let bound = self.bound_variables.as_ref();
        self.variables
            .iter()
            .map(|(name, decl)| {
                bound
                    .and_then(|b| b.get(name))
                    .or(decl.default.as_ref())
                    .cloned()
                    .map(|v| (name.clone(), v))
                    .ok_or_else(|| ConfigError::MissingVariable { name: name.clone() })
            })
            .collect()
    }

    pub fn sensitive_variables(&self) -> std::collections::BTreeSet<String> {
        self.variables
            .iter()
            .filter(|(_, d)| d.sensitive)
            .map(|(n, _)| n.clone())
            .collect()
    }

    pub fn resolution_map(
        &self,
        state: &State,
    ) -> Result<HashMap<String, serde_json::Value>, ConfigError> {
        let mut map = state_resolution_map(state);
        insert_variables_into_resolution_map(&mut map, &self.variable_values()?);
        Ok(map)
    }

    fn check_variable_references(&self) -> Result<(), ConfigError> {
        let bodies = self
            .resources
            .values()
            .chain(self.data.values())
            .flat_map(HashMap::values)
            .chain(self.outputs.values().map(|o| &o.value))
            .chain(self.modules.values())
            .chain(
                self.module_scoped
                    .values()
                    .flat_map(|t| t.resources.values().chain(t.data.values()))
                    .flat_map(HashMap::values),
            );
        for body in bodies {
            for reference in collect_refs(body) {
                if let Some(rest) = reference.strip_prefix("var.") {
                    let name = rest.split(['.', '[']).next().unwrap_or(rest).to_string();
                    if !self.variables.contains_key(&name) {
                        return Err(ConfigError::UndeclaredVariableReference {
                            name,
                            reference: format!("${{{reference}}}"),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// The typed `moved` blocks. Each `to` must be a resource this
    /// configuration declares, and no `from` may still be declared, so a
    /// move can never point state at nothing or shadow a live resource.
    pub fn moves(&self) -> Result<Vec<magma_types::Moved>, ConfigError> {
        let declared: std::collections::HashSet<ResourceAddress> =
            self.resource_addresses().collect();
        self.moved
            .iter()
            .map(|b| {
                let from = moved_address(&b.from)?;
                let to = moved_address(&b.to)?;
                if !declared.contains(&to) {
                    return Err(ConfigError::Moved(format!(
                        "target `{}` is not declared",
                        b.to
                    )));
                }
                if declared.contains(&from) {
                    return Err(ConfigError::Moved(format!(
                        "source `{}` is still declared",
                        b.from
                    )));
                }
                Ok(magma_types::Moved { from, to })
            })
            .collect()
    }

    /// Iterate all `ResourceAddress`es declared by this config.
    pub fn resource_addresses(&self) -> impl Iterator<Item = ResourceAddress> + '_ {
        let managed = self.resources.iter().flat_map(|(type_name, by_name)| {
            by_name.keys().map(move |n| ResourceAddress {
                module: Default::default(),
                kind: ResourceKind::Managed,
                type_id: ResourceTypeId(type_name.clone()),
                name: n.clone(),
                key: None,
            })
        });
        let data = self.data.iter().flat_map(|(type_name, by_name)| {
            by_name.keys().map(move |n| ResourceAddress {
                module: Default::default(),
                kind: ResourceKind::Data,
                type_id: ResourceTypeId(type_name.clone()),
                name: n.clone(),
                key: None,
            })
        });
        let scoped = self.module_scoped.iter().flat_map(|(prefix, tables)| {
            let module = magma_types::ModulePath::parse_prefix(prefix).unwrap_or_default();
            let managed = tables.resources.iter().flat_map({
                let module = module.clone();
                move |(type_name, by_name)| {
                    let module = module.clone();
                    by_name.keys().map(move |n| ResourceAddress {
                        module: module.clone(),
                        kind: ResourceKind::Managed,
                        type_id: ResourceTypeId(type_name.clone()),
                        name: n.clone(),
                        key: None,
                    })
                }
            });
            let data = tables.data.iter().flat_map(move |(type_name, by_name)| {
                let module = module.clone();
                by_name.keys().map(move |n| ResourceAddress {
                    module: module.clone(),
                    kind: ResourceKind::Data,
                    type_id: ResourceTypeId(type_name.clone()),
                    name: n.clone(),
                    key: None,
                })
            });
            managed.chain(data)
        });
        managed.chain(data).chain(scoped)
    }

    /// The raw declared body for one address — the managed table for a
    /// managed resource, the `data` table for a data source.
    ///
    /// Public and here rather than private in each consumer: `magma-plan`
    /// carried its own copy (`lookup_config_value`) and so did this
    /// crate's typed door, which is two chances for the kind-to-table
    /// mapping to disagree about where a data source lives.
    #[must_use]
    pub fn resource_body(&self, address: &ResourceAddress) -> Option<serde_json::Value> {
        if !address.module.is_root() {
            let tables = self.module_scoped.get(&address.module.prefix())?;
            let table = match address.kind {
                ResourceKind::Data => &tables.data,
                _ => &tables.resources,
            };
            return table
                .get(&address.type_id.0)
                .and_then(|by_name| by_name.get(&address.name))
                .cloned();
        }
        let table = match address.kind {
            ResourceKind::Data => &self.data,
            _ => &self.resources,
        };
        table
            .get(&address.type_id.0)
            .and_then(|by_name| by_name.get(&address.name))
            .cloned()
    }

    /// Lower this config to typed [`Resource`] nodes — the SECOND door's
    /// currency, produced by the FIRST door.
    ///
    /// This is what makes the two doors one door. [`Config::from_json`]
    /// stays the shipped path and is not touched; this method reads it
    /// and hands back exactly the node type a Rust front end constructs
    /// directly. So there is no "JSON dialect" and "typed dialect" with
    /// their own semantics — there is one node type, and JSON is one way
    /// to arrive at it.
    ///
    /// Meta-arguments are split out per [`split_resource_body`], which
    /// means the same refusals apply: a `count`, a `lifecycle` — and, via
    /// [`Config::check_provider_instance`], a `provider` naming an aliased
    /// instance this configuration does not declare — all stop here rather
    /// than being dropped.
    ///
    /// Order is deterministic — sorted by rendered address — because the
    /// underlying `HashMap` iteration order is not, and a dependency
    /// graph built from an unordered node list has unstable (though
    /// equally correct) wave contents.
    pub fn resources_typed(&self) -> Result<Vec<Resource>, ConfigError> {
        let mut out = Vec::new();
        for address in self.resource_addresses() {
            let label = address.to_string();
            let body = self.resource_body(&address);
            let (meta, attrs) = match body {
                Some(b) => split_resource_body(&label, &b)?,
                None => (ResourceMeta::default(), serde_json::Value::Null),
            };
            // A declared provider instance must be one this config
            // actually configures. `split_resource_body` cannot check it
            // — it sees one block, not the workspace — so the check lives
            // here, where the whole config is in hand.
            self.check_provider_instance(&label, &meta)?;
            let refs = self.typed_refs.get(&label).cloned().unwrap_or_default();
            out.push(
                Resource::new(address, attrs)?
                    .with_meta(meta)
                    .with_refs(refs)?,
            );
        }
        out.sort_by_key(|r| r.address.to_string());
        Ok(out)
    }

    /// Raise typed [`Resource`] nodes into a `Config` — the second door.
    ///
    /// A front end in another dialect builds `Resource` values in Rust
    /// and gets a `Config` it can hand to `magma_plan::plan`, with no
    /// Terraform JSON text authored, parsed or emitted anywhere.
    ///
    /// **Fidelity is guaranteed by refusal, not by hope.** The container
    /// this fills is Terraform-JSON-shaped: `{type → {name → body}}`. It
    /// has nowhere to put a module path, an instance key, or a kind other
    /// than managed/data, and the `depends_on` strings it holds are
    /// re-parsed by [`split_resource_body`] on the way back out. So every
    /// address — the resource's own and each of its dependencies — is
    /// checked against what the container can actually hold, and anything
    /// it cannot is refused here. The round trip
    /// `from_resources(rs)?.resources_typed()? == rs` therefore holds for
    /// every input this accepts, which is the property a front end needs
    /// and the one a silent truncation would break.
    ///
    /// These refusals are magma's *documented* bounds surfacing at the
    /// boundary, not new limits: magma does not expand modules and does
    /// not implement `count`/`for_each` (so no instance keys).
    pub fn from_resources(
        resources: impl IntoIterator<Item = Resource>,
    ) -> Result<Self, ConfigError> {
        let resources: Vec<Resource> = resources.into_iter().collect();
        let mut config = Self::default();
        for r in &resources {
            let slot = container_slot(&r.address)?;
            for dep in &r.meta.depends_on {
                // A dependency address survives only as a string that
                // `parse_depends_on_entry` must be able to read back.
                container_slot(dep)?;
            }
            let body = meta_into_body(r)?;
            let by_name = match slot.0 {
                ResourceKind::Data => &mut config.data,
                _ => &mut config.resources,
            }
            .entry(slot.1)
            .or_default();
            if by_name.insert(slot.2, body).is_some() {
                return Err(ConfigError::DuplicateAddress {
                    address: r.address.to_string(),
                });
            }
            if !r.refs().is_empty() {
                config
                    .typed_refs
                    .insert(r.address.to_string(), r.refs().to_vec());
            }
        }
        // Every typed reference must name something this configuration
        // declares. See `ConfigError::DanglingReference`.
        for r in &resources {
            for reference in r.refs() {
                if !config.declares(reference.target()) {
                    return Err(ConfigError::DanglingReference {
                        address: r.address.to_string(),
                        reference: reference.to_string(),
                        target: reference.target().to_string(),
                    });
                }
            }
        }
        Ok(config)
    }

    /// Does this config declare `address` — is there a body in the slot
    /// it occupies?
    #[must_use]
    fn declares(&self, address: &ResourceAddress) -> bool {
        let table = match address.kind {
            ResourceKind::Data => &self.data,
            _ => &self.resources,
        };
        table
            .get(&address.type_id.0)
            .is_some_and(|by_name| by_name.contains_key(&address.name))
    }

    /// Provider references declared by the `terraform.required_providers`
    /// block — one per required provider, always the DEFAULT instance.
    ///
    /// This answers "which providers must be installed", which is a
    /// question about sources, not instances: every instance of `aws` is
    /// served by one `hashicorp/aws` binary. For "which instances must be
    /// configured", see [`Config::provider_instances`].
    pub fn provider_references(&self) -> Vec<ProviderReference> {
        self.terraform
            .required_providers
            .iter()
            .map(|(name, rp)| ProviderReference {
                source: rp.source.clone(),
                name: name.clone(),
                alias: None,
            })
            .collect()
    }

    /// Every provider instance this configuration declares a block for,
    /// default-instance-first per provider.
    pub fn provider_instances(&self) -> impl Iterator<Item = &ProviderInstance> + '_ {
        self.providers.keys()
    }

    /// Does this configuration declare a `provider` block for `instance`?
    #[must_use]
    pub fn declares_provider_instance(&self, instance: &ProviderInstance) -> bool {
        self.providers.contains_key(instance)
    }

    /// Refuse a resource whose `provider` meta-argument names an ALIASED
    /// instance no `provider` block declares — see
    /// [`ConfigError::UndeclaredProviderInstance`] for why that specific
    /// case and not the default instance.
    ///
    /// Called from [`Config::resources_typed`] (the typed door) and from
    /// `magma_plan::plan` (the JSON door), because those are the two ways
    /// a declared provider reaches a `ResourceChange`, and a gate on only
    /// one of them is a gate the other walks around.
    pub fn check_provider_instance(
        &self,
        address: &str,
        meta: &ResourceMeta,
    ) -> Result<(), ConfigError> {
        let Some(instance) = &meta.provider else {
            return Ok(());
        };
        // The default instance needs no block: an absent `provider "aws"
        // {}` means "configured from the environment", which is what
        // terraform does and what every magma config in the field relies
        // on.
        let Some(alias) = instance.alias() else {
            return Ok(());
        };
        if self.declares_provider_instance(instance) {
            return Ok(());
        }
        let mut declared = self
            .providers
            .keys()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        if declared.is_empty() {
            declared.push("none".to_string());
        }
        Err(ConfigError::UndeclaredProviderInstance {
            address: address.to_string(),
            instance: instance.to_string(),
            name: instance.name().to_string(),
            alias: alias.to_string(),
            declared: declared.join(", "),
        })
    }
}

// ── Resource meta-arguments ─────────────────────────────────────────

/// The meta-argument catalog is CLOSED and lives on
/// [`magma_types::ResourceMeta`], not here. Two doors now enforce it —
/// this one (Terraform JSON) and `magma_types::Resource::new` (a Rust
/// front end) — and a second copy of the list is exactly how a key ends
/// up closed on one door and open on the other.
use magma_types::ResourceMeta as MetaCatalog;

/// Split a rendered resource block into its typed meta-arguments and the
/// provider attributes that remain.
///
/// **This is the boundary the two silently-wrong defects lived on.** A
/// resource block is one flat JSON object in which meta-arguments and
/// provider attributes are indistinguishable by shape. Downstream, both
/// were treated as attributes — and `magma_cty::from_json` walks the
/// provider SCHEMA rather than the JSON, so every meta-argument was
/// dropped on the floor with no error while still counting as
/// config-declared drift. `provider = "aws.us_east_2"` therefore applied
/// to the default account, and `depends_on` never became a graph edge.
/// The alias is now carried as a typed component of
/// [`magma_types::ProviderInstance`] and honoured on the apply path; what
/// this function still cannot check is whether the workspace DECLARES that
/// instance, because it sees one block and not the config — see
/// [`Config::check_provider_instance`].
///
/// The meta-argument set is **closed**: every key in it is removed from
/// the attributes here, so no meta-argument can reach a provider or a
/// drift comparison, whether or not magma implements its behaviour. The
/// two magma implements come back typed in [`ResourceMeta`]; the rest
/// are refused ([`ConfigError::UnimplementedMeta`]) because each is
/// silently wrong when ignored — "unsupported" and "quietly does
/// something else" are not the same failure, and only the first is
/// acceptable.
///
/// `address` is used only to name the resource in errors.
///
/// A block that is not a JSON object is returned unchanged with empty
/// meta — that shape is already handled (loudly) downstream and is not
/// this function's to reinterpret.
pub fn split_resource_body(
    address: &str,
    body: &serde_json::Value,
) -> Result<(ResourceMeta, serde_json::Value), ConfigError> {
    let Some(obj) = body.as_object() else {
        return Ok((ResourceMeta::default(), body.clone()));
    };

    let mut meta = ResourceMeta::default();
    let mut attrs = serde_json::Map::new();

    for (key, value) in obj {
        if let Some((k, consequence)) = MetaCatalog::UNIMPLEMENTED.iter().find(|(k, _)| k == key) {
            return Err(ConfigError::UnimplementedMeta {
                address: address.to_string(),
                key: k,
                consequence,
            });
        }
        match key.as_str() {
            "provider" => {
                let s = value.as_str().ok_or_else(|| ConfigError::MalformedMeta {
                    address: address.to_string(),
                    key: "provider",
                    detail: format!("expected a string, got {value}"),
                })?;
                meta.provider =
                    Some(ProviderInstance::try_from(s.to_string()).map_err(|source| {
                        ConfigError::ProviderMeta {
                            address: address.to_string(),
                            source,
                        }
                    })?);
            }
            "depends_on" => {
                let list = value.as_array().ok_or_else(|| ConfigError::MalformedMeta {
                    address: address.to_string(),
                    key: "depends_on",
                    detail: format!("expected a list of address strings, got {value}"),
                })?;
                for entry in list {
                    let s = entry.as_str().ok_or_else(|| ConfigError::MalformedMeta {
                        address: address.to_string(),
                        key: "depends_on",
                        detail: format!("expected an address string, got {entry}"),
                    })?;
                    meta.depends_on.push(parse_depends_on_entry(address, s)?);
                }
            }
            // `lifecycle` is checked SUB-KEY BY SUB-KEY, not wholesale. The
            // block is accepted so a workspace using the one sub-key magma
            // implements can run; every other sub-key is refused by name with
            // the same typed error the whole block used to raise, so nothing
            // magma cannot honour is silently dropped.
            "lifecycle" => {
                let obj = value
                    .as_object()
                    .ok_or_else(|| ConfigError::MalformedMeta {
                        address: address.to_string(),
                        key: "lifecycle",
                        detail: format!("expected an object, got {value}"),
                    })?;
                for (sub, sub_value) in obj {
                    if let Some((k, consequence)) = MetaCatalog::LIFECYCLE_UNIMPLEMENTED
                        .iter()
                        .find(|(k, _)| k == sub)
                    {
                        return Err(ConfigError::UnimplementedMeta {
                            address: address.to_string(),
                            key: k,
                            consequence,
                        });
                    }
                    if sub != "ignore_changes" {
                        return Err(ConfigError::MalformedMeta {
                            address: address.to_string(),
                            key: "lifecycle",
                            detail: format!("unknown lifecycle sub-key `{sub}`"),
                        });
                    }
                    // Terraform also accepts the bare keyword `all`. Magma
                    // refuses it rather than guessing: "ignore everything"
                    // would silence drift on attributes nobody enumerated,
                    // which is the same silent-wrongness this catalog forbids.
                    let list = sub_value
                        .as_array()
                        .ok_or_else(|| ConfigError::MalformedMeta {
                            address: address.to_string(),
                            key: "lifecycle",
                            detail: format!(
                                "expected `ignore_changes` to be a list of attribute names, got {sub_value}"
                            ),
                        })?;
                    for entry in list {
                        let s = entry.as_str().ok_or_else(|| ConfigError::MalformedMeta {
                            address: address.to_string(),
                            key: "lifecycle",
                            detail: format!("expected an attribute name string, got {entry}"),
                        })?;
                        if s == "all" {
                            return Err(ConfigError::MalformedMeta {
                                address: address.to_string(),
                                key: "lifecycle",
                                detail: "`ignore_changes = all` is not supported — \
                                         enumerate the attributes to ignore"
                                    .to_string(),
                            });
                        }
                        meta.ignore_changes.push(s.to_string());
                    }
                }
            }
            _ => {
                attrs.insert(key.clone(), value.clone());
            }
        }
    }

    debug_assert!(
        MetaCatalog::IMPLEMENTED
            .iter()
            .all(|k| !attrs.contains_key(*k)),
        "an implemented meta-argument leaked into the attributes",
    );
    Ok((meta, serde_json::Value::Object(attrs)))
}

/// Parse one `depends_on` entry — `aws_iam_role.x`, `data.aws_vpc.y`,
/// optionally index-suffixed — into a typed [`ResourceAddress`].
///
/// `module.<name>` is refused. magma does not expand module blocks
/// (`magma_config::Config::modules` is untyped JSON kept for graph and
/// output tracking only), so a module dependency has nothing to order
/// against; accepting it would drop the edge and reproduce the exact
/// defect this function exists to fix.
fn parse_depends_on_entry(address: &str, entry: &str) -> Result<ResourceAddress, ConfigError> {
    let malformed = |detail: String| ConfigError::MalformedMeta {
        address: address.to_string(),
        key: "depends_on",
        detail,
    };
    let segs: Vec<&str> = entry.split('.').collect();
    let mut module = Vec::new();
    let mut at = 0;
    while segs.get(at) == Some(&"module") && at + 3 < segs.len() {
        module.push(segs[at + 1].to_string());
        at += 2;
    }
    if segs.get(at) == Some(&"module") {
        return Err(malformed(format!(
            "`{entry}` depends on a module; magma does not expand module blocks, so this \
             ordering cannot be honoured — depend on the concrete resources instead"
        )));
    }
    let joined = segs[at..].join(".");
    let entry = joined.as_str();
    let (kind, rest) = match entry.strip_prefix("data.") {
        Some(rest) => (ResourceKind::Data, rest),
        None => (ResourceKind::Managed, entry),
    };
    let mut segs = rest.split('.');
    let (Some(type_id), Some(name), None) = (segs.next(), segs.next(), segs.next()) else {
        return Err(malformed(format!(
            "`{entry}` is not a `[data.]<type>.<name>` resource address"
        )));
    };
    // `aws_instance.web[0]` targets the resource, matching how the
    // interpolation-derived edges in `magma_apply` key on `(type, name)`.
    let name = name.split('[').next().unwrap_or(name);
    if type_id.is_empty() || name.is_empty() {
        return Err(malformed(format!(
            "`{entry}` is not a `[data.]<type>.<name>` resource address"
        )));
    }
    Ok(ResourceAddress {
        module: magma_types::ModulePath(module),
        kind,
        type_id: ResourceTypeId(type_id.to_string()),
        name: name.to_string(),
        key: None,
    })
}

/// The `(kind, type, name)` slot a `ResourceAddress` occupies in the
/// Terraform JSON container, or a refusal naming the part the container
/// cannot hold. See [`Config::from_resources`].
fn container_slot(
    address: &ResourceAddress,
) -> Result<(ResourceKind, String, String), ConfigError> {
    let refuse = |detail: &str| ConfigError::UnrepresentableAddress {
        address: address.to_string(),
        detail: detail.to_string(),
    };
    if !address.module.is_root() {
        return Err(refuse(
            "it is scoped to a module, and magma does not expand module blocks, so there is \
             no slot for it and no ordering to honour.",
        ));
    }
    if address.key.is_some() {
        return Err(refuse(
            "it carries an instance key, which only `count`/`for_each` produce — and magma \
             implements neither.",
        ));
    }
    match address.kind {
        ResourceKind::Managed | ResourceKind::Data => Ok((
            address.kind,
            address.type_id.0.clone(),
            address.name.clone(),
        )),
        other => Err(refuse(&{
            let mut s = String::from("it is a `");
            s.push_str(&other.to_string());
            s.push_str("`, and only managed resources and data sources have a resource slot.");
            s
        })),
    }
}

/// Fold a [`Resource`]'s typed meta back into one Terraform-JSON body,
/// so [`split_resource_body`] reads back exactly the meta it went in
/// with.
///
/// Every emitted value is a constructed `serde_json::Value` and every
/// address is rendered by [`ResourceAddress`]'s own `Display` — the two
/// sanctioned typed-emission surfaces. No syntax is `format!`ed.
fn meta_into_body(r: &Resource) -> Result<serde_json::Value, ConfigError> {
    if r.meta.is_empty() {
        return Ok(r.attributes().clone());
    }
    let serde_json::Value::Object(attrs) = r.attributes() else {
        return Err(ConfigError::Malformed(format!(
            "resource `{}` declares meta-arguments but its attributes are not a JSON object \
             ({}), so there is no block to carry them",
            r.address,
            kind_of(r.attributes()),
        )));
    };
    let mut body = attrs.clone();
    if let Some(p) = &r.meta.provider {
        // `ProviderInstance`'s own `Display` — the ONE renderer of the
        // `<name>[.<alias>]` form. Writing `p.name()` here dropped the
        // alias on the way back out, so the round trip
        // `from_resources(rs)?.resources_typed()? == rs` silently
        // downgraded an aliased resource to its default instance.
        body.insert(
            "provider".to_string(),
            serde_json::Value::String(p.to_string()),
        );
    }
    if !r.meta.depends_on.is_empty() {
        body.insert(
            "depends_on".to_string(),
            serde_json::Value::Array(
                r.meta
                    .depends_on
                    .iter()
                    .map(|d| serde_json::Value::String(d.to_string()))
                    .collect(),
            ),
        );
    }
    Ok(serde_json::Value::Object(body))
}

/// The JSON kind of a value, for a message that says what was found.
fn kind_of(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "an array",
        serde_json::Value::Object(_) => "an object",
    }
}

// ── Dependency edges ────────────────────────────────────────────────

/// Derive the dependency edges among a set of nodes — the ONE
/// derivation, with both edge sources.
///
/// * **Interpolation** — a reference from one resource to another. This
///   was for a long time the only source, and it is why the missing one
///   was invisible: the overwhelming majority of real ordering IS
///   expressed as a reference, so ordering appeared to work.
///
///   It arrives two ways, and the difference is the point. A node
///   carrying typed [`magma_types::Ref`] values is read **structurally**
///   — the edge is a field of the value, so there is nothing to scan,
///   nothing to parse, and no escape to misread. A node with none is
///   scanned for `${…}` literals, which is the **compatibility** path
///   every JSON-authored body takes. The two are not two answers: a
///   [`Resource`] cannot hold references that disagree with its body
///   (invariant 2 on that type), so whichever path a node takes it gets
///   the same edges.
/// * **`depends_on`** — ordering the author declared explicitly. The
///   meta-argument exists *precisely because* there is no interpolation
///   to infer the edge from — an author with a reference does not need
///   it — so the one case the interpolation scan structurally cannot see
///   is exactly the case it covers.
///
/// An edge is emitted only when its target is itself among `nodes`. A
/// dependency that is absent, already applied, or unchanged needs no
/// ordering: it is not being touched, so nothing can race it. A
/// self-edge is dropped.
///
/// Nodes are matched on `(type, name)`, deliberately ignoring kind and
/// module — the same key the interpolation grammar itself carries, since
/// `${aws_vpc.main.id}` names no kind and no module.
///
/// Edge order is the caller's node order, then interpolation edges in
/// body-walk order, then declared edges in declaration order. Callers
/// feed these straight into a graph, where duplicate edges are
/// significant to in-degree, so the order and the multiplicity are part
/// of the contract, not an accident.
#[must_use]
pub fn dependency_edges(nodes: &[DependencyNode<'_>]) -> Vec<ResourceEdge> {
    let key_of = |a: &ResourceAddress| (a.module.clone(), a.type_id.0.clone(), a.name.clone());
    let by_key: HashMap<(magma_types::ModulePath, String, String), &ResourceAddress> = nodes
        .iter()
        .map(|n| (key_of(n.address), n.address))
        .collect();

    let mut edges = Vec::new();
    for n in nodes {
        let self_key = key_of(n.address);
        let link = |dep_key: (magma_types::ModulePath, String, String),
                    edges: &mut Vec<ResourceEdge>| {
            if dep_key == self_key {
                return;
            }
            if let Some(dep) = by_key.get(&dep_key) {
                edges.push(ResourceEdge {
                    dependent: n.address.clone(),
                    dependency: (*dep).clone(),
                });
            }
        };
        if n.refs.is_empty() {
            // COMPATIBILITY: a JSON-authored body, whose references exist
            // only as text and must be recovered from it.
            if let Some(body) = n.body {
                for refstr in collect_refs(body) {
                    if let Some(target) = magma_types::ref_address(&refstr) {
                        link(key_of(&target), &mut edges);
                    }
                }
            }
        } else {
            // STRUCTURAL: the references are typed values on the node.
            // Nothing is scanned, nothing is parsed, and no escape can be
            // misread — the target was never text.
            for r in n.refs {
                if let Some((ty, name)) = r.edge_target() {
                    link(
                        (magma_types::ModulePath::root(), ty.to_string(), name.to_string()),
                        &mut edges,
                    );
                }
            }
        }
        for dep in n.depends_on {
            link(key_of(dep), &mut edges);
        }
    }
    edges
}

// ── Interpolation reference extraction ──────────────────────────────
//
// `collect_refs` / `ref_target` are RE-EXPORTED from `magma_types`, not
// defined here. They grew in magma-apply, moved here to sit beside the
// rest of the `${…}` family (`resolve_reference`, `resolve_config`,
// `has_interpolation`), and moved on to magma-types once `Ref` existed:
// they are the inverse of `Ref`'s renderer, and the only property that
// makes either side correct is that the two agree. An agreement split
// across a crate boundary is one nobody can test in one place — which is
// how a round trip stops holding quietly. The resolution half of the
// family stays here; it needs `State`, which magma-types has no business
// knowing about.
//
// Every existing consumer path (`magma_config::collect_refs`,
// `magma_config::ref_target`) is unchanged.
pub use magma_types::{collect_refs, ref_target};

// ── State resolution map ────────────────────────────────────────────

/// Build the `{type → {name → attributes}}` resolution map `resolve_reference`
/// / `resolve_config` navigate, from a typed `State`. Managed resources are
/// inserted directly under their `type_id` (`aws_vpc.main` →
/// `map["aws_vpc"]["main"]`); data resources are nested one level deeper
/// under a `data` head (`data.cloudflare_zones.z` →
/// `map["data"]["cloudflare_zones"]["z"]`), matching the reference grammar
/// (`${data.cloudflare_zones.z.result[0].id}` vs `${aws_vpc.main.id}`).
///
/// Mirrors `magma-apply::engine`'s apply-time `state_map` construction
/// (`sm_insert`/`sm_insert_data`) — this is the plan-time counterpart, so
/// `${type.name.attr}` references in a rendered config can be resolved
/// against already-applied state BEFORE a plan diffs `after` against
/// `before`, not only at apply time. Without this, any resource whose
/// config references another resource (`vpc_id = "${aws_vpc.main.id}"`)
/// is unconditionally reported as drifted: the literal, unresolved
/// reference string can never `serde_json::Value`-equal the concrete
/// value already recorded in state, regardless of whether anything
/// actually changed.
///
/// A resource with multiple `StateInstance`s (`count`/`for_each`, which
/// magma-config does not expand on the config side) contributes only its first instance, consistent
/// with the rest of the plan/apply pipeline's current single-instance
/// handling.
pub fn state_resolution_map(state: &State) -> HashMap<String, serde_json::Value> {
    let mut sm: HashMap<String, serde_json::Value> = HashMap::new();
    for r in &state.resources {
        let Some(inst) = r.instances.first() else {
            continue;
        };
        insert_into_resolution_map(&mut sm, &r.address, &inst.attributes);
    }
    sm
}

/// Insert one resource's attributes into an existing resolution map (as
/// built by `state_resolution_map`), keyed the same way. Lets a caller
/// GROW the map incrementally as resources are (re-)applied within the
/// same pass — e.g. `magma-apply`'s structural apply engines, which
/// resolve each resource's config against everything already applied
/// (including earlier resources in the SAME apply pass) before writing
/// its new state, mirroring real Terraform's create-then-resolve
/// ordering rather than persisting a literal `${...}` reference as if
/// it were a concrete attribute value.
pub fn insert_into_resolution_map(
    map: &mut HashMap<String, serde_json::Value>,
    address: &ResourceAddress,
    attributes: &serde_json::Value,
) {
    if let Some((head, rest)) = address.module.0.split_first() {
        let modules = map
            .entry("module".to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        let Some(modules) = modules.as_object_mut() else {
            return;
        };
        let scope = modules
            .entry(head.clone())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        let Some(scope) = scope.as_object_mut() else {
            return;
        };
        let mut inner: HashMap<String, serde_json::Value> =
            std::mem::take(scope).into_iter().collect();
        let nested = ResourceAddress {
            module: magma_types::ModulePath(rest.to_vec()),
            ..address.clone()
        };
        insert_into_resolution_map(&mut inner, &nested, attributes);
        *scope = inner.into_iter().collect();
        return;
    }
    if address.kind == ResourceKind::Data {
        let data_head = map
            .entry("data".to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if let serde_json::Value::Object(by_type) = data_head {
            let by_name = by_type
                .entry(address.type_id.0.clone())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            if let serde_json::Value::Object(by_name) = by_name {
                by_name.insert(address.name.clone(), attributes.clone());
            }
        }
    } else {
        let entry = map
            .entry(address.type_id.0.clone())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if let serde_json::Value::Object(by_name) = entry {
            by_name.insert(address.name.clone(), attributes.clone());
        }
    }
}

pub fn insert_variables_into_resolution_map(
    map: &mut HashMap<String, serde_json::Value>,
    values: &BTreeMap<String, serde_json::Value>,
) {
    if values.is_empty() {
        return;
    }
    map.insert(
        "var".to_string(),
        serde_json::Value::Object(values.clone().into_iter().collect()),
    );
}

fn convert_variable(
    name: &str,
    type_constraint: Option<&str>,
    value: serde_json::Value,
) -> Result<serde_json::Value, ConfigError> {
    use serde_json::Value;
    let refuse = |expected: &str| ConfigError::VariableType {
        name: name.to_string(),
        expected: expected.to_string(),
    };
    let wanted = type_constraint.map(|t| {
        t.trim()
            .trim_start_matches("${")
            .trim_end_matches('}')
            .trim()
            .to_string()
    });
    match (wanted.as_deref(), value) {
        (_, Value::Null) => Ok(Value::Null),
        (Some("string"), Value::String(s)) => Ok(Value::String(s)),
        (Some("string"), Value::Number(n)) => Ok(Value::String(n.to_string())),
        (Some("string"), Value::Bool(b)) => Ok(Value::String(b.to_string())),
        (Some("string"), _) => Err(refuse("string")),
        (Some("number"), Value::Number(n)) => Ok(Value::Number(n)),
        (Some("number"), Value::String(s)) => s
            .trim()
            .parse::<serde_json::Number>()
            .map(Value::Number)
            .map_err(|_| refuse("number")),
        (Some("number"), _) => Err(refuse("number")),
        (Some("bool"), Value::Bool(b)) => Ok(Value::Bool(b)),
        (Some("bool"), Value::String(s)) if s == "true" => Ok(Value::Bool(true)),
        (Some("bool"), Value::String(s)) if s == "false" => Ok(Value::Bool(false)),
        (Some("bool"), _) => Err(refuse("bool")),
        (_, other) => Ok(other),
    }
}

// ── Interpolation resolver ─────────────────────────────────────────

/// Resolve a `${aws_vpc.main.id}` style reference against a flat state
/// view. The reference grammar is intentionally narrow — only the subset
/// that appears in Pangea-rendered JSON.
///
/// Grammar:
///   reference := `${` path `}`
///   path      := segment (`.` segment)*
///   segment   := IDENT | IDENT `[` index `]`
///
/// Returns the concrete value (or an error if the reference can't be
/// resolved against `state`).
pub fn resolve_reference(
    reference: &str,
    state: &HashMap<String, serde_json::Value>,
) -> Result<serde_json::Value, ConfigError> {
    let inner = reference
        .trim_start_matches("${")
        .trim_end_matches('}')
        .trim();

    let mut parts = inner.split('.');
    let head = parts
        .next()
        .ok_or_else(|| ConfigError::Malformed(format!("empty reference: {reference:?}")))?;

    // The head segment may itself carry an index (rare, but uniform).
    let (head_key, head_idx) = parse_segment(head);
    let mut current = state
        .get(head_key)
        .cloned()
        .ok_or_else(|| ConfigError::UnknownReference(reference.to_string()))?;
    if let Some(i) = head_idx {
        current = index_into(&current, i, reference)?;
    }

    for part in parts {
        // Each segment is `IDENT` or `IDENT[index]` (the documented grammar).
        // The old impl only did `get(part)`, so it could not navigate the
        // `.result[0].id` shape Pangea's cloudflare_* data sources emit
        // (e.g. ${data.cloudflare_zones.X.result[0].id}) — the literal
        // string then leaked to the provider RPC. Parse the optional index.
        let (key, idx) = parse_segment(part);
        current = current
            .get(key)
            .cloned()
            .ok_or_else(|| ConfigError::UnknownReference(reference.to_string()))?;
        if let Some(i) = idx {
            current = index_into(&current, i, reference)?;
        }
    }

    Ok(current)
}

/// Split a path segment into its identifier and an optional `[index]`.
/// `"result[0]"` → `("result", Some(0))`; `"id"` → `("id", None)`.
/// A malformed/non-numeric index degrades to no-index (the subsequent
/// `get` then fails with a clean UnknownReference rather than panicking).
fn parse_segment(seg: &str) -> (&str, Option<usize>) {
    match seg.split_once('[') {
        Some((ident, rest)) => {
            let idx = rest
                .strip_suffix(']')
                .and_then(|n| n.trim().parse::<usize>().ok());
            (ident, idx)
        }
        None => (seg, None),
    }
}

/// Index into a JSON array; error (never panic) if `value` is not an array
/// or the index is out of bounds.
fn index_into(
    value: &serde_json::Value,
    idx: usize,
    reference: &str,
) -> Result<serde_json::Value, ConfigError> {
    value
        .get(idx)
        .cloned()
        .ok_or_else(|| ConfigError::UnknownReference(reference.to_string()))
}

/// Recursively resolve every Terraform interpolation in a resource config
/// against `state`, returning the fully-concrete config to hand to a provider
/// RPC. This is the step magma was missing: the rendered config arrives with
/// literal `${...}` strings (e.g. account_id = "${data.cloudflare_accounts...}")
/// which the provider cannot accept (Cloudflare 400). Walk the JSON tree:
///   - a string that is EXACTLY one reference (`"${...}"`) → replaced by the
///     resolved value, preserving its JSON type (id stays a string, a count
///     stays a number, etc.);
///   - a string with an EMBEDDED reference (`"x-${...}-y"`) → each reference
///     substituted by its stringified resolved value;
///   - arrays/objects recurse; scalars pass through.
/// An unresolved reference is an error (surfaced, never silently leaked).
pub fn resolve_config(
    value: &serde_json::Value,
    state: &HashMap<String, serde_json::Value>,
) -> Result<serde_json::Value, ConfigError> {
    use serde_json::Value;
    match value {
        Value::String(s) => resolve_string(s, state),
        Value::Array(items) => {
            let resolved: Result<Vec<_>, _> =
                items.iter().map(|v| resolve_config(v, state)).collect();
            Ok(Value::Array(resolved?))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), resolve_config(v, state)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// `true` if the string contains a `${...}` interpolation. Escape-aware
/// (2026-07-23, same incident/fix family as `magma-test-laws::architecture`
/// and `magma-apply::engine`'s `collect_refs`/`substitute_refs`): a `$${`
/// HCL2-escaped literal must NOT count as an interpolation, or `resolve_string`
/// below tries to resolve the malformed extracted path from an escaped
/// GitHub Actions `${{ }}` expression as a real reference and fails the
/// whole config resolution (this function is shared by both `magma-plan`
/// and `magma-apply`, so the failure surfaces in either phase).
fn has_interpolation(s: &str) -> bool {
    contains_unescaped_dollar_brace(s)
}

/// `true` if `s` contains a genuine (non-`$$`-escaped) `${` anywhere.
fn contains_unescaped_dollar_brace(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
            i += 3;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            return true;
        }
        i += 1;
    }
    false
}

/// `true` if the whole string is exactly one `${...}` reference (no surrounding
/// text), so the resolved value's JSON type is preserved. An escaped `$${...}`
/// never counts, even if it spans the whole string — it isn't a reference.
fn is_whole_reference(s: &str) -> bool {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("$$") {
        // The whole string opens with an escape ($${...) -- never a whole
        // reference, regardless of what follows.
        let _ = rest;
        return false;
    }
    t.starts_with("${") && t.ends_with('}') && !contains_unescaped_dollar_brace(&t[2..])
}

/// Escape-aware embedded-interpolation substitution. `$${`/`%%{` are HCL2's
/// own escapes for a literal `${`/`%{` and are rewritten to their unescaped
/// form (never resolved as a reference) — the same rule and rationale as
/// `magma-apply::engine::substitute_refs` (see that function's doc for the
/// full incident writeup: an escaped GitHub Actions `${{ }}` sequence left
/// un-rewritten would otherwise ship a syntactically broken workflow, or —
/// worse, here — fail this `Result`-returning function outright via `?` on
/// the malformed extracted "reference"). Slicing only happens immediately
/// adjacent to `$`/`%`/`{`/`}` (all single-byte ASCII), so every slice point
/// is a guaranteed UTF-8 char boundary regardless of surrounding content.
fn resolve_string(
    s: &str,
    state: &HashMap<String, serde_json::Value>,
) -> Result<serde_json::Value, ConfigError> {
    if !has_interpolation(s) {
        // No genuine interpolation. If the ONLY thing present is an escaped
        // literal, still unescape it before returning.
        return Ok(serde_json::Value::String(unescape_only(s)));
    }
    if is_whole_reference(s) {
        return resolve_reference(s.trim(), state);
    }
    // Embedded interpolation(s) inside a larger string → string substitution.
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut last_push = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 2 < bytes.len()
            && (bytes[i] == b'$' || bytes[i] == b'%')
            && bytes[i + 1] == bytes[i]
            && bytes[i + 2] == b'{'
        {
            out.push_str(&s[last_push..i]);
            out.push(bytes[i] as char); // '$' or '%' -- single-byte ASCII, safe
            out.push('{');
            i += 3;
            last_push = i;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            let after = &s[i..];
            let end = after.find('}').ok_or_else(|| {
                ConfigError::Malformed(format!("unterminated interpolation: {s:?}"))
            })?;
            let reference = &after[..=end];
            let resolved = resolve_reference(reference, state)?;
            out.push_str(&s[last_push..i]);
            // Stringify the resolved value for embedding (strip quotes for strings).
            match resolved {
                serde_json::Value::String(v) => out.push_str(&v),
                other => out.push_str(&other.to_string()),
            }
            i += end + 1;
            last_push = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&s[last_push..]);
    Ok(serde_json::Value::String(out))
}

/// Rewrite any `$${`/`%%{` escape to its unescaped `${`/`%{` form, with no
/// reference resolution at all — the fast path for a string that
/// `has_interpolation` already determined carries no genuine `${...}`.
fn unescape_only(s: &str) -> String {
    if !s.contains("$${") && !s.contains("%%{") {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut last_push = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 2 < bytes.len()
            && (bytes[i] == b'$' || bytes[i] == b'%')
            && bytes[i + 1] == bytes[i]
            && bytes[i + 2] == b'{'
        {
            out.push_str(&s[last_push..i]);
            out.push(bytes[i] as char);
            out.push('{');
            i += 3;
            last_push = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&s[last_push..]);
    out
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ── Meta-argument split ────────────────────────────────────────
    //
    // Both defects this split fixes were SILENT. `magma_cty::from_json`
    // builds a value by walking the provider SCHEMA, so a meta-argument
    // left among the attributes is dropped with no error at all — and
    // meanwhile it still counts as a config-declared key for drift.
    // Nothing anywhere reported a problem.

    #[test]
    fn a_declared_provider_is_carried_as_meta_not_handed_to_the_provider() {
        let (meta, attrs) = split_resource_body(
            "aws_instance.web",
            &json!({ "provider": "aws", "ami": "ami-123" }),
        )
        .expect("a bare provider name is honourable");
        assert_eq!(
            meta.provider.as_ref().map(ProviderInstance::name),
            Some("aws")
        );
        // The attribute map handed to the provider must not contain it.
        assert_eq!(attrs, json!({ "ami": "ami-123" }));
    }

    /// THE wrong-account defect. Until this split existed, this body
    /// produced attributes still containing `provider`, which the cty
    /// encoder dropped — and the resource was applied through the
    /// default `aws` provider with no error at any layer. `2e418ca`
    /// refused it; the alias is now READ, as its two typed components.
    #[test]
    fn a_resource_pinned_to_an_aliased_provider_carries_the_alias_as_a_component() {
        let (meta, attrs) = split_resource_body(
            "aws_instance.web",
            &json!({ "provider": "aws.us_east_2", "ami": "ami-123" }),
        )
        .expect("an aliased provider reference is now read, not refused");
        let p = meta.provider.as_ref().expect("a provider is declared");
        assert_eq!(p.name(), "aws");
        assert_eq!(p.alias(), Some("us_east_2"));
        // …and it still never reaches the provider as an attribute.
        assert_eq!(attrs, json!({ "ami": "ami-123" }));
    }

    /// The alias being READABLE is not the alias being HONOURABLE. A
    /// resource pinned to an instance no `provider` block declares must
    /// still be refused — resolving it to the default instance is the
    /// original wrong-account defect, and "we parsed it" does not make
    /// the account right.
    #[test]
    fn an_undeclared_aliased_instance_is_refused_rather_than_resolved_to_the_default() {
        let config = Config::from_json(json!({
            "provider": { "aws": { "region": "us-east-1" } },
            "resource": {
                "aws_instance": {
                    "web": { "provider": "aws.us_east_2", "ami": "ami-123" }
                }
            }
        }))
        .expect("parses");
        let err = config
            .resources_typed()
            .expect_err("an undeclared instance must not resolve");
        let msg = err.to_string();
        assert!(
            matches!(err, ConfigError::UndeclaredProviderInstance { .. }),
            "must be the typed undeclared-instance refusal, got: {err}"
        );
        assert!(
            msg.contains("aws_instance.web") && msg.contains("aws.us_east_2"),
            "must name the resource and the instance: {msg}"
        );
        // The message has to say WHY, because the operator's next move
        // depends on knowing magma would otherwise use a different
        // account.
        assert!(
            msg.contains("account or region"),
            "must name the consequence it prevents: {msg}"
        );
    }

    /// The declared case — the whole point. A resource pinned to an
    /// instance the config DOES declare lowers cleanly.
    #[test]
    fn a_declared_aliased_instance_lowers_to_a_typed_resource() {
        let config = Config::from_json(json!({
            "provider": {
                "aws": [
                    { "region": "us-east-1" },
                    { "alias": "us_east_2", "region": "us-east-2" }
                ]
            },
            "resource": {
                "aws_instance": {
                    "web": { "provider": "aws.us_east_2", "ami": "ami-123" }
                }
            }
        }))
        .expect("parses");
        let typed = config.resources_typed().expect("lowers");
        let p = typed[0].meta.provider.as_ref().expect("declared");
        assert_eq!(p.to_string(), "aws.us_east_2");
        assert!(config.declares_provider_instance(p));
    }

    /// A resource declaring the DEFAULT instance needs no block — that is
    /// what nearly every config in the field looks like, and terraform
    /// reads an absent block as "configured from the environment".
    #[test]
    fn the_default_instance_needs_no_declared_provider_block() {
        let config = Config::from_json(json!({
            "resource": {
                "aws_instance": { "web": { "provider": "aws", "ami": "ami-123" } }
            }
        }))
        .expect("parses");
        config
            .resources_typed()
            .expect("the default instance is always available");
    }

    #[test]
    fn a_declared_depends_on_becomes_typed_addresses_and_leaves_the_attributes() {
        let (meta, attrs) = split_resource_body(
            "aws_instance.web",
            &json!({
                "depends_on": ["aws_iam_role.exec", "data.aws_vpc.main", "aws_subnet.a[0]"],
                "ami": "ami-123",
            }),
        )
        .expect("depends_on is implemented");
        let got: Vec<String> = meta.depends_on.iter().map(ToString::to_string).collect();
        assert_eq!(
            got,
            vec!["aws_iam_role.exec", "data.aws_vpc.main", "aws_subnet.a"],
            "an index suffix targets the resource, matching how interpolation edges key",
        );
        assert_eq!(attrs, json!({ "ami": "ami-123" }));
    }

    #[test]
    fn a_depends_on_naming_a_module_is_refused_because_magma_cannot_order_against_one() {
        let err = split_resource_body(
            "aws_instance.web",
            &json!({ "depends_on": ["module.networking"] }),
        )
        .expect_err("magma does not expand modules, so it cannot honour the ordering");
        assert!(err.to_string().contains("module"), "got: {err}");
    }

    #[test]
    fn a_malformed_depends_on_is_refused_rather_than_ignored() {
        for body in [
            json!({ "depends_on": "aws_iam_role.exec" }), // not a list
            json!({ "depends_on": [42] }),                // not a string
            json!({ "depends_on": ["not_an_address"] }),  // no `.name`
            json!({ "depends_on": ["a.b.c"] }),           // too many segments
        ] {
            assert!(
                split_resource_body("aws_instance.web", &body).is_err(),
                "a depends_on magma cannot parse must never be silently dropped: {body}"
            );
        }
    }

    /// Every meta-argument leaves the attributes, whether or not magma
    /// implements it — that is what makes the two populations
    /// structurally distinct rather than distinguished case by case.
    /// The ones magma does NOT implement are refused, because each is
    /// silently wrong when ignored (a dropped `count` builds one
    /// resource where N were declared; a dropped `lifecycle` can
    /// destroy a `prevent_destroy` resource).
    #[test]
    fn a_recognised_but_unimplemented_meta_argument_is_refused_never_ignored() {
        // Driven off the catalog itself, so a meta-argument added to
        // `UNIMPLEMENTED` without a refusal path fails here rather than
        // being silently dropped into the attributes.
        for (key, _) in magma_types::ResourceMeta::UNIMPLEMENTED {
            let body = json!({ key: json!({}), "ami": "ami-123" });
            let Err(err) = split_resource_body("aws_instance.web", &body) else {
                panic!("`{key}` must be refused, not silently dropped from the attributes");
            };
            assert!(
                matches!(err, ConfigError::UnimplementedMeta { key: k, .. } if k == key),
                "`{key}` must be the typed unimplemented-meta refusal, got: {err}"
            );
            // The message must state what ignoring it would have done.
            assert!(
                err.to_string().contains("Ignoring it would"),
                "the refusal must name the consequence, got: {err}"
            );
        }
    }

    /// `lifecycle` left `UNIMPLEMENTED` and became SUB-KEY-scoped: the block
    /// is accepted so the one sub-key magma implements can be used, and every
    /// other sub-key keeps the identical typed refusal. Losing either half
    /// would be a regression — accepting the block wholesale re-introduces
    /// the silent wrongness, refusing it wholesale re-blocks every workspace
    /// that only wants `ignore_changes`.
    #[test]
    fn an_unimplemented_lifecycle_sub_key_is_still_refused_by_name() {
        for (sub, _) in magma_types::ResourceMeta::LIFECYCLE_UNIMPLEMENTED {
            let body = json!({ "lifecycle": { sub: true }, "ami": "ami-123" });
            let Err(err) = split_resource_body("aws_instance.web", &body) else {
                panic!("`lifecycle.{sub}` must be refused, not silently accepted");
            };
            assert!(
                matches!(err, ConfigError::UnimplementedMeta { key: k, .. } if k == sub),
                "`lifecycle.{sub}` must name the SUB-KEY in the refusal, got: {err}"
            );
            assert!(
                err.to_string().contains("Ignoring it would"),
                "the refusal must name the consequence, got: {err}"
            );
        }
    }

    #[test]
    fn lifecycle_ignore_changes_is_parsed_into_meta_and_leaves_the_attributes() {
        let body = json!({
            "lifecycle": { "ignore_changes": ["value"] },
            "name": "/concentrator/hub-public-key",
            "value": "placeholder",
        });
        let (meta, attrs) = split_resource_body("aws_ssm_parameter.hub", &body)
            .expect("ignore_changes is honoured");
        assert_eq!(meta.ignore_changes, vec!["value".to_string()]);
        // The meta-argument itself must never reach the provider.
        assert!(
            attrs.get("lifecycle").is_none(),
            "`lifecycle` leaked into the attributes: {attrs}"
        );
        // …but the attribute it NAMES is still a real attribute.
        assert_eq!(
            attrs.get("value").and_then(|v| v.as_str()),
            Some("placeholder")
        );
    }

    /// Terraform's bare `all` keyword is refused rather than guessed at:
    /// silencing drift on attributes nobody enumerated is exactly the
    /// silent-wrongness the catalog exists to prevent.
    #[test]
    fn lifecycle_ignore_changes_all_is_refused() {
        let body = json!({ "lifecycle": { "ignore_changes": ["all"] } });
        let Err(err) = split_resource_body("aws_ssm_parameter.hub", &body) else {
            panic!("`ignore_changes = all` must be refused");
        };
        assert!(
            err.to_string().contains("enumerate the attributes"),
            "the refusal must say what to do instead, got: {err}"
        );
    }

    #[test]
    fn a_block_with_no_meta_arguments_passes_through_untouched() {
        let body = json!({ "ami": "ami-123", "tags": { "Name": "web" } });
        let (meta, attrs) =
            split_resource_body("aws_instance.web", &body).expect("no meta, no refusal");
        assert!(meta.is_empty());
        assert_eq!(attrs, body);
    }

    #[test]
    fn parse_minimal_terraform_json() {
        let v = json!({
            "terraform": {
                "required_providers": {
                    "aws": { "source": "hashicorp/aws", "version": "~> 5.0" }
                }
            },
            "resource": {
                "aws_vpc": {
                    "main": { "cidr_block": "10.0.0.0/16" }
                }
            }
        });
        let cfg = Config::from_json(v).unwrap();
        assert_eq!(cfg.terraform.required_providers.len(), 1);
        assert_eq!(cfg.resources.len(), 1);
        let addrs: Vec<_> = cfg.resource_addresses().collect();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].type_id.0, "aws_vpc");
        assert_eq!(addrs[0].name, "main");
    }

    // ── The provider container: byte-identity + the new capacity ───
    //
    // `Config::providers` changed key type from `String` to the typed
    // `ProviderInstance`, which is a change to the ONE map every current
    // consumer's rendered JSON flows through. Every consumer authors
    // JSON, so the proof that matters is the container's own bytes: read
    // a real-shaped config in, serialize it back, and pin that the
    // `provider` object is the SAME OBJECT it went in as.

    /// The `provider` slot of a serialized `Config` — the ONE boundary
    /// every consumer crosses. Serializing the map field on its own
    /// bypasses the container encoding and is not what any consumer does.
    fn provider_container(cfg: &Config) -> serde_json::Value {
        serde_json::to_value(cfg).expect("a Config serializes")["provider"].clone()
    }

    /// The unaliased case — every config in the field, since the
    /// `HashMap<String, _>` this replaces could not represent any other.
    #[test]
    fn the_provider_container_serializes_byte_identically_for_an_unaliased_config() {
        let raw = json!({
            "provider": {
                "aws":        { "region": "us-east-1", "profile": "default" },
                "cloudflare": { "api_token": "t" },
                "github":     {}
            }
        });
        let cfg = Config::from_json(raw.clone()).expect("parses");
        assert_eq!(cfg.providers.len(), 3);
        assert_eq!(
            provider_container(&cfg),
            raw["provider"],
            "an unaliased provider container must round-trip to the same object, key for key"
        );
    }

    /// …and the whole `Config`, not just the field: a consumer round-trips
    /// the document, so the `provider` slot inside it must be untouched too.
    #[test]
    fn a_whole_config_round_trips_with_its_provider_container_unchanged() {
        let raw = json!({
            "provider": { "aws": { "region": "us-east-1" } },
            "resource": { "aws_vpc": { "main": { "cidr_block": "10.0.0.0/16" } } },
            "terraform": { "required_providers": { "aws": { "source": "hashicorp/aws" } } }
        });
        let cfg = Config::from_json(raw.clone()).expect("parses");
        let back = serde_json::to_value(&cfg).expect("serializes");
        assert_eq!(back["provider"], raw["provider"]);
        assert_eq!(back["resource"], raw["resource"]);
    }

    /// The commonest shape of all: no `provider` block anywhere. It must
    /// still serialize to the empty object the `HashMap` emitted, or
    /// every consumer that round-trips a document sees a changed field.
    #[test]
    fn a_config_with_no_provider_block_still_serializes_an_empty_container() {
        let cfg = Config::from_json(json!({
            "resource": { "aws_vpc": { "main": { "cidr_block": "10.0.0.0/16" } } }
        }))
        .expect("parses");
        assert!(cfg.providers.is_empty());
        assert_eq!(provider_container(&cfg), json!({}));
    }

    /// An `alias` key written into a single block is Terraform's own
    /// one-aliased-instance shape. It round-trips as the object form —
    /// still byte-identical, because there is still only one block.
    #[test]
    fn one_aliased_block_round_trips_as_the_object_form() {
        let raw = json!({
            "provider": { "aws": { "alias": "us_east_2", "region": "us-east-2" } }
        });
        let cfg = Config::from_json(raw.clone()).expect("parses");
        let only = cfg.providers.keys().next().expect("one instance");
        assert_eq!(only.name(), "aws");
        assert_eq!(only.alias(), Some("us_east_2"));
        assert_eq!(provider_container(&cfg), raw["provider"]);
    }

    /// **The capacity that did not exist.** Two blocks for one provider
    /// — the shape a `HashMap<String, ProviderConfig>` structurally could
    /// not hold, and therefore the reason a multi-region estate could not
    /// be expressed at all.
    #[test]
    fn two_instances_of_one_provider_are_held_and_round_trip_as_a_list() {
        let raw = json!({
            "provider": {
                "aws": [
                    { "region": "us-east-1" },
                    { "alias": "us_east_2", "region": "us-east-2" }
                ]
            }
        });
        let cfg = Config::from_json(raw.clone()).expect("parses");
        assert_eq!(cfg.providers.len(), 2);
        assert_eq!(
            cfg.provider_instances()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["aws", "aws.us_east_2"],
            "the default instance sorts first"
        );
        // Each instance keeps its OWN configuration — that is the whole
        // point, and the thing a single-slot map lost.
        let default = ProviderInstance::default_instance("aws").unwrap();
        let east2 = ProviderInstance::aliased("aws", "us_east_2").unwrap();
        assert_eq!(cfg.providers[&default].fields["region"], json!("us-east-1"));
        assert_eq!(cfg.providers[&east2].fields["region"], json!("us-east-2"));
        assert_eq!(provider_container(&cfg), raw["provider"]);
    }

    /// Two blocks declaring ONE instance is refused. Under the old
    /// `HashMap<String, _>` the second silently replaced the first, so
    /// which block configured the provider was decided by nothing.
    #[test]
    fn two_blocks_for_one_instance_are_refused_rather_than_one_overwriting_the_other() {
        let err = Config::from_json(json!({
            "provider": { "aws": [ { "region": "a" }, { "region": "b" } ] }
        }))
        .expect_err("one instance cannot have two configurations");
        assert!(
            err.to_string().contains("duplicate provider instance"),
            "got: {err}"
        );
    }

    #[test]
    fn a_malformed_provider_entry_is_refused_with_its_name() {
        let err = Config::from_json(json!({ "provider": { "aws": "us-east-1" } }))
            .expect_err("a provider entry is a block, not a string");
        assert!(err.to_string().contains("aws"), "got: {err}");
    }

    #[test]
    fn provider_references_collected() {
        let v = json!({
            "terraform": {
                "required_providers": {
                    "aws":        { "source": "hashicorp/aws" },
                    "cloudflare": { "source": "cloudflare/cloudflare" }
                }
            }
        });
        let cfg = Config::from_json(v).unwrap();
        let refs = cfg.provider_references();
        assert_eq!(refs.len(), 2);
        assert!(refs.iter().any(|r| r.source == "hashicorp/aws"));
        assert!(refs.iter().any(|r| r.source == "cloudflare/cloudflare"));
    }

    #[test]
    fn resolve_simple_reference() {
        let mut state = HashMap::new();
        state.insert(
            "aws_vpc".to_string(),
            json!({ "main": { "id": "vpc-abc123" } }),
        );
        let resolved = resolve_reference("${aws_vpc.main.id}", &state).unwrap();
        assert_eq!(resolved, json!("vpc-abc123"));
    }

    #[test]
    fn resolve_unknown_reference_errs() {
        let state = HashMap::new();
        let err = resolve_reference("${aws_vpc.missing.id}", &state).unwrap_err();
        assert!(matches!(err, ConfigError::UnknownReference(_)));
    }

    #[test]
    fn resolve_indexed_data_source_reference() {
        // The exact grammar the Pangea CloudflareTunnel architecture emits
        // (rio-drive): a data-source result navigated by list index. The old
        // impl could not parse `result[0]` and leaked the literal `${...}` to
        // the provider → Cloudflare 400.
        let mut state = HashMap::new();
        state.insert(
            "data".to_string(),
            json!({
                "cloudflare_zones": { "rio_drive_zone": { "result": [ { "id": "zone-abc" } ] } },
                "cloudflare_accounts": { "rio_drive_account": { "result": [ { "id": "acct-xyz" } ] } }
            }),
        );
        assert_eq!(
            resolve_reference(
                "${data.cloudflare_zones.rio_drive_zone.result[0].id}",
                &state
            )
            .unwrap(),
            json!("zone-abc"),
        );
        assert_eq!(
            resolve_reference(
                "${data.cloudflare_accounts.rio_drive_account.result[0].id}",
                &state
            )
            .unwrap(),
            json!("acct-xyz"),
        );
    }

    #[test]
    fn resolve_index_out_of_bounds_errs() {
        let mut state = HashMap::new();
        state.insert(
            "data".to_string(),
            json!({ "x": { "y": { "result": [] } } }),
        );
        let err = resolve_reference("${data.x.y.result[0].id}", &state).unwrap_err();
        assert!(matches!(err, ConfigError::UnknownReference(_)));
    }

    #[test]
    fn resolve_managed_resource_id_reference() {
        // The tunnel-config references the tunnel's id (sibling managed
        // resource) — same path machinery, no index.
        let mut state = HashMap::new();
        state.insert(
            "cloudflare_zero_trust_tunnel_cloudflared".to_string(),
            json!({ "rio": { "id": "tunnel-123" } }),
        );
        assert_eq!(
            resolve_reference("${cloudflare_zero_trust_tunnel_cloudflared.rio.id}", &state)
                .unwrap(),
            json!("tunnel-123"),
        );
    }

    #[test]
    fn state_resolution_map_nests_managed_and_data_resources() {
        use magma_types::{
            InstanceStatus, ModulePath, ProviderReference as PRef, StateInstance, StateResource,
        };

        let mk_addr = |kind: ResourceKind, type_id: &str, name: &str| ResourceAddress {
            module: ModulePath::root(),
            kind,
            type_id: ResourceTypeId(type_id.to_string()),
            name: name.to_string(),
            key: None,
        };
        let mk_instance = |attrs: serde_json::Value| StateInstance {
            index_key: None,
            schema_version: 0,
            attributes: attrs,
            sensitive_attribute_paths: Vec::new(),
            private: Vec::new(),
            dependencies: Vec::new(),
            status: InstanceStatus::Ready,
        };
        let provider = PRef {
            source: "hashicorp/aws".into(),
            name: "aws".into(),
            alias: None,
        };

        let state = State {
            version: 4,
            terraform_version: "1.7.0".into(),
            serial: 0,
            lineage: uuid::Uuid::new_v4(),
            outputs: Default::default(),
            resources: vec![
                StateResource {
                    address: mk_addr(ResourceKind::Managed, "aws_vpc", "main"),
                    provider: provider.clone(),
                    instances: vec![mk_instance(json!({ "id": "vpc-abc123" }))],
                },
                StateResource {
                    address: mk_addr(ResourceKind::Data, "cloudflare_zones", "z"),
                    provider: provider.clone(),
                    instances: vec![mk_instance(json!({ "result": [ { "id": "zone-abc" } ] }))],
                },
            ],
        };

        let sm = state_resolution_map(&state);
        assert_eq!(sm["aws_vpc"]["main"]["id"], json!("vpc-abc123"));
        assert_eq!(
            sm["data"]["cloudflare_zones"]["z"]["result"][0]["id"],
            json!("zone-abc")
        );

        // The map is exactly what resolve_reference/resolve_config expect —
        // both grammars must resolve directly against it.
        assert_eq!(
            resolve_reference("${aws_vpc.main.id}", &sm).unwrap(),
            json!("vpc-abc123")
        );
        assert_eq!(
            resolve_reference("${data.cloudflare_zones.z.result[0].id}", &sm).unwrap(),
            json!("zone-abc")
        );
    }

    #[test]
    fn resolve_config_walks_rio_drive_shaped_resource() {
        // A config shaped like the rio-drive CloudflareTunnel resources: a
        // whole-reference account_id/zone_id (must stay strings), a sibling
        // tunnel-id whole-reference, a nested ingress array (plain strings),
        // and an embedded interpolation in a hostname. resolve_config must
        // produce a fully-concrete config with zero `${...}` left.
        let mut state = HashMap::new();
        state.insert(
            "data".to_string(),
            json!({
                "cloudflare_accounts": { "a": { "result": [ { "id": "acct-xyz" } ] } },
                "cloudflare_zones": { "z": { "result": [ { "id": "zone-abc" } ] } }
            }),
        );
        state.insert(
            "cloudflare_zero_trust_tunnel_cloudflared".to_string(),
            json!({ "rio": { "id": "tun-1" } }),
        );
        let cfg = json!({
            "account_id": "${data.cloudflare_accounts.a.result[0].id}",
            "zone_id":    "${data.cloudflare_zones.z.result[0].id}",
            "tunnel_id":  "${cloudflare_zero_trust_tunnel_cloudflared.rio.id}",
            "name":       "tunnel-${cloudflare_zero_trust_tunnel_cloudflared.rio.id}-cfg",
            "ingress":    [ { "hostname": "drive.bristol.quero.cloud" } ]
        });
        let resolved = resolve_config(&cfg, &state).unwrap();
        assert_eq!(resolved["account_id"], json!("acct-xyz"));
        assert_eq!(resolved["zone_id"], json!("zone-abc"));
        assert_eq!(resolved["tunnel_id"], json!("tun-1"));
        assert_eq!(resolved["name"], json!("tunnel-tun-1-cfg")); // embedded substitution
        assert_eq!(
            resolved["ingress"][0]["hostname"],
            json!("drive.bristol.quero.cloud")
        );
        // No interpolation must survive anywhere.
        assert!(!resolved.to_string().contains("${"));
    }

    // ── Escape-aware has_interpolation / is_whole_reference / resolve_string
    // (2026-07-23 incident family — see magma-apply::engine's substitute_refs
    // for the full writeup) ─────────────────────────────────────────────

    #[test]
    fn has_interpolation_false_for_pure_escaped_literal() {
        assert!(!has_interpolation("$${{ secrets.BOT_PAT }}"));
        assert!(!has_interpolation("literal %%{if true}yes%%{endif}"));
    }

    #[test]
    fn has_interpolation_true_when_a_real_reference_sits_alongside_an_escape() {
        assert!(has_interpolation(
            "$${{ secrets.BOT_PAT }} and ${github_repository.izumi.id}"
        ));
    }

    #[test]
    fn resolve_string_unescapes_a_whole_string_escaped_literal_with_no_state_lookup() {
        // No `sm` entry that could possibly resolve `{aws_vpc.x.id}` --
        // if this were (wrongly) treated as a reference, this would error.
        let sm: HashMap<String, serde_json::Value> = HashMap::new();
        let resolved = resolve_string("$${aws_vpc.x.id}", &sm).unwrap();
        assert_eq!(resolved, json!("${aws_vpc.x.id}"));
    }

    #[test]
    fn resolve_string_resolves_a_real_reference_next_to_an_escaped_github_actions_expr() {
        let mut sm: HashMap<String, serde_json::Value> = HashMap::new();
        sm.insert(
            "github_repository".to_string(),
            json!({ "izumi": { "id": "R_kgAizumi" } }),
        );
        let resolved = resolve_string(
            "$${{ secrets.BOT_PAT }} and ${github_repository.izumi.id}",
            &sm,
        )
        .unwrap();
        assert_eq!(resolved, json!("${{ secrets.BOT_PAT }} and R_kgAizumi"));
    }

    #[test]
    fn resolve_config_walks_a_github_repository_file_content_shaped_resource() {
        // The exact shape of the 2026-07-23 incident: a github_repository_file
        // whose `content` carries a real GitHub Actions workflow with a
        // correctly-HCL2-escaped secrets expression. resolve_config must
        // leave it as the correct, single-escaped, valid GHA syntax -- not
        // error, and not leave a stray extra `$`.
        let state: HashMap<String, serde_json::Value> = HashMap::new();
        let cfg = json!({
            "repository": "pangea-consul",
            "file": ".github/workflows/auto-bump.yml",
            "content": "name: auto-bump\njobs:\n  bump:\n    secrets:\n      BOT_PAT: $${{ secrets.BOT_PAT }}\n"
        });
        let resolved = resolve_config(&cfg, &state).unwrap();
        assert_eq!(
            resolved["content"],
            json!(
                "name: auto-bump\njobs:\n  bump:\n    secrets:\n      BOT_PAT: ${{ secrets.BOT_PAT }}\n"
            )
        );
    }

    #[test]
    fn resolve_string_does_not_corrupt_multi_byte_utf8_around_escaped_content() {
        let sm: HashMap<String, serde_json::Value> = HashMap::new();
        let resolved =
            resolve_string("caf\u{e9} $${{ secrets.BOT_PAT }} \u{2764}\u{fe0f}", &sm).unwrap();
        assert_eq!(
            resolved,
            json!("caf\u{e9} ${{ secrets.BOT_PAT }} \u{2764}\u{fe0f}")
        );
    }

    // ── The typed door ─────────────────────────────────────────────
    //
    // `Config::from_json` is the shipped path for every current consumer
    // (the CLI, the tlisp/lava path, magma-pangea). Everything below is a
    // SECOND door onto the same machine, so the tests come in pairs: what
    // the typed door does, and proof the JSON door is unchanged by it.

    use magma_types::{InstanceKey, ModulePath};

    fn managed(type_id: &str, name: &str) -> ResourceAddress {
        ResourceAddress {
            module: ModulePath::root(),
            kind: ResourceKind::Managed,
            type_id: ResourceTypeId(type_id.to_string()),
            name: name.to_string(),
            key: None,
        }
    }

    /// The JSON door is READ, never rewritten: `resources_typed` is a
    /// projection. If it ever became a mutation, the raw map would lose
    /// the meta keys — and every existing consumer reads that raw map.
    #[test]
    fn lowering_to_typed_nodes_leaves_the_raw_json_container_byte_identical() {
        let raw = json!({
            "resource": {
                "aws_instance": {
                    "web": {
                        "ami": "ami-1",
                        "provider": "aws",
                        "depends_on": ["aws_iam_role.exec"]
                    }
                },
                "aws_iam_role": { "exec": { "name": "exec" } }
            }
        });
        let config = Config::from_json(raw.clone()).expect("parses");
        let before = serde_json::to_value(&config.resources).expect("serializes");

        let typed = config.resources_typed().expect("lowers");
        assert_eq!(typed.len(), 2);

        let after = serde_json::to_value(&config.resources).expect("serializes");
        assert_eq!(
            before, after,
            "resources_typed must be a read, not a rewrite"
        );
        // And the meta keys are still IN the raw block, exactly where
        // every existing consumer expects them.
        assert_eq!(
            config.resources["aws_instance"]["web"]["provider"],
            json!("aws")
        );
    }

    #[test]
    fn the_json_door_produces_typed_provider_and_depends_on() {
        let config = Config::from_json(json!({
            "resource": {
                "aws_instance": {
                    "web": {
                        "ami": "ami-1",
                        "provider": "aws",
                        "depends_on": ["aws_iam_role.exec"]
                    }
                }
            }
        }))
        .expect("parses");

        let typed = config.resources_typed().expect("lowers");
        let web = typed
            .iter()
            .find(|r| r.address == managed("aws_instance", "web"))
            .expect("present");
        assert_eq!(
            web.meta.provider.as_ref().map(ProviderInstance::name),
            Some("aws")
        );
        assert_eq!(web.meta.depends_on, vec![managed("aws_iam_role", "exec")]);
        // The meta keys are GONE from the attributes — that is the
        // invariant `Resource` holds structurally.
        assert_eq!(*web.attributes(), json!({ "ami": "ami-1" }));
    }

    /// The property a front end needs: what it declares is what magma
    /// plans. Anything the JSON container could not hold faithfully is
    /// refused by `from_resources`, so this round trip has no lossy
    /// inputs to fail on.
    #[test]
    fn typed_resources_round_trip_through_the_json_container_unchanged() {
        let mut declared = vec![
            Resource::new(managed("aws_iam_role", "exec"), json!({ "name": "exec" }))
                .expect("valid"),
            Resource::new(managed("aws_instance", "web"), json!({ "ami": "ami-1" }))
                .expect("valid")
                .with_provider(ProviderInstance::try_from("aws".to_string()).expect("bare"))
                .depending_on([managed("aws_iam_role", "exec")]),
            Resource::new(
                ResourceAddress {
                    kind: ResourceKind::Data,
                    ..managed("aws_ami", "latest")
                },
                json!({ "most_recent": true }),
            )
            .expect("valid"),
        ];
        declared.sort_by_key(|r| r.address.to_string());

        let config = Config::from_resources(declared.clone()).expect("representable");
        let back = config.resources_typed().expect("lowers");
        assert_eq!(back, declared);
    }

    /// The declared-only edge — the case interpolation structurally
    /// cannot see, because an author with a reference does not write
    /// `depends_on` at all.
    #[test]
    fn a_declared_dependency_becomes_an_edge_with_no_interpolation_anywhere() {
        let role = Resource::new(managed("aws_iam_role", "exec"), json!({ "name": "exec" }))
            .expect("valid");
        let web = Resource::new(managed("aws_instance", "web"), json!({ "ami": "ami-1" }))
            .expect("valid")
            .depending_on([managed("aws_iam_role", "exec")]);
        let nodes = [role.dependency_node(), web.dependency_node()];

        assert_eq!(
            dependency_edges(&nodes),
            vec![ResourceEdge {
                dependent: managed("aws_instance", "web"),
                dependency: managed("aws_iam_role", "exec"),
            }]
        );
    }

    #[test]
    fn an_interpolated_reference_still_becomes_an_edge() {
        let vpc = Resource::new(managed("aws_vpc", "main"), json!({ "cidr": "10.0.0.0/16" }))
            .expect("valid");
        let sub = Resource::new(
            managed("aws_subnet", "a"),
            json!({ "vpc_id": "${aws_vpc.main.id}" }),
        )
        .expect("valid");
        let nodes = [vpc.dependency_node(), sub.dependency_node()];

        assert_eq!(
            dependency_edges(&nodes),
            vec![ResourceEdge {
                dependent: managed("aws_subnet", "a"),
                dependency: managed("aws_vpc", "main"),
            }]
        );
    }

    #[test]
    fn an_edge_to_a_node_that_is_not_present_is_not_emitted() {
        let web = Resource::new(managed("aws_instance", "web"), json!({ "ami": "ami-1" }))
            .expect("valid")
            .depending_on([managed("aws_iam_role", "absent")]);
        assert_eq!(dependency_edges(&[web.dependency_node()]), vec![]);
    }

    // ── What the container cannot hold is REFUSED, never truncated ──

    #[test]
    fn a_module_scoped_resource_is_refused_rather_than_flattened_into_the_root() {
        let addr = ResourceAddress {
            module: ModulePath(vec!["net".to_string()]),
            ..managed("aws_vpc", "main")
        };
        let err = Config::from_resources([Resource::new(addr, json!({})).expect("valid")])
            .expect_err("a module-scoped address has no slot");
        assert!(
            matches!(err, ConfigError::UnrepresentableAddress { ref detail, .. }
                if detail.contains("module")),
            "expected a module refusal naming the reason, got: {err}"
        );
    }

    #[test]
    fn an_instance_keyed_resource_is_refused_because_magma_implements_no_count() {
        let addr = ResourceAddress {
            key: Some(InstanceKey::Index(0)),
            ..managed("aws_vpc", "main")
        };
        let err = Config::from_resources([Resource::new(addr, json!({})).expect("valid")])
            .expect_err("an instance key has no slot");
        assert!(
            matches!(err, ConfigError::UnrepresentableAddress { ref detail, .. }
                if detail.contains("count")),
            "expected an instance-key refusal, got: {err}"
        );
    }

    /// A dependency address is stored as a STRING and re-parsed on the
    /// way back out. `parse_depends_on_entry` refuses `module.…`, so
    /// accepting one here would drop the edge — the exact defect the
    /// declared-edge source exists to fix.
    #[test]
    fn a_module_scoped_dependency_is_refused_rather_than_silently_dropped() {
        let dep = ResourceAddress {
            module: ModulePath(vec!["net".to_string()]),
            ..managed("aws_vpc", "main")
        };
        let web = Resource::new(managed("aws_instance", "web"), json!({}))
            .expect("valid")
            .depending_on([dep]);
        let err = Config::from_resources([web]).expect_err("a module dependency cannot round-trip");
        assert!(matches!(err, ConfigError::UnrepresentableAddress { .. }));
    }

    #[test]
    fn two_resources_in_one_slot_are_refused_rather_than_one_overwriting_the_other() {
        let a = Resource::new(managed("aws_vpc", "main"), json!({ "cidr": "10.0.0.0/16" }))
            .expect("valid");
        let b = Resource::new(managed("aws_vpc", "main"), json!({ "cidr": "10.1.0.0/16" }))
            .expect("valid");
        let err = Config::from_resources([a, b]).expect_err("one slot, two declarations");
        assert!(matches!(err, ConfigError::DuplicateAddress { .. }), "{err}");
    }

    /// The unimplemented-meta refusal reaches the typed door too — it is
    /// the same closed catalog, enforced at both boundaries.
    #[test]
    fn the_typed_door_refuses_an_unimplemented_meta_argument_at_construction() {
        let err = Resource::new(managed("aws_instance", "web"), json!({ "count": 3 }))
            .expect_err("count is a meta-argument magma does not implement");
        assert!(
            matches!(err, ResourceError::MetaArgumentInAttributes { ref key, .. } if key == "count"),
            "{err}"
        );
    }

    // ── Typed references ───────────────────────────────────────────
    //
    // The typed door's last text: a reference used to be authorable only
    // as the literal `"${aws_vpc.main.id}"`. These are the two properties
    // that let it stop being text without moving anything underneath it.

    use magma_types::{AttrValue, Ref};

    fn vpc_ref() -> Ref {
        Ref::new(managed("aws_vpc", "main"), ["id"]).expect("referenceable")
    }

    /// The same two resources `json_pair` declares, authored typed.
    /// Sorted by address, the order `resources_typed` returns, so the two
    /// populations line up element for element.
    fn typed_pair() -> Vec<Resource> {
        let mut rs = vec![
            Resource::new(
                managed("aws_vpc", "main"),
                json!({ "cidr_block": "10.0.0.0/16" }),
            )
            .expect("valid"),
            Resource::from_attrs(
                managed("aws_subnet", "a"),
                AttrValue::map([
                    ("cidr_block", AttrValue::from("10.0.1.0/24")),
                    ("vpc_id", AttrValue::from(vpc_ref())),
                ]),
            )
            .expect("valid"),
        ];
        rs.sort_by_key(|r| r.address.to_string());
        rs
    }

    /// The subnet — the resource carrying the reference — from either
    /// population.
    fn subnet_of(rs: &[Resource]) -> &Resource {
        rs.iter()
            .find(|r| r.address == managed("aws_subnet", "a"))
            .expect("declared")
    }

    fn json_pair() -> Vec<Resource> {
        Config::from_json(json!({
            "resource": {
                "aws_vpc": { "main": { "cidr_block": "10.0.0.0/16" } },
                "aws_subnet": {
                    "a": { "cidr_block": "10.0.1.0/24", "vpc_id": "${aws_vpc.main.id}" }
                }
            }
        }))
        .expect("parses")
        .resources_typed()
        .expect("lowers")
    }

    /// **The compatibility proof.** The same two resources, authored
    /// through each door, produce the SAME edges — one derived
    /// structurally from typed references, one recovered by scanning
    /// `${…}` out of a JSON body. If these ever diverge, one of the two
    /// engines is ordering an apply differently from the other, which is
    /// the failure the shared derivation exists to make impossible.
    #[test]
    fn a_typed_reference_and_the_json_it_renders_to_produce_the_same_edges() {
        let typed = typed_pair();
        let from_json = json_pair();

        // The bodies are the same too — the typed door renders exactly
        // the text the JSON door was authored with.
        assert_eq!(
            typed.iter().map(Resource::attributes).collect::<Vec<_>>(),
            from_json
                .iter()
                .map(Resource::attributes)
                .collect::<Vec<_>>()
        );
        // …but only one population carries the references as values.
        assert_eq!(subnet_of(&typed).refs(), [vpc_ref()]);
        assert!(subnet_of(&from_json).refs().is_empty());

        let edges = |rs: &[Resource]| {
            dependency_edges(&rs.iter().map(Resource::dependency_node).collect::<Vec<_>>())
        };
        let expected = vec![ResourceEdge {
            dependent: managed("aws_subnet", "a"),
            dependency: managed("aws_vpc", "main"),
        }];
        assert_eq!(edges(&typed), expected, "structural derivation");
        assert_eq!(edges(&from_json), expected, "scanning derivation");
    }

    /// A data reference is not an ordering edge — data sources are read
    /// up front from existing state. Both derivations must agree on that
    /// too, or the typed door would invent an edge the apply engine does
    /// not have.
    #[test]
    fn a_typed_data_reference_is_no_more_an_edge_than_a_scanned_one() {
        let ami = ResourceAddress {
            kind: ResourceKind::Data,
            ..managed("aws_ami", "latest")
        };
        let typed = vec![
            Resource::new(ami.clone(), json!({ "most_recent": true })).expect("valid"),
            Resource::from_attrs(
                managed("aws_instance", "web"),
                AttrValue::map([(
                    "ami",
                    AttrValue::from(Ref::new(ami, ["id"]).expect("referenceable")),
                )]),
            )
            .expect("valid"),
        ];
        let nodes: Vec<_> = typed.iter().map(Resource::dependency_node).collect();
        assert_eq!(dependency_edges(&nodes), vec![]);
    }

    /// **The byte-identity proof.** `Config::from_json` is the shipped
    /// path for every current consumer; the typed-reference side table is
    /// `#[serde(skip)]` precisely so that path cannot notice it. Pinning
    /// the serialized shape catches the field appearing — the one way
    /// this change could reach a consumer that never asked for it.
    #[test]
    fn a_json_authored_config_serializes_to_exactly_the_fields_it_always_did() {
        let raw = json!({
            "terraform": { "required_providers": { "aws": { "source": "hashicorp/aws" } } },
            "resource": {
                "aws_subnet": { "a": { "vpc_id": "${aws_vpc.main.id}" } },
                "aws_vpc": { "main": { "cidr_block": "10.0.0.0/16" } }
            },
            "data": { "aws_ami": { "latest": { "most_recent": true } } },
            "output": { "id": { "value": "${aws_vpc.main.id}" } }
        });
        let config = Config::from_json(raw).expect("parses");
        let round = serde_json::to_value(&config).expect("serializes");

        let mut keys: Vec<&String> = round.as_object().expect("an object").keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "data",
                "module",
                "output",
                "provider",
                "resource",
                "terraform"
            ],
            "a serialized Config must carry exactly the fields it always has"
        );
        assert_eq!(
            round,
            json!({
                "terraform": {
                    "required_providers": { "aws": { "source": "hashicorp/aws", "version": null } },
                    "backend": {},
                    "required_version": null
                },
                "provider": {},
                "resource": {
                    "aws_subnet": { "a": { "vpc_id": "${aws_vpc.main.id}" } },
                    "aws_vpc": { "main": { "cidr_block": "10.0.0.0/16" } }
                },
                "data": { "aws_ami": { "latest": { "most_recent": true } } },
                "output": { "id": { "value": "${aws_vpc.main.id}", "sensitive": false, "description": null } },
                "module": {}
            })
        );
    }

    /// The round trip `from_resources(rs)?.resources_typed()? == rs`
    /// keeps holding once resources carry typed references — the
    /// container cannot hold one, so the `Config` carries them beside it
    /// rather than letting the typed door silently degrade.
    #[test]
    fn typed_references_survive_the_round_trip_through_the_json_container() {
        let mut declared = typed_pair();
        declared.sort_by_key(|r| r.address.to_string());
        let config = Config::from_resources(declared.clone()).expect("representable");
        assert_eq!(config.resources_typed().expect("lowers"), declared);
    }

    /// A `Config` that has been through JSON has no typed references
    /// left — and that costs nothing, because the edges are the same
    /// either way (the test above). The degradation is in the typing, not
    /// in the graph.
    #[test]
    fn typed_references_do_not_survive_a_trip_through_serialized_json() {
        let config = Config::from_resources(typed_pair()).expect("representable");
        let reparsed =
            Config::from_json(serde_json::to_value(&config).expect("serializes")).expect("parses");

        let back = reparsed.resources_typed().expect("lowers");
        let subnet = subnet_of(&back);
        assert!(subnet.refs().is_empty());
        assert_eq!(subnet.attributes()["vpc_id"], json!("${aws_vpc.main.id}"));
    }

    /// **What a string could never be checked for.** A reference naming a
    /// resource nothing declares is refused, with both ends named. As
    /// text it was a silently missing edge: the apply engine finds no
    /// node for the target, emits no ordering, and the resource applies
    /// early against a prerequisite that does not exist.
    #[test]
    fn a_typed_reference_to_an_undeclared_resource_is_refused() {
        let subnet = Resource::from_attrs(
            managed("aws_subnet", "a"),
            AttrValue::map([(
                "vpc_id",
                AttrValue::from(Ref::new(managed("aws_vpc", "typo"), ["id"]).expect("valid")),
            )]),
        )
        .expect("valid");
        let vpc = Resource::new(managed("aws_vpc", "main"), json!({})).expect("valid");

        let err = Config::from_resources([vpc, subnet]).expect_err("nothing declares aws_vpc.typo");
        assert!(
            matches!(err, ConfigError::DanglingReference { ref target, .. } if target == "aws_vpc.typo"),
            "{err}"
        );
    }

    /// A reference to a declared DATA source is fine — it resolves, it
    /// just does not order.
    #[test]
    fn a_typed_reference_to_a_declared_data_source_is_accepted() {
        let ami = ResourceAddress {
            kind: ResourceKind::Data,
            ..managed("aws_ami", "latest")
        };
        let resources = vec![
            Resource::new(ami.clone(), json!({ "most_recent": true })).expect("valid"),
            Resource::from_attrs(
                managed("aws_instance", "web"),
                AttrValue::map([(
                    "ami",
                    AttrValue::from(Ref::new(ami, ["id"]).expect("referenceable")),
                )]),
            )
            .expect("valid"),
        ];
        Config::from_resources(resources).expect("a declared data source is a valid target");
    }
}

#[cfg(test)]
mod module_scoped_tests {
    use super::*;
    use serde_json::json;

    fn flattened() -> Config {
        Config::from_json(json!({
            "resource": {
                "random_id": {"a": {"byte_length": 4}},
                "random_string": {"top": {"length": 4, "keepers": {"seed": "${random_id.a.hex}"}}}
            },
            "module_scoped": {
                "module.app": {"resource": {"random_id": {"a": {"byte_length": 8}}}},
                "module.app.module.db": {
                    "resource": {"random_string": {"b": {
                        "length": 12,
                        "keepers": {"seed": "${module.app.random_id.a.hex}"},
                        "depends_on": ["module.app.random_id.a"]
                    }}},
                    "data": {"external": {"q": {"program": ["true"]}}}
                }
            }
        }))
        .expect("a flattened config parses")
    }

    #[test]
    fn module_scoped_tables_yield_module_prefixed_addresses_and_bodies() {
        let c = flattened();
        let mut addrs: Vec<String> = c.resource_addresses().map(|a| a.to_string()).collect();
        addrs.sort();
        assert_eq!(
            addrs,
            vec![
                "module.app.module.db.data.external.q",
                "module.app.module.db.random_string.b",
                "module.app.random_id.a",
                "random_id.a",
                "random_string.top",
            ]
        );
        let b = c
            .resource_addresses()
            .find(|a| a.to_string() == "module.app.module.db.random_string.b")
            .unwrap();
        assert_eq!(c.resource_body(&b).unwrap()["length"], json!(12));
    }

    #[test]
    fn a_module_scoped_reference_and_depends_on_order_after_their_module_scoped_target() {
        let c = flattened();
        let typed = c.resources_typed().expect("typed");
        let nodes: Vec<magma_types::DependencyNode<'_>> =
            typed.iter().map(|r| r.dependency_node()).collect();
        let edges: Vec<(String, String)> = dependency_edges(&nodes)
            .into_iter()
            .map(|e| (e.dependent.to_string(), e.dependency.to_string()))
            .collect();
        assert!(edges.contains(&(
            "module.app.module.db.random_string.b".into(),
            "module.app.random_id.a".into()
        )));
        assert!(edges.contains(&("random_string.top".into(), "random_id.a".into())));
        assert!(!edges.contains(&(
            "module.app.module.db.random_string.b".into(),
            "random_id.a".into()
        )));
        assert!(!edges.contains(&("random_string.top".into(), "module.app.random_id.a".into())));
    }

    #[test]
    fn a_module_scoped_reference_resolves_through_the_nested_resolution_map() {
        let mut map = HashMap::new();
        let a = ResourceAddress {
            module: magma_types::ModulePath(vec!["app".into()]),
            kind: ResourceKind::Managed,
            type_id: ResourceTypeId("random_id".into()),
            name: "a".into(),
            key: None,
        };
        insert_into_resolution_map(&mut map, &a, &json!({"hex": "beef"}));
        let root = ResourceAddress {
            module: magma_types::ModulePath::root(),
            ..a.clone()
        };
        insert_into_resolution_map(&mut map, &root, &json!({"hex": "cafe"}));
        assert_eq!(
            resolve_reference("${module.app.random_id.a.hex}", &map).unwrap(),
            json!("beef")
        );
        assert_eq!(resolve_reference("${random_id.a.hex}", &map).unwrap(), json!("cafe"));
    }

    #[test]
    fn a_malformed_module_scoped_key_is_refused() {
        let e = Config::from_json(json!({"module_scoped": {"app": {}}})).unwrap_err();
        assert!(e.to_string().contains("module_scoped key"), "{e}");
    }
}
