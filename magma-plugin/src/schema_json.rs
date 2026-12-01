use std::collections::BTreeMap;
use std::path::Path;

use magma_protocol::tfplugin6::Schema;
use magma_protocol::tfplugin6::schema::{Attribute, Block, NestedBlock, Object};
use serde_json::{Map, Value, json};

use crate::provider::{ProviderConn, ProviderError, SchemaBlocks};
use crate::{Plugin, PluginError, PluginSpec};

pub const FORMAT_VERSION: &str = "1.0";

#[derive(Debug, thiserror::Error)]
pub enum SchemaJsonError {
    #[error("attribute {name:?}: type is not JSON: {reason}")]
    AttributeType { name: String, reason: String },
    #[error("spawn {binary:?}: {source}")]
    Spawn {
        binary: std::path::PathBuf,
        source: PluginError,
    },
    #[error("GetProviderSchema from {binary:?}: {source}")]
    Rpc {
        binary: std::path::PathBuf,
        source: ProviderError,
    },
}

pub async fn fetch(binary: &Path) -> Result<SchemaBlocks, SchemaJsonError> {
    let spawn = |source| SchemaJsonError::Spawn {
        binary: binary.to_path_buf(),
        source,
    };
    let mut plugin = Plugin::spawn(PluginSpec {
        binary: binary.to_path_buf(),
        ..PluginSpec::default()
    })
    .await
    .map_err(spawn)?;
    let protocol = plugin.handshake().app_protocol;
    let channel = plugin.dial().await.map_err(spawn)?.clone();
    let blocks = ProviderConn::new(channel, protocol)
        .get_schema_blocks()
        .await
        .map_err(|source| SchemaJsonError::Rpc {
            binary: binary.to_path_buf(),
            source,
        })?;
    drop(plugin);
    Ok(blocks)
}

pub fn document(providers: &BTreeMap<String, SchemaBlocks>) -> Result<Value, SchemaJsonError> {
    let mut out = Map::new();
    for (source, blocks) in providers {
        out.insert(source.clone(), provider(blocks)?);
    }
    Ok(json!({
        "format_version": FORMAT_VERSION,
        "provider_schemas": out,
    }))
}

pub fn provider(blocks: &SchemaBlocks) -> Result<Value, SchemaJsonError> {
    let mut m = Map::new();
    if let Some(p) = &blocks.provider {
        m.insert("provider".into(), schema(p)?);
    }
    m.insert("resource_schemas".into(), schemas(&blocks.resources)?);
    m.insert("data_source_schemas".into(), schemas(&blocks.data_sources)?);
    Ok(Value::Object(m))
}

fn schemas(by_name: &BTreeMap<String, Schema>) -> Result<Value, SchemaJsonError> {
    let mut m = Map::new();
    for (name, s) in by_name {
        m.insert(name.clone(), schema(s)?);
    }
    Ok(Value::Object(m))
}

fn schema(s: &Schema) -> Result<Value, SchemaJsonError> {
    let block = match &s.block {
        Some(b) => block(b)?,
        None => json!({}),
    };
    Ok(json!({ "version": s.version, "block": block }))
}

fn block(b: &Block) -> Result<Value, SchemaJsonError> {
    let mut m = Map::new();
    if !b.attributes.is_empty() {
        m.insert("attributes".into(), attributes(&b.attributes)?);
    }
    if !b.block_types.is_empty() {
        let mut types = Map::new();
        for nb in &b.block_types {
            types.insert(nb.type_name.clone(), block_type(nb)?);
        }
        m.insert("block_types".into(), Value::Object(types));
    }
    describe(&mut m, &b.description, b.description_kind, b.deprecated);
    Ok(Value::Object(m))
}

fn block_type(nb: &NestedBlock) -> Result<Value, SchemaJsonError> {
    let mut m = Map::new();
    m.insert("nesting_mode".into(), json!(block_nesting(nb.nesting)));
    let inner = match &nb.block {
        Some(b) => block(b)?,
        None => json!({}),
    };
    m.insert("block".into(), inner);
    if nb.min_items > 0 {
        m.insert("min_items".into(), json!(nb.min_items));
    }
    if nb.max_items > 0 {
        m.insert("max_items".into(), json!(nb.max_items));
    }
    Ok(Value::Object(m))
}

fn attributes(attrs: &[Attribute]) -> Result<Value, SchemaJsonError> {
    let mut m = Map::new();
    for a in attrs {
        m.insert(a.name.clone(), attribute(a)?);
    }
    Ok(Value::Object(m))
}

fn attribute(a: &Attribute) -> Result<Value, SchemaJsonError> {
    let mut m = Map::new();
    if !a.r#type.is_empty() {
        let ty: Value =
            serde_json::from_slice(&a.r#type).map_err(|e| SchemaJsonError::AttributeType {
                name: a.name.clone(),
                reason: e.to_string(),
            })?;
        m.insert("type".into(), ty);
    }
    if let Some(obj) = &a.nested_type {
        m.insert("nested_type".into(), nested_type(obj)?);
    }
    describe(&mut m, &a.description, a.description_kind, a.deprecated);
    for (key, set) in [
        ("required", a.required),
        ("optional", a.optional),
        ("computed", a.computed),
        ("sensitive", a.sensitive),
        ("write_only", a.write_only),
    ] {
        if set {
            m.insert(key.into(), json!(true));
        }
    }
    Ok(Value::Object(m))
}

fn nested_type(obj: &Object) -> Result<Value, SchemaJsonError> {
    let mut m = Map::new();
    m.insert("attributes".into(), attributes(&obj.attributes)?);
    m.insert("nesting_mode".into(), json!(object_nesting(obj.nesting)));
    Ok(Value::Object(m))
}

fn describe(m: &mut Map<String, Value>, description: &str, kind: i32, deprecated: bool) {
    if !description.is_empty() {
        m.insert("description".into(), json!(description));
    }
    m.insert(
        "description_kind".into(),
        json!(if kind == 1 { "markdown" } else { "plain" }),
    );
    if deprecated {
        m.insert("deprecated".into(), json!(true));
    }
}

fn block_nesting(n: i32) -> &'static str {
    match n {
        2 => "list",
        3 => "set",
        4 => "map",
        5 => "group",
        _ => "single",
    }
}

fn object_nesting(n: i32) -> &'static str {
    match n {
        2 => "list",
        3 => "set",
        4 => "map",
        _ => "single",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use magma_protocol::tfplugin6::schema::{nested_block, object};

    fn attr(name: &str, ty: &str) -> Attribute {
        Attribute {
            name: name.into(),
            r#type: serde_json::to_vec(&json!(ty)).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn empty_provider_set_is_a_document_with_no_providers() {
        assert_eq!(
            document(&BTreeMap::new()).unwrap(),
            json!({"format_version": "1.0", "provider_schemas": {}})
        );
    }

    #[test]
    fn attribute_facts_and_nesting_use_the_providers_schema_json_keys() {
        let inner = Block {
            attributes: vec![Attribute {
                required: true,
                ..attr("days", "number")
            }],
            ..Default::default()
        };
        let res = Block {
            attributes: vec![
                Attribute {
                    required: true,
                    ..attr("bucket", "string")
                },
                Attribute {
                    computed: true,
                    sensitive: true,
                    ..attr("token", "string")
                },
                Attribute {
                    name: "entries".into(),
                    optional: true,
                    nested_type: Some(Object {
                        attributes: vec![attr("v", "string")],
                        nesting: object::NestingMode::Map as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ],
            block_types: vec![NestedBlock {
                type_name: "rule".into(),
                block: Some(inner),
                nesting: nested_block::NestingMode::List as i32,
                min_items: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let blocks = SchemaBlocks {
            provider: None,
            resources: BTreeMap::from([(
                "x_thing".to_string(),
                Schema {
                    version: 2,
                    block: Some(res),
                },
            )]),
            data_sources: BTreeMap::new(),
        };
        let doc = document(&BTreeMap::from([("example.com/ns/x".to_string(), blocks)])).unwrap();
        let r = &doc["provider_schemas"]["example.com/ns/x"]["resource_schemas"]["x_thing"];
        assert_eq!(r["version"], json!(2));
        let a = &r["block"]["attributes"];
        assert_eq!(a["bucket"]["required"], json!(true));
        assert_eq!(a["bucket"]["type"], json!("string"));
        assert!(a["bucket"].get("optional").is_none());
        assert_eq!(a["token"]["sensitive"], json!(true));
        assert_eq!(a["entries"]["nested_type"]["nesting_mode"], json!("map"));
        let rule = &r["block"]["block_types"]["rule"];
        assert_eq!(rule["nesting_mode"], json!("list"));
        assert_eq!(rule["min_items"], json!(1));
        assert_eq!(rule["block"]["attributes"]["days"]["required"], json!(true));
    }

    #[test]
    fn an_attribute_type_that_is_not_json_is_refused_by_name() {
        let b = Block {
            attributes: vec![Attribute {
                name: "broken".into(),
                r#type: b"not json".to_vec(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = block(&b).unwrap_err();
        assert!(err.to_string().contains("\"broken\""), "{err}");
    }
}
