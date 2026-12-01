use std::collections::BTreeMap;
use std::path::PathBuf;

use magma_plugin::schema_json;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protocol_6_provider_dumps_through_the_plugin_client() {
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_mock_provider"));
    let blocks = schema_json::fetch(&binary)
        .await
        .expect("GetProviderSchema");
    let doc = schema_json::document(&BTreeMap::from([(
        "example.com/pleme/mock".to_string(),
        blocks,
    )]))
    .unwrap();
    let res =
        &doc["provider_schemas"]["example.com/pleme/mock"]["resource_schemas"]["mock_resource"];
    let id = &res["block"]["attributes"]["id"];
    assert_eq!(id["type"], json!("string"));
    assert_eq!(id["optional"], json!(true));
    assert_eq!(id["computed"], json!(true));
    assert!(id.get("required").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dump_provider_schema() {
    let (Ok(bin), Ok(source), Ok(out)) = (
        std::env::var("PROBE_PROVIDER"),
        std::env::var("PROBE_SOURCE"),
        std::env::var("PROBE_OUT"),
    ) else {
        eprintln!(
            "skipping: set PROBE_PROVIDER=<provider binary> \
             PROBE_SOURCE=<registry.terraform.io/ns/name> PROBE_OUT=<schema.json>"
        );
        return;
    };
    let blocks = schema_json::fetch(&PathBuf::from(bin))
        .await
        .expect("GetProviderSchema");
    let doc = schema_json::document(&BTreeMap::from([(source, blocks)])).unwrap();
    let text = serde_json::to_string_pretty(&doc).unwrap();
    std::fs::write(&out, format!("{text}\n")).expect("write schema.json");
}
