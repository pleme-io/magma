use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use magma_cty::CtyType;
use magma_provider_api::Provider as _;
use serde_json::{Value, json};

const NULL_SOURCE: &str = "registry.terraform.io/hashicorp/null";
const RANDOM_SOURCE: &str = "registry.terraform.io/hashicorp/random";
const AWS_SOURCE: &str = "registry.terraform.io/hashicorp/aws";
const TAILSCALE_SOURCE: &str = "registry.terraform.io/tailscale/tailscale";

struct Run {
    code: i32,
    doc: Value,
    stderr: String,
}

fn schema(args: &[String]) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_magma"))
        .args(["providers", "schema", "--dir"])
        .arg(dir.path())
        .args(args)
        .env_remove("MAGMA_PROVIDER_DIR")
        .env("RUST_LOG", "error")
        .output()
        .unwrap();
    let doc = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not one JSON document ({e}); stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    Run {
        code: out.status.code().unwrap(),
        doc,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn null_fixture() -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../magma-test/fixtures/providers/terraform-provider-null_v3.2.4_x5");
    let runnable = cfg!(all(target_os = "macos", target_arch = "aarch64")) && p.is_file();
    if !runnable {
        eprintln!("skip: the vendored null provider is darwin_arm64 only");
    }
    runnable.then_some(p)
}

fn env_binary(var: &str) -> Option<PathBuf> {
    let found = std::env::var_os(var).map(PathBuf::from);
    if found.is_none() {
        eprintln!("skip: {var} unset");
    }
    found
}

fn spec(source: &str, binary: &Path) -> String {
    format!("{source}={}", binary.display())
}

fn provider<'a>(doc: &'a Value, source: &str) -> &'a Value {
    let p = &doc["provider_schemas"][source];
    assert!(p.is_object(), "{source} missing from the document");
    p
}

fn importer_shape(path: &str, block: &Value, problems: &mut Vec<String>) {
    for (name, bt) in block["block_types"].as_object().into_iter().flatten() {
        let here = format!("{path}.{name}");
        if !bt["nesting_mode"].is_string() {
            problems.push(format!("{here}: no nesting_mode"));
        }
        if bt["block"].is_object() {
            importer_shape(&here, &bt["block"], problems);
        } else {
            problems.push(format!("{here}: no block"));
        }
    }
    for (name, a) in block["attributes"].as_object().into_iter().flatten() {
        if a.get("type").is_none() && a.get("nested_type").is_none() {
            problems.push(format!("{path}.{name}: neither type nor nested_type"));
        }
    }
}

fn assert_importer_shape(doc: &Value) {
    assert_eq!(doc["format_version"], json!("1.0"));
    let mut problems = Vec::new();
    for (source, p) in doc["provider_schemas"].as_object().unwrap() {
        for kind in ["resource_schemas", "data_source_schemas"] {
            for (name, s) in p[kind].as_object().unwrap() {
                if !s["version"].is_i64() {
                    problems.push(format!("{source} {name}: no version"));
                }
                if s["block"].is_object() {
                    importer_shape(name, &s["block"], &mut problems);
                } else {
                    problems.push(format!("{source} {name}: no block"));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

fn names(block: &Value) -> BTreeSet<String> {
    ["attributes", "block_types"]
        .iter()
        .flat_map(|k| block[k].as_object().into_iter().flatten())
        .map(|(n, _)| n.clone())
        .collect()
}

#[test]
fn an_empty_provider_list_prints_a_document_with_no_providers() {
    let run = schema(&[]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(
        run.doc,
        json!({"format_version": "1.0", "provider_schemas": {}})
    );
}

#[test]
fn an_unknown_provider_is_refused_alone() {
    let mut args = vec!["nosuchprovider".to_string()];
    let null = null_fixture();
    if let Some(bin) = &null {
        args.push(spec(NULL_SOURCE, bin));
    }
    let run = schema(&args);
    assert_eq!(run.code, 1);
    let refusal: Value = run
        .stderr
        .lines()
        .find_map(|l| serde_json::from_str(l).ok())
        .unwrap_or_else(|| panic!("no refusal line on stderr: {}", run.stderr));
    assert_eq!(refusal["provider"], json!("nosuchprovider"));
    assert!(refusal["refused"].is_string());
    let sources: Vec<&String> = run.doc["provider_schemas"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    let expected: Vec<&str> = null.iter().map(|_| NULL_SOURCE).collect();
    assert_eq!(sources, expected);
}

#[test]
fn the_null_provider_schema_matches_its_golden() {
    let Some(bin) = null_fixture() else { return };
    let run = schema(&[spec(NULL_SOURCE, &bin)]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_importer_shape(&run.doc);
    let golden: Value =
        serde_json::from_str(include_str!("golden/providers-schema-null-3.2.4.json")).unwrap();
    assert_eq!(run.doc, golden);
}

#[tokio::test]
async fn the_go_random_schema_agrees_with_the_native_random_provider() {
    let Some(bin) = env_binary("MAGMA_RANDOM_GO_BINARY") else {
        return;
    };
    let run = schema(&[spec(RANDOM_SOURCE, &bin)]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_importer_shape(&run.doc);
    let dumped = &provider(&run.doc, RANDOM_SOURCE)["resource_schemas"];
    let native = magma_provider_random::RandomProvider::new()
        .get_schema()
        .await
        .unwrap();
    assert!(!native.resources.is_empty());
    for (ty, implied) in &native.resources {
        let CtyType::Object(fields) = implied else {
            panic!("{ty}: native schema is not an object");
        };
        let ours: BTreeSet<String> = fields.keys().cloned().collect();
        assert_eq!(names(&dumped[ty]["block"]), ours, "{ty}");
        assert_eq!(
            dumped[ty]["version"],
            json!(native.resource_version(ty)),
            "{ty}"
        );
    }
}

#[test]
fn the_aws_schema_requires_bucket_on_s3_bucket_versioning() {
    let Some(bin) = env_binary("MAGMA_SCHEMA_AWS_BINARY") else {
        return;
    };
    let run = schema(&[spec(AWS_SOURCE, &bin)]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_importer_shape(&run.doc);
    let res = &provider(&run.doc, AWS_SOURCE)["resource_schemas"]["aws_s3_bucket_versioning"];
    let bucket = &res["block"]["attributes"]["bucket"];
    assert_eq!(bucket["required"], json!(true));
    assert_eq!(bucket["type"], json!("string"));
    assert_eq!(
        res["block"]["block_types"]["versioning_configuration"]["nesting_mode"],
        json!("list")
    );
}

#[test]
fn the_tailscale_schema_marks_the_tailnet_key_sensitive() {
    let Some(bin) = env_binary("MAGMA_SCHEMA_TAILSCALE_BINARY") else {
        return;
    };
    let run = schema(&[spec(TAILSCALE_SOURCE, &bin)]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_importer_shape(&run.doc);
    let key = &provider(&run.doc, TAILSCALE_SOURCE)["resource_schemas"]["tailscale_tailnet_key"]["block"]
        ["attributes"]["key"];
    assert_eq!(key["sensitive"], json!(true));
    assert_eq!(key["computed"], json!(true));
}
