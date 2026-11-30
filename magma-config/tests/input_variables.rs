use std::collections::BTreeMap;

use magma_config::{Config, ConfigError};
use serde_json::{Value, json};

fn config(body: Value) -> Config {
    Config::from_json(body).expect("parses")
}

fn supplied(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect()
}

fn router_body() -> Value {
    json!({
        "variable": { "wifi_psk_0": { "type": "string", "sensitive": true } },
        "resource": {
            "openwrt_uci_section": {
                "wlan0": { "values": { "key": "${var.wifi_psk_0}", "ssid": "net-${var.wifi_psk_0}" } }
            }
        }
    })
}

#[test]
fn a_declared_variable_without_a_default_and_without_a_value_is_refused_by_name() {
    let err = config(router_body())
        .bind_variables(BTreeMap::new())
        .expect_err("missing value must refuse");
    assert!(matches!(&err, ConfigError::MissingVariable { name } if name == "wifi_psk_0"));
    assert!(err.to_string().contains("wifi_psk_0"));
}

#[test]
fn an_unbound_config_still_refuses_the_missing_variable_at_evaluation() {
    let err = config(router_body())
        .variable_values()
        .expect_err("no value");
    assert!(matches!(err, ConfigError::MissingVariable { name } if name == "wifi_psk_0"));
}

#[test]
fn a_supplied_value_for_an_undeclared_variable_is_refused_by_name_never_by_value() {
    let err = config(router_body())
        .bind_variables(supplied(&[
            ("wifi_psk_0", json!("hunter2-secret")),
            ("wifi_psk_O", json!("typo-secret")),
        ]))
        .expect_err("undeclared must refuse");
    assert!(matches!(&err, ConfigError::UndeclaredVariable { name } if name == "wifi_psk_O"));
    let msg = err.to_string();
    assert!(msg.contains("wifi_psk_O"));
    assert!(!msg.contains("typo-secret") && !msg.contains("hunter2-secret"));
}

#[test]
fn a_reference_to_an_undeclared_variable_is_refused() {
    let err = config(json!({
        "variable": { "a": { "type": "string" } },
        "resource": { "x_thing": { "t": { "v": "${var.b}" } } }
    }))
    .bind_variables(supplied(&[("a", json!("1"))]))
    .expect_err("dangling var reference");
    assert!(matches!(err, ConfigError::UndeclaredVariableReference { name, .. } if name == "b"));
}

#[test]
fn a_default_satisfies_a_declaration_and_a_supplied_value_overrides_it() {
    let body = json!({ "variable": { "region": { "default": "eu" }, "n": { "type": "number" } } });
    let bound = config(body.clone())
        .bind_variables(supplied(&[("n", json!("3"))]))
        .unwrap();
    let values = bound.variable_values().unwrap();
    assert_eq!(values["region"], json!("eu"));
    assert_eq!(values["n"], json!(3));
    let overridden = config(body)
        .bind_variables(supplied(&[("n", json!(1)), ("region", json!("us"))]))
        .unwrap();
    assert_eq!(overridden.variable_values().unwrap()["region"], json!("us"));
}

#[test]
fn a_value_not_convertible_to_its_type_is_refused_without_echoing_it() {
    let err = config(json!({ "variable": { "flag": { "type": "bool" } } }))
        .bind_variables(supplied(&[("flag", json!("maybe-secret"))]))
        .expect_err("not a bool");
    assert!(matches!(&err, ConfigError::VariableType { name, .. } if name == "flag"));
    assert!(!err.to_string().contains("maybe-secret"));
}

#[test]
fn an_unimplemented_variable_field_is_refused_at_parse() {
    assert!(
        Config::from_json(json!({
            "variable": { "a": { "type": "string", "validation": [{ "condition": "true" }] } }
        }))
        .is_err()
    );
}

#[test]
fn var_references_resolve_with_terraform_template_semantics_and_the_body_keeps_the_reference() {
    let bound = config(router_body())
        .bind_variables(supplied(&[("wifi_psk_0", json!("p\"s${k}"))]))
        .unwrap();
    let state = magma_types::State {
        version: 4,
        terraform_version: "1.9.0".into(),
        serial: 0,
        lineage: uuid::Uuid::nil(),
        outputs: Default::default(),
        resources: vec![],
    };
    let map = bound.resolution_map(&state).unwrap();
    let body = &bound.resources["openwrt_uci_section"]["wlan0"];
    assert_eq!(body["values"]["key"], json!("${var.wifi_psk_0}"));
    let resolved = magma_config::resolve_config(body, &map).unwrap();
    assert_eq!(resolved["values"]["key"], json!("p\"s${k}"));
    assert_eq!(resolved["values"]["ssid"], json!("net-p\"s${k}"));
    assert_eq!(
        bound.sensitive_variables().into_iter().collect::<Vec<_>>(),
        vec!["wifi_psk_0".to_string()]
    );
}

#[test]
fn a_config_with_no_variable_block_serializes_without_one() {
    let c = config(json!({ "resource": { "x_thing": { "t": { "v": 1 } } } }));
    assert!(serde_json::to_value(&c).unwrap().get("variable").is_none());
}
