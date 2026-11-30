#![cfg(feature = "preflight")]

use std::collections::BTreeMap;

use magma_config::Config;
use serde_json::json;

#[test]
fn a_workspace_whose_attribute_is_a_bound_variable_passes_every_preflight_law() {
    let cfg = Config::from_json(json!({
        "terraform": { "required_providers": { "openwrt": { "source": "pleme-io/openwrt" } } },
        "variable": { "wifi_psk_0": { "type": "string", "sensitive": true } },
        "resource": { "openwrt_uci_section": { "wlan0": {
            "values": { "key": "${var.wifi_psk_0}", "ssid": "home-${var.wifi_psk_0}" }
        } } }
    }))
    .unwrap()
    .bind_variables(BTreeMap::from([("wifi_psk_0".to_string(), json!("bound"))]))
    .unwrap();
    let violations = magma_test_laws::preflight::check_workspace_full(&cfg);
    assert!(violations.is_empty(), "{violations:?}");
}
