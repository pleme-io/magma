use std::sync::Arc;

use magma_apply::engine::{ApplyContext, RoutingProviderFactory, dial_configured_provider};
use magma_cty::{CtyType, CtyValue, DynamicValue};
use magma_provider_alpaca::{
    ACCOUNT, ACCOUNT_CONFIGURATION, AlpacaProvider, Environment, WATCHLIST, schema,
};
use magma_provider_api::{Provider, ProviderError};
use magma_types::ProviderInstance;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SETTINGS_PATH: &str = "/v2/account/configurations";
const SECRET: &str = "the-secret-half";

fn ty(name: &str) -> CtyType {
    schema().resource(name).cloned().expect("served")
}

fn value(name: &str, partial: &Value) -> DynamicValue {
    let CtyType::Object(fields) = ty(name) else {
        panic!("object")
    };
    let full: serde_json::Map<String, Value> = fields
        .keys()
        .map(|k| (k.clone(), partial.get(k).cloned().unwrap_or(Value::Null)))
        .collect();
    DynamicValue::from_json(&Value::Object(full), &ty(name)).expect("encodes")
}

fn null(name: &str) -> DynamicValue {
    DynamicValue::marshal(&CtyValue::Null, &ty(name)).expect("null")
}

fn json_of(name: &str, v: &DynamicValue) -> Value {
    v.to_json(&ty(name)).expect("decodes")
}

fn provider_config(environment: Option<&str>) -> DynamicValue {
    DynamicValue::from_json(
        &json!({ "environment": environment, "key_id": "PK1", "secret_key": SECRET }),
        &schema().provider_config,
    )
    .expect("encodes")
}

async fn configured(server: &MockServer) -> AlpacaProvider {
    let mut p = AlpacaProvider::with_endpoint(server.uri());
    p.configure(&provider_config(None), "1.9.0")
        .await
        .expect("configures");
    p
}

fn live_settings(margin: &str, suspended: bool) -> Value {
    json!({
        "disable_overnight_trading": false,
        "fractional_trading": true,
        "max_margin_multiplier": margin,
        "max_options_trading_level": 0,
        "no_shorting": true,
        "ptp_no_exception_entry": false,
        "suspend_trade": suspended,
        "trade_confirm_email": "all",
        "a_field_added_later": 1
    })
}

async fn answers(server: &MockServer, verb: &str, body: Value) {
    Mock::given(method(verb))
        .and(path(SETTINGS_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

#[tokio::test]
async fn only_declared_settings_are_sent_with_the_account_keys() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path(SETTINGS_PATH))
        .and(header("APCA-API-KEY-ID", "PK1"))
        .and(header("APCA-API-SECRET-KEY", SECRET))
        .and(body_json(
            json!({ "max_margin_multiplier": "1", "no_shorting": true }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(live_settings("1", false)))
        .expect(1)
        .mount(&server)
        .await;
    let mut p = configured(&server).await;
    let config = value(
        ACCOUNT_CONFIGURATION,
        &json!({ "max_margin_multiplier": "1", "no_shorting": true }),
    );
    let none = null(ACCOUNT_CONFIGURATION);
    let plan = p
        .plan_resource_change(ACCOUNT_CONFIGURATION, &none, &config, &config)
        .await
        .expect("plans");
    let state = p
        .apply_resource_change(ACCOUNT_CONFIGURATION, &none, &plan.state, &config)
        .await
        .expect("applies");
    let state = json_of(ACCOUNT_CONFIGURATION, &state);
    assert_eq!(state["id"], "account");
    assert_eq!(state["max_margin_multiplier"], "1");
    assert_eq!(state["trade_confirm_email"], "all");
}

#[tokio::test]
async fn an_unchanged_account_plans_no_change_and_a_drifted_one_does() {
    let server = MockServer::start().await;
    answers(&server, "GET", live_settings("4", false)).await;
    let mut p = configured(&server).await;
    let refreshed = p
        .read_resource(ACCOUNT_CONFIGURATION, &null(ACCOUNT_CONFIGURATION))
        .await
        .expect("reads")
        .expect("exists");
    for (declared, changes) in [("4", false), ("1", true)] {
        let config = value(
            ACCOUNT_CONFIGURATION,
            &json!({ "max_margin_multiplier": declared }),
        );
        let plan = p
            .plan_resource_change(ACCOUNT_CONFIGURATION, &refreshed, &config, &config)
            .await
            .expect("plans");
        assert_eq!(plan.state != refreshed, changes, "declared {declared}");
        assert!(plan.requires_replace.is_empty());
    }
}

#[tokio::test]
async fn a_setting_alpaca_accepts_and_ignores_fails_and_keeps_the_state() {
    let server = MockServer::start().await;
    answers(&server, "PATCH", live_settings("4", false)).await;
    let mut p = configured(&server).await;
    let config = value(
        ACCOUNT_CONFIGURATION,
        &json!({ "max_margin_multiplier": "1" }),
    );
    let none = null(ACCOUNT_CONFIGURATION);
    let error = p
        .apply_resource_change(ACCOUNT_CONFIGURATION, &none, &config, &config)
        .await
        .expect_err("margin stayed on");
    let ProviderError::PartiallyApplied { diags, state } = error else {
        panic!("expected a partial apply, got {error}")
    };
    assert!(diags[0].summary.contains("max_margin_multiplier"));
    assert_eq!(
        json_of(ACCOUNT_CONFIGURATION, &state)["max_margin_multiplier"],
        "4"
    );
}

#[tokio::test]
async fn destroying_the_settings_calls_nothing() {
    let server = MockServer::start().await;
    let mut p = configured(&server).await;
    let prior = value(ACCOUNT_CONFIGURATION, &json!({ "id": "account" }));
    let none = null(ACCOUNT_CONFIGURATION);
    p.apply_resource_change(ACCOUNT_CONFIGURATION, &prior, &none, &none)
        .await
        .expect("drops the state");
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded")
            .is_empty()
    );
}

#[tokio::test]
async fn illegal_values_are_refused_at_plan() {
    let server = MockServer::start().await;
    let mut p = configured(&server).await;
    for (kind, config) in [
        (
            ACCOUNT_CONFIGURATION,
            json!({ "max_margin_multiplier": "3" }),
        ),
        (
            ACCOUNT_CONFIGURATION,
            json!({ "max_options_trading_level": 4 }),
        ),
        (
            ACCOUNT_CONFIGURATION,
            json!({ "trade_confirm_email": "some" }),
        ),
        (WATCHLIST, json!({ "symbols": ["VT"] })),
        (WATCHLIST, json!({ "name": "w", "symbols": ["vt"] })),
        (WATCHLIST, json!({ "name": "w", "symbols": ["VT", "VT"] })),
    ] {
        let v = value(kind, &config);
        p.plan_resource_change(kind, &null(kind), &v, &v)
            .await
            .expect_err(&config.to_string());
    }
}

#[tokio::test]
async fn a_watchlist_is_created_read_back_and_gone_when_deleted() {
    let server = MockServer::start().await;
    let remote = json!({
        "id": "w1", "name": "core", "assets": [{ "symbol": "VT" }, { "symbol": "BND" }]
    });
    Mock::given(method("POST"))
        .and(path("/v2/watchlists"))
        .and(body_json(
            json!({ "name": "core", "symbols": ["VT", "BND"] }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(remote))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v2/watchlists/w1"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let mut p = configured(&server).await;
    let none = null(WATCHLIST);
    let config = value(
        WATCHLIST,
        &json!({ "name": "core", "symbols": ["VT", "BND"] }),
    );
    let plan = p
        .plan_resource_change(WATCHLIST, &none, &config, &config)
        .await
        .expect("plans");
    let state = p
        .apply_resource_change(WATCHLIST, &none, &plan.state, &config)
        .await
        .expect("creates");
    assert_eq!(
        json_of(WATCHLIST, &state),
        json!({ "id": "w1", "name": "core", "symbols": ["VT", "BND"] })
    );
    let again = p
        .plan_resource_change(WATCHLIST, &state, &config, &config)
        .await
        .expect("plans");
    assert_eq!(again.state, state);
    p.apply_resource_change(WATCHLIST, &state, &none, &none)
        .await
        .expect("deletes");
    let gone = p.read_resource(WATCHLIST, &state).await.expect("reads");
    assert!(gone.is_none());
}

#[tokio::test]
async fn a_rejected_key_is_an_error_that_never_shows_the_secret() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({ "message": "forbidden." })))
        .mount(&server)
        .await;
    let mut p = configured(&server).await;
    let error = p
        .read_resource(ACCOUNT_CONFIGURATION, &null(ACCOUNT_CONFIGURATION))
        .await
        .expect_err("a rejected key is not an absent account")
        .to_string();
    assert!(error.contains("403"), "{error}");
    assert!(!error.contains(SECRET), "{error}");
}

#[tokio::test]
async fn orders_and_positions_are_refused() {
    let server = MockServer::start().await;
    let mut p = configured(&server).await;
    let any = null(WATCHLIST);
    for kind in ["alpaca_order", "alpaca_position"] {
        let error = p
            .apply_resource_change(kind, &any, &any, &any)
            .await
            .expect_err(kind)
            .to_string();
        assert!(error.contains("actions, not state"), "{error}");
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded")
            .is_empty()
    );
}

#[tokio::test]
async fn the_environment_is_paper_unless_live_is_named() {
    assert_eq!(Environment::parse(None).expect("paper"), Environment::Paper);
    assert_eq!(
        Environment::parse(Some("live")).expect("live"),
        Environment::Live
    );
    assert!(Environment::Paper.endpoint().contains("paper-api"));
    let mut p = AlpacaProvider::new();
    p.configure(&provider_config(Some("production")), "1.9.0")
        .await
        .expect_err("not a legal environment");
}

#[tokio::test]
async fn the_engine_serves_alpaca_with_no_binary_and_reads_the_account() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/account"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "id": "a1", "cash": "12.5", "pending_transfer_in": "0", "multiplier": "1" }),
        ))
        .mount(&server)
        .await;
    let uri = server.uri();
    let td = tempfile::tempdir().expect("tempdir");
    let instance = ProviderInstance::default_instance("alpaca").expect("a provider name");
    let ctx = ApplyContext::new(td.path().to_path_buf())
        .with_provider_factory(Arc::new(
            RoutingProviderFactory::new().with_native("alpaca", move || {
                Box::new(AlpacaProvider::with_endpoint(uri.clone()))
            }),
        ))
        .with_provider_config("alpaca", json!({ "key_id": "PK1", "secret_key": SECRET }));
    let mut live = dial_configured_provider(&ctx, &instance)
        .await
        .expect("dials in process");
    let empty = DynamicValue::from_json(&json!({}), &CtyType::object([])).expect("encodes");
    let account = live
        .provider_mut()
        .read_data_source(ACCOUNT, &empty)
        .await
        .expect("reads")
        .expect("exists");
    let ty = schema().data_source(ACCOUNT).cloned().expect("served");
    assert_eq!(account.to_json(&ty).expect("decodes")["cash"], "12.5");
}
