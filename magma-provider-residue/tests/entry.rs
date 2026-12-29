use std::sync::{Arc, Mutex};

use magma_cty::{CtyType, CtyValue, DynamicValue};
use magma_provider_api::{Provider, ProviderError};
use magma_provider_residue::{ENTRY, ResidueProvider, schema};
use serde_json::{Map, Value, json};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const MINE: &str = "acc-1/p-ours/test-one-part";

#[derive(Default)]
struct Api {
    entries: Vec<String>,
    busy: usize,
    lies: bool,
    sign_in: Option<u16>,
    away: usize,
    drop: Option<u16>,
    list: Option<Value>,
    calls: Vec<String>,
    dropped: Vec<Value>,
}

#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Api>>);

impl Respond for Shared {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let mut api = self.0.lock().unwrap();
        api.calls.push(r.url.path().to_string());
        if r.url.path() == "/sts" {
            let form = String::from_utf8_lossy(&r.body).to_string();
            if !form.contains("WebIdentityToken=pod-token") || !form.contains("role%2Fmake") {
                return ResponseTemplate::new(403)
                    .set_body_json(json!({"Error": {"Code": "AccessDenied"}}));
            }
            return ResponseTemplate::new(200).set_body_json(json!({"AssumeRoleWithWebIdentityResponse": {"AssumeRoleWithWebIdentityResult": {"Credentials": {"AccessKeyId": "ASIA1", "SecretAccessKey": "secret-half", "SessionToken": "session-half"}}}}));
        }
        if api.away > 0 {
            api.away -= 1;
            return ResponseTemplate::new(503);
        }
        let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        match r.url.path() {
            "/auth" => {
                if let Some(code) = api.sign_in {
                    return ResponseTemplate::new(code);
                }
                let long = body["proof"].as_str().is_some_and(|p| p.len() > 200);
                if long {
                    ResponseTemplate::new(200).set_body_json(json!({"token": "t-1"}))
                } else {
                    ResponseTemplate::new(401)
                }
            }
            _ if body["token"] != "t-1" => ResponseTemplate::new(401),
            "/list" => {
                let all: Vec<Value> = api.entries.iter().map(|e| json!({"key": e})).collect();
                ResponseTemplate::new(200)
                    .set_body_json(api.list.clone().unwrap_or_else(|| json!({"all": all})))
            }
            "/drop" => {
                if let Some(code) = api.drop {
                    return ResponseTemplate::new(code);
                }
                if api.busy > 0 {
                    api.busy -= 1;
                    return ResponseTemplate::new(400).set_body_string("still active");
                }
                api.dropped.push(body.clone());
                if !api.lies {
                    api.entries.retain(|e| json!(e) != body["which"]);
                }
                ResponseTemplate::new(200)
            }
            _ => ResponseTemplate::new(404),
        }
    }
}

fn ty() -> CtyType {
    schema().resource(ENTRY).cloned().unwrap()
}

fn full(of: &CtyType, partial: &Value) -> DynamicValue {
    let CtyType::Object(fields) = of else {
        panic!("object")
    };
    let all: Map<String, Value> = fields
        .keys()
        .map(|k| (k.clone(), partial.get(k).cloned().unwrap_or(Value::Null)))
        .collect();
    DynamicValue::from_json(&Value::Object(all), of).unwrap()
}

fn null() -> DynamicValue {
    DynamicValue::marshal(&CtyValue::Null, &ty()).unwrap()
}

fn declared(endpoint: &str) -> Value {
    json!({
        "name": "the name of part one", "endpoint": endpoint,
        "sign_in_path": "/auth", "sign_in_body": r#"{"proof":"{identity}"}"#, "sign_in_token": "token",
        "find_path": "/list", "find_body": r#"{"token":"{token}"}"#, "find_list": "all", "find_key": "key", "find_ends": "/p-ours/test-one-part",
        "drop_path": "/drop", "drop_body": r#"{"token":"{token}","which":"{found}","force":false}"#,
        "wait_seconds": 3, "every_seconds": 1
    })
}

struct Bench {
    api: Shared,
    server: MockServer,
    provider: ResidueProvider,
    _token: tempfile::NamedTempFile,
}

async fn bench(api: Api, role: Option<&str>) -> Bench {
    let api = Shared(Arc::new(Mutex::new(api)));
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(api.clone())
        .mount(&server)
        .await;
    let token = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token.path(), "pod-token\n").unwrap();
    let mut provider = ResidueProvider::default();
    let config = json!({"role_arn": role, "token_file": token.path(), "sts_endpoint": format!("{}/sts", server.uri())});
    provider
        .configure(&full(&schema().provider_config, &config), "1")
        .await
        .unwrap();
    Bench {
        api,
        server,
        provider,
        _token: token,
    }
}

const ROLE: Option<&str> = Some("arn:aws:iam::1:role/make");

fn holds(names: &[&str]) -> Api {
    Api {
        entries: names.iter().map(ToString::to_string).collect(),
        ..Api::default()
    }
}

impl Bench {
    async fn destroy(&mut self) -> Result<DynamicValue, ProviderError> {
        let prior = full(&ty(), &declared(&self.server.uri()));
        self.provider
            .apply_resource_change(ENTRY, &prior, &null(), &null())
            .await
    }
}

fn why(r: Result<DynamicValue, ProviderError>) -> String {
    format!("{:?}", r.expect_err("must fail"))
}

#[tokio::test]
async fn making_an_entry_only_looks_and_reading_it_calls_nobody() {
    let mut b = bench(Api::default(), ROLE).await;
    let config = full(&ty(), &declared(&b.server.uri()));
    let plan = b
        .provider
        .plan_resource_change(ENTRY, &null(), &config, &config)
        .await
        .unwrap();
    let state = b
        .provider
        .apply_resource_change(ENTRY, &null(), &plan.state, &config)
        .await
        .unwrap();
    assert!(
        b.provider
            .read_resource(ENTRY, &state)
            .await
            .unwrap()
            .is_some()
    );
    let again = b
        .provider
        .plan_resource_change(ENTRY, &state, &config, &config)
        .await
        .unwrap();
    assert_eq!(
        again.state.to_json(&ty()).unwrap(),
        state.to_json(&ty()).unwrap()
    );
    assert_eq!(b.api.0.lock().unwrap().calls, ["/sts", "/auth", "/list"]);
}

#[tokio::test]
async fn an_entry_that_could_not_be_removed_later_is_not_made() {
    for api in [
        Api {
            sign_in: Some(403),
            ..Api::default()
        },
        Api {
            list: Some(json!({})),
            ..Api::default()
        },
    ] {
        let mut b = bench(api, ROLE).await;
        let config = full(&ty(), &declared(&b.server.uri()));
        let made = b
            .provider
            .apply_resource_change(ENTRY, &null(), &config, &config)
            .await;
        assert!(made.is_err());
    }
}

#[tokio::test]
async fn a_destroy_waits_until_the_entry_may_go_and_takes_nothing_else() {
    let mut api = holds(&[
        MINE,
        "acc-1/p-them/test-one-part",
        "acc-1/p-ours/test-two-part",
    ]);
    api.busy = 2;
    let mut b = bench(api, ROLE).await;
    b.destroy().await.unwrap();
    let api = b.api.0.lock().unwrap();
    assert_eq!(
        api.entries,
        ["acc-1/p-them/test-one-part", "acc-1/p-ours/test-two-part"]
    );
    assert_eq!(
        api.dropped,
        [json!({"token": "t-1", "which": MINE, "force": false})]
    );
}

#[tokio::test]
async fn an_entry_that_was_never_made_is_gone() {
    for list in [json!({"all": []}), json!({"all": null})] {
        let mut b = bench(
            Api {
                list: Some(list),
                ..Api::default()
            },
            ROLE,
        )
        .await;
        b.destroy().await.unwrap();
        assert!(b.api.0.lock().unwrap().dropped.is_empty());
    }
}

#[tokio::test]
async fn a_removal_is_believed_only_when_the_entry_is_not_listed() {
    let mut api = holds(&[MINE]);
    api.lies = true;
    let said = why(bench(api, ROLE).await.destroy().await);
    assert!(
        said.contains("not proven gone") && said.contains(MINE),
        "{said}"
    );
}

#[tokio::test]
async fn what_cannot_be_read_or_is_not_one_entry_is_an_error() {
    let cases = [
        (
            Api {
                sign_in: Some(403),
                ..holds(&[MINE])
            },
            "403",
        ),
        (
            Api {
                list: Some(json!({})),
                ..holds(&[MINE])
            },
            "gave no list",
        ),
        (
            Api {
                drop: Some(403),
                ..holds(&[MINE])
            },
            "403",
        ),
        (
            holds(&[MINE, "acc-2/p-ours/test-one-part"]),
            "2 entries end with",
        ),
    ];
    for (api, want) in cases {
        let mut b = bench(api, ROLE).await;
        let said = why(b.destroy().await);
        assert!(said.contains(want), "{want}: {said}");
        assert!(!said.contains("not proven gone"), "{want}: {said}");
        assert!(b.api.0.lock().unwrap().dropped.is_empty(), "{want}");
        assert!(
            !said.contains("secret-half")
                && !said.contains("session-half")
                && !said.contains("t-1"),
            "{said}"
        );
    }
    assert!(why(bench(holds(&[MINE]), None).await.destroy().await).contains("role_arn"));
    assert!(
        why(bench(holds(&[MINE]), Some("arn:aws:iam::1:role/other"))
            .await
            .destroy()
            .await)
        .contains("AccessDenied")
    );
}

#[tokio::test]
async fn a_declaration_that_could_reach_too_far_is_refused_at_the_plan() {
    let mut b = bench(Api::default(), ROLE).await;
    for (key, value) in [
        ("find_ends", json!("-part")),
        ("drop_body", json!(r#"{"which":"all"}"#)),
        ("endpoint", json!("http://example.com")),
        ("find_path", json!("list")),
        ("find_body", json!("{")),
        ("sign_in_token", json!(null)),
        ("name", json!(null)),
        ("wait_seconds", json!(1501)),
        ("every_seconds", json!(0)),
    ] {
        let mut d = declared(&b.server.uri());
        d[key] = value;
        let config = full(&ty(), &d);
        assert!(
            b.provider
                .plan_resource_change(ENTRY, &null(), &config, &config)
                .await
                .is_err(),
            "{key}"
        );
    }
}

#[tokio::test]
async fn an_api_that_is_away_for_a_moment_stops_neither_the_making_nor_the_removal() {
    let mut api = holds(&[MINE]);
    api.away = 1;
    let mut b = bench(api, ROLE).await;
    let config = full(&ty(), &declared(&b.server.uri()));
    b.provider
        .apply_resource_change(ENTRY, &null(), &config, &config)
        .await
        .unwrap();
    b.api.0.lock().unwrap().away = 1;
    b.destroy().await.unwrap();
    assert!(b.api.0.lock().unwrap().entries.is_empty());
}

#[tokio::test]
async fn an_api_that_stays_away_ends_the_removal_in_time_and_says_so() {
    let mut api = holds(&[MINE]);
    api.away = usize::MAX;
    let mut b = bench(api, ROLE).await;
    let began = std::time::Instant::now();
    let said = why(b.destroy().await);
    assert!(
        said.contains("not proven gone") && said.contains("503"),
        "{said}"
    );
    assert!(began.elapsed().as_secs() <= 5);
}
