use std::sync::{Arc, Mutex};

use magma_cty::{CtyType, CtyValue, DynamicValue};
use magma_provider_api::Provider;
use magma_provider_residue::{ENTRY, ResidueProvider, schema};
use serde_json::{Map, Value, json};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

#[derive(Clone, Default)]
struct Cloud(
    Arc<Mutex<Vec<(String, &'static str)>>>,
    Arc<Mutex<Vec<String>>>,
);

impl Respond for Cloud {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let head = |k: &str| {
            r.headers
                .get(k)
                .map(|v| v.to_str().unwrap().to_string())
                .unwrap_or_default()
        };
        if r.url.path() == "/sts" {
            let role = String::from_utf8_lossy(&r.body).contains("role%2Fcollector");
            return ResponseTemplate::new(if role { 200 } else { 403 }).set_body_json(json!({"AssumeRoleWithWebIdentityResponse": {"AssumeRoleWithWebIdentityResult": {"Credentials": {"AccessKeyId": "ASIA1", "SecretAccessKey": "s", "SessionToken": "t"}}}}));
        }
        let signed = head("authorization");
        if !signed.contains("/us-east-1/ecs/aws4_request")
            || !signed.contains("x-amz-target")
            || !head("host").starts_with("127.0.0.1:")
        {
            return ResponseTemplate::new(400)
                .set_body_json(json!({"__type": "AccessDeniedException"}));
        }
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        let mut all = self.0.lock().unwrap();
        let target = head("x-amz-target");
        match target.as_str() {
            "Ecs.List" => {
                let want = body["status"].as_str().unwrap();
                let arns: Vec<&String> = all
                    .iter()
                    .filter(|(_, s)| *s == want)
                    .map(|(a, _)| a)
                    .collect();
                return ResponseTemplate::new(200).set_body_json(json!({"arns": arns}));
            }
            "Ecs.Retire" => {
                let one = all
                    .iter_mut()
                    .find(|(a, _)| body["one"] == json!(a))
                    .unwrap();
                one.1 = "INACTIVE";
            }
            "Ecs.Delete" => {
                let one = all
                    .iter_mut()
                    .find(|(a, _)| body["these"] == json!([a]))
                    .unwrap();
                if one.1 != "INACTIVE" {
                    return ResponseTemplate::new(400)
                        .set_body_json(json!({"__type": "ClientException"}));
                }
                one.1 = "DELETE_IN_PROGRESS";
            }
            _ => {
                return ResponseTemplate::new(400)
                    .set_body_json(json!({"__type": "InvalidAction"}));
            }
        }
        self.1.lock().unwrap().push(target);
        ResponseTemplate::new(200).set_body_json(json!({}))
    }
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

fn entry(at: &str, status: &str, drop: &str, body: &str) -> Value {
    json!({
        "name": status, "endpoint": at, "role_arn": "arn:aws:iam::1:role/collector",
        "aws_service": "ecs", "aws_region": "us-east-1",
        "find_path": "/", "find_target": "Ecs.List", "find_body": format!(r#"{{"status":"{status}"}}"#), "find_list": "arns", "find_has": "task-definition/app-1:",
        "drop_path": "/", "drop_target": drop, "drop_body": body, "wait_seconds": 0
    })
}

async fn world() -> (Cloud, MockServer, ResidueProvider, tempfile::NamedTempFile) {
    let cloud = Cloud::default();
    let arn = |x: &str| format!("arn:aws:ecs:us-east-1:1:task-definition/{x}");
    cloud.0.lock().unwrap().extend([
        (arn("app-1:1"), "ACTIVE"),
        (arn("app-1:2"), "ACTIVE"),
        (arn("app-11:1"), "ACTIVE"),
    ]);
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(cloud.clone())
        .mount(&server)
        .await;
    let token = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token.path(), "pod-token").unwrap();
    let mut p = ResidueProvider::default();
    let config = json!({"role_arn": "arn:aws:iam::1:role/maker", "token_file": token.path(), "sts_endpoint": format!("{}/sts", server.uri())});
    p.configure(&full(&schema().provider_config, &config), "1")
        .await
        .unwrap();
    (cloud, server, p, token)
}

#[tokio::test]
async fn every_revision_is_retired_then_deleted_as_the_role_that_may_and_no_other_family_is_touched()
 {
    let (cloud, server, mut p, _token) = world().await;
    let ty = schema().resource(ENTRY).cloned().unwrap();
    let null = DynamicValue::marshal(&CtyValue::Null, &ty).unwrap();
    for (status, drop, body) in [
        ("ACTIVE", "Ecs.Retire", r#"{"one":"{found}"}"#),
        ("INACTIVE", "Ecs.Delete", r#"{"these":["{found}"]}"#),
    ] {
        let e = full(&ty, &entry(&server.uri(), status, drop, body));
        p.plan_resource_change(ENTRY, &null, &e, &e).await.unwrap();
        p.apply_resource_change(ENTRY, &null, &e, &e).await.unwrap();
        p.apply_resource_change(ENTRY, &e, &null, &null)
            .await
            .unwrap();
    }
    assert_eq!(
        *cloud.1.lock().unwrap(),
        ["Ecs.Retire", "Ecs.Retire", "Ecs.Delete", "Ecs.Delete"]
    );
    let states: Vec<&str> = cloud.0.lock().unwrap().iter().map(|(_, s)| *s).collect();
    assert_eq!(
        states,
        ["DELETE_IN_PROGRESS", "DELETE_IN_PROGRESS", "ACTIVE"]
    );
}

#[tokio::test]
async fn an_aws_entry_that_is_half_declared_or_not_allowed_is_not_made() {
    let (_, server, mut p, _token) = world().await;
    let ty = schema().resource(ENTRY).cloned().unwrap();
    let null = DynamicValue::marshal(&CtyValue::Null, &ty).unwrap();
    let good = entry(
        &server.uri(),
        "ACTIVE",
        "Ecs.Retire",
        r#"{"one":"{found}"}"#,
    );
    for (key, value) in [
        ("aws_region", json!(null)),
        ("find_ends", json!("task-definition/app-1")),
        ("find_has", json!("app-1:")),
        ("sign_in_path", json!("/auth")),
    ] {
        let mut d = good.clone();
        d[key] = value;
        let e = full(&ty, &d);
        assert!(
            p.plan_resource_change(ENTRY, &null, &e, &e).await.is_err(),
            "{key}"
        );
    }
    let mut d = good;
    d["role_arn"] = json!(null);
    let e = full(&ty, &d);
    assert!(p.apply_resource_change(ENTRY, &null, &e, &e).await.is_err());
}

#[tokio::test]
async fn a_refusal_ends_the_removal_at_once_and_a_list_of_many_pages_is_never_read_as_whole() {
    for (says, code, want) in [
        (
            json!({"__type": "com.amazonaws#AccessDeniedException"}),
            400,
            "403",
        ),
        (json!({"arns": [], "nextToken": "more"}), 200, "more pages"),
    ] {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/sts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"AssumeRoleWithWebIdentityResponse": {"AssumeRoleWithWebIdentityResult": {"Credentials": {"AccessKeyId": "ASIA1", "SecretAccessKey": "s", "SessionToken": "t"}}}})))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path("/"))
            .respond_with(ResponseTemplate::new(code).set_body_json(says))
            .mount(&server)
            .await;
        let token = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token.path(), "pod-token").unwrap();
        let mut p = ResidueProvider::default();
        let config =
            json!({"token_file": token.path(), "sts_endpoint": format!("{}/sts", server.uri())});
        p.configure(&full(&schema().provider_config, &config), "1")
            .await
            .unwrap();
        let ty = schema().resource(ENTRY).cloned().unwrap();
        let null = DynamicValue::marshal(&CtyValue::Null, &ty).unwrap();
        let mut e = entry(
            &server.uri(),
            "ACTIVE",
            "Ecs.Retire",
            r#"{"one":"{found}"}"#,
        );
        e["wait_seconds"] = json!(60);
        let e = full(&ty, &e);
        let gone = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            p.apply_resource_change(ENTRY, &e, &null, &null),
        );
        let why = format!(
            "{:?}",
            gone.await
                .expect("it waits for what will not change")
                .err()
                .expect(want)
        );
        assert!(
            why.contains(want) && !why.contains("not proven gone"),
            "{why}"
        );
    }
}
