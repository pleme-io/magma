use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use magma_provider_api::ProviderError;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::refused;

pub const DEFAULT_TOKEN_FILE: &str = "/var/run/secrets/eks.amazonaws.com/serviceaccount/token";
pub const DEFAULT_STS: &str = "https://sts.amazonaws.com";

const SIGNED_HOST: &str = "sts.amazonaws.com";
const SIGNED_REGION: &str = "us-east-1";
const ASKS: &str = "Action=GetCallerIdentity&Version=2011-06-15";
const FORM: &str = "application/x-www-form-urlencoded; charset=utf-8";

#[derive(Clone, Default)]
pub(crate) struct Role {
    pub arn: String,
    pub token_file: String,
    pub session_name: String,
    pub sts: String,
}

pub(crate) struct Session {
    pub key_id: String,
    pub secret: String,
    pub token: String,
}

fn hmac(key: &[u8], text: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(text.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

pub(crate) fn signature(
    secret: &str,
    day: &str,
    region: &str,
    service: &str,
    text: &str,
) -> String {
    let mut key = format!("AWS4{secret}").into_bytes();
    for part in [day, region, service, "aws4_request"] {
        key = hmac(&key, part);
    }
    hex::encode(hmac(&key, text))
}

pub(crate) struct Ask<'a> {
    pub service: &'a str,
    pub region: &'a str,
    pub host: &'a str,
    pub content: &'a str,
    pub target: &'a str,
    pub body: &'a str,
}

pub(crate) fn signed(
    s: &Session,
    ask: &Ask<'_>,
    now: DateTime<Utc>,
) -> Vec<(&'static str, String)> {
    let at = now.format("%Y%m%dT%H%M%SZ").to_string();
    let day = &at[..8];
    let mut sent = vec![
        ("Content-Type", ask.content.to_string()),
        ("Host", ask.host.to_string()),
        ("X-Amz-Date", at.clone()),
        ("X-Amz-Security-Token", s.token.clone()),
    ];
    if !ask.target.is_empty() {
        sent.push(("X-Amz-Target", ask.target.to_string()));
    }
    let names: Vec<String> = sent.iter().map(|(k, _)| k.to_lowercase()).collect();
    let names = names.join(";");
    let lines: String = sent
        .iter()
        .map(|(k, v)| format!("{}:{v}\n", k.to_lowercase()))
        .collect();
    let request = format!(
        "POST\n/\n\n{lines}\n{names}\n{}",
        hex::encode(Sha256::digest(ask.body))
    );
    let scope = format!("{day}/{}/{}/aws4_request", ask.region, ask.service);
    let text = format!(
        "AWS4-HMAC-SHA256\n{at}\n{scope}\n{}",
        hex::encode(Sha256::digest(request))
    );
    let signed = signature(&s.secret, day, ask.region, ask.service, &text);
    sent.push((
        "Authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signed}",
            s.key_id
        ),
    ));
    sent
}

pub(crate) fn caller_token(s: &Session, now: DateTime<Utc>) -> String {
    let ask = Ask {
        service: "sts",
        region: SIGNED_REGION,
        host: SIGNED_HOST,
        content: FORM,
        target: "",
        body: ASKS,
    };
    let headers: serde_json::Map<String, Value> = signed(s, &ask, now)
        .into_iter()
        .filter(|(k, _)| *k != "Host")
        .map(|(k, v)| (k.to_string(), json!([v])))
        .collect();
    STANDARD.encode(
        json!({
            "sts_request_method": "POST",
            "sts_request_url": STANDARD.encode(format!("https://{SIGNED_HOST}/")),
            "sts_request_body": STANDARD.encode(ASKS),
            "sts_request_headers": STANDARD.encode(Value::Object(headers).to_string()),
        })
        .to_string(),
    )
}

impl Role {
    pub(crate) async fn enter(&self, http: &reqwest::Client) -> Result<Session, ProviderError> {
        let token = tokio::fs::read_to_string(&self.token_file)
            .await
            .map_err(|e| {
                refused(
                    format!("residue: the token file {} cannot be read", self.token_file),
                    e.to_string(),
                )
            })?;
        let response = http
            .post(&self.sts)
            .header("Accept", "application/json")
            .form(&[
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", self.arn.as_str()),
                ("RoleSessionName", self.session_name.as_str()),
                ("WebIdentityToken", token.trim()),
            ])
            .send()
            .await
            .map_err(|e| ProviderError::Transport(format!("residue: STS: {e}")))?;
        let status = response.status();
        if status.is_server_error() || status.as_u16() == 429 {
            return Err(ProviderError::Transport(format!(
                "residue: STS answered {status}"
            )));
        }
        let answer: Value = response.json().await.unwrap_or(Value::Null);
        let of = |key: &str| {
            answer
                .pointer(&format!(
                    "/AssumeRoleWithWebIdentityResponse/AssumeRoleWithWebIdentityResult/Credentials/{key}"
                ))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        match (of("AccessKeyId"), of("SecretAccessKey"), of("SessionToken")) {
            (Some(key_id), Some(secret), Some(token)) if status.is_success() => Ok(Session {
                key_id,
                secret,
                token,
            }),
            _ => Err(refused(
                format!("residue: STS does not let the operator be {}", self.arn),
                format!(
                    "{status} {}",
                    answer
                        .pointer("/Error/Code")
                        .and_then(Value::as_str)
                        .unwrap_or("no session in the answer")
                ),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_is_the_one_aws_documents() {
        assert_eq!(
            signature(
                "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                "20150830",
                "us-east-1",
                "iam",
                "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\nf536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59",
            ),
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn a_call_is_signed_as_the_aws_library_signs_it() {
        let session = Session {
            key_id: "ASIA1".into(),
            secret: "secret-half".into(),
            token: "session-half".into(),
        };
        let now = DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
            .unwrap()
            .to_utc();
        let of = |service, host, content, target, body| {
            let ask = Ask {
                service,
                region: "us-east-1",
                host,
                content,
                target,
                body,
            };
            signed(&session, &ask, now)
                .into_iter()
                .find(|(k, _)| *k == "Authorization")
                .unwrap()
                .1
        };
        assert_eq!(
            of(
                "ecs",
                "ecs.us-east-1.amazonaws.com",
                "application/x-amz-json-1.1",
                "Service.List",
                r#"{"family":"app"}"#
            ),
            "AWS4-HMAC-SHA256 Credential=ASIA1/20260102/us-east-1/ecs/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=f6c18d20223cab6ef353245f46ad6fdfddd6bf6af8077801a8bc01d93b57c14d"
        );
        assert_eq!(
            of("sts", SIGNED_HOST, FORM, "", ASKS),
            "AWS4-HMAC-SHA256 Credential=ASIA1/20260102/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, Signature=09930c0fd697c64d46093ca0615ff5ec3c2c9b8a24eff78f68caf21bfa882221"
        );
    }
}
