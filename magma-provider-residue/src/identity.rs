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

#[derive(Clone)]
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

pub(crate) fn caller_token(s: &Session, now: DateTime<Utc>) -> String {
    let at = now.format("%Y%m%dT%H%M%SZ").to_string();
    let day = &at[..8];
    let names = "content-type;host;x-amz-date;x-amz-security-token";
    let request = format!(
        "POST\n/\n\ncontent-type:{FORM}\nhost:{SIGNED_HOST}\nx-amz-date:{at}\nx-amz-security-token:{}\n\n{names}\n{}",
        s.token,
        hex::encode(Sha256::digest(ASKS))
    );
    let scope = format!("{day}/{SIGNED_REGION}/sts/aws4_request");
    let text = format!(
        "AWS4-HMAC-SHA256\n{at}\n{scope}\n{}",
        hex::encode(Sha256::digest(request))
    );
    let signed = signature(&s.secret, day, SIGNED_REGION, "sts", &text);
    let headers = json!({
        "Authorization": [format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signed}", s.key_id)],
        "Content-Type": [FORM],
        "X-Amz-Date": [at],
        "X-Amz-Security-Token": [s.token],
    });
    STANDARD.encode(
        json!({
            "sts_request_method": "POST",
            "sts_request_url": STANDARD.encode(format!("https://{SIGNED_HOST}/")),
            "sts_request_body": STANDARD.encode(ASKS),
            "sts_request_headers": STANDARD.encode(headers.to_string()),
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
}
