mod identity;
mod schema;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use magma_cty::{CtyType, CtyValue, DynamicValue};
use magma_provider_api::{Diag, PlannedChange, Provider, ProviderError, ProviderSchema, Severity};
use reqwest::StatusCode;
use serde_json::{Map, Value, json};

use identity::Role;
pub use identity::{DEFAULT_STS, DEFAULT_TOKEN_FILE};
pub use schema::{ENTRY, schema};

const CALL: Duration = Duration::from_secs(30);
const LOOK: Duration = Duration::from_secs(60);
const PAUSE: Duration = Duration::from_secs(2);
const WAIT_SECONDS: u64 = 1200;
const EVERY_SECONDS: u64 = 20;
const MOST_WAIT_SECONDS: u64 = 1500;
const SHORTEST_END: usize = 8;

type Attrs = BTreeMap<String, CtyValue>;

#[derive(Default)]
pub struct ResidueProvider {
    http: Option<reqwest::Client>,
    role: Option<String>,
    base: Role,
}

pub(crate) fn refused(summary: impl Into<String>, detail: impl Into<String>) -> ProviderError {
    ProviderError::Diagnostics(vec![Diag {
        severity: Severity::Error,
        summary: summary.into(),
        detail: detail.into(),
    }])
}

fn codec(e: &magma_cty::CtyError) -> ProviderError {
    refused("residue: value does not match the schema", e.to_string())
}

fn entry_type(op: &str, type_name: &str) -> Result<CtyType, ProviderError> {
    schema().resource(type_name).cloned().ok_or_else(|| {
        refused(
            format!("residue: {op} is not served for {type_name:?}"),
            format!("served resources: {ENTRY}"),
        )
    })
}

fn attrs_of(value: &DynamicValue, ty: &CtyType) -> Result<Option<Attrs>, ProviderError> {
    match value.to_value(ty).map_err(|e| codec(&e))? {
        CtyValue::Object(m) | CtyValue::Map(m) => Ok(Some(m)),
        _ => Ok(None),
    }
}

fn text<'a>(attrs: &'a Attrs, key: &str) -> Option<&'a str> {
    match attrs.get(key) {
        Some(CtyValue::String(s)) if !s.is_empty() => Some(s),
        _ => None,
    }
}

fn unknown(attrs: &Attrs, key: &str) -> bool {
    matches!(attrs.get(key), Some(CtyValue::Unknown))
}

fn seconds(attrs: &Attrs, key: &str, default: u64) -> Option<u64> {
    match attrs.get(key) {
        Some(CtyValue::Number(n)) => n.as_i64().and_then(|n| u64::try_from(n).ok()),
        _ => Some(default),
    }
}

fn validate(a: &Attrs) -> Result<(), ProviderError> {
    let bad = |key: &str, legal: &str| {
        Err(refused(
            format!("{ENTRY}.{key} is not a legal value"),
            format!("legal: {legal}"),
        ))
    };
    for key in schema::REQUIRED {
        if text(a, key).is_none() && !unknown(a, key) {
            return bad(key, "a text, required");
        }
    }
    let given = schema::SIGN_IN
        .iter()
        .filter(|k| text(a, k).is_some() || unknown(a, k))
        .count();
    if given != 0 && given != schema::SIGN_IN.len() {
        return bad(
            "sign_in_path",
            "all of sign_in_path, sign_in_body and sign_in_token, or none",
        );
    }
    let aws = schema::AWS
        .iter()
        .filter(|k| text(a, k).is_some() || unknown(a, k))
        .count();
    if aws != 0 && (aws != schema::AWS.len() || given != 0) {
        return bad(
            "aws_service",
            "all of aws_service, aws_region, find_target and drop_target and no sign_in, or none",
        );
    }
    let both = |x: &str| text(a, x).is_some() || unknown(a, x);
    if both("find_ends") == both("find_has") {
        return bad(
            "find_ends",
            "one of find_ends, for one entry, and find_has, for every one",
        );
    }
    if let Some(v) = text(a, "endpoint")
        && !v.starts_with("https://")
        && !v.starts_with("http://127.0.0.1:")
    {
        return bad("endpoint", "an https address");
    }
    for key in ["sign_in_path", "find_path", "drop_path"] {
        if text(a, key).is_some_and(|v| !v.starts_with('/')) {
            return bad(key, "a path that starts with /");
        }
    }
    for key in ["sign_in_body", "find_body", "drop_body"] {
        if text(a, key).is_some_and(|v| serde_json::from_str::<Value>(v).is_err()) {
            return bad(key, "JSON");
        }
    }
    if let Some(key) = ["find_ends", "find_has"]
        .into_iter()
        .find(|k| text(a, k).is_some_and(|v| v.len() < SHORTEST_END))
    {
        return bad(
            key,
            "8 characters or more, or it could name more than this entry",
        );
    }
    if text(a, "drop_body").is_some_and(|v| !v.contains("{found}")) {
        return bad(
            "drop_body",
            "JSON that names {found}, the entry that is removed",
        );
    }
    if !seconds(a, "wait_seconds", WAIT_SECONDS).is_some_and(|n| n <= MOST_WAIT_SECONDS) {
        return bad(
            "wait_seconds",
            "0 to 1500; the engine gives a destroy 30 minutes",
        );
    }
    if !seconds(a, "every_seconds", EVERY_SECONDS).is_some_and(|n| (1..=300).contains(&n)) {
        return bad("every_seconds", "1 to 300");
    }
    Ok(())
}

fn filled(body: &str, with: &[(&str, &str)]) -> Result<Value, ProviderError> {
    fn fill(v: &mut Value, with: &[(&str, &str)]) {
        match v {
            Value::String(s) => {
                if let Some((_, to)) = with.iter().find(|(from, _)| s == from) {
                    *s = (*to).to_string();
                }
            }
            Value::Array(all) => all.iter_mut().for_each(|x| fill(x, with)),
            Value::Object(all) => all.values_mut().for_each(|x| fill(x, with)),
            _ => {}
        }
    }
    let mut v: Value = serde_json::from_str(body)
        .map_err(|e| refused("residue: a declared body is not JSON", e.to_string()))?;
    fill(&mut v, with);
    Ok(v)
}

struct Entry<'a> {
    provider: &'a ResidueProvider,
    http: &'a reqwest::Client,
    attrs: &'a Attrs,
}

impl Entry<'_> {
    fn of(&self, key: &str) -> &str {
        text(self.attrs, key).unwrap_or_default()
    }

    async fn call(
        &self,
        with: &Way,
        verb: &str,
        body: &Value,
    ) -> Result<(StatusCode, Value), ProviderError> {
        let path = self.of(&format!("{verb}_path"));
        let to = format!("{}{path}", self.of("endpoint").trim_end_matches('/'));
        let lost = |e: reqwest::Error| {
            ProviderError::Transport(format!("residue: {path}: {}", e.without_url()))
        };
        let mut request = self.http.post(to);
        if let Way::Aws(session) = with {
            let host = self.of("endpoint").trim_end_matches('/');
            let body = body.to_string();
            let ask = identity::Ask {
                service: self.of("aws_service"),
                region: self.of("aws_region"),
                host: host.split_once("://").map_or(host, |(_, h)| h),
                content: "application/x-amz-json-1.1",
                target: self.of(&format!("{verb}_target")),
                body: &body,
            };
            for (name, value) in identity::signed(session, &ask, chrono::Utc::now()) {
                request = request.header(name, value);
            }
            request = request.body(body);
        } else {
            request = request.json(body);
        }
        let response = request.send().await.map_err(lost)?;
        let status = response.status();
        let answer = response.text().await.map_err(lost)?;
        let answer: Value = serde_json::from_str(&answer).unwrap_or(Value::String(answer));
        let status = match answer.get("__type").and_then(Value::as_str) {
            Some(t) if t.ends_with("AccessDeniedException") => StatusCode::FORBIDDEN,
            Some(t) if t.ends_with("ThrottlingException") => StatusCode::TOO_MANY_REQUESTS,
            _ => status,
        };
        Ok((status, answer))
    }

    fn said(&self, path: &str, status: StatusCode) -> ProviderError {
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            return ProviderError::Transport(format!("residue: POST {path} answered {status}"));
        }
        refused(
            format!("residue: {} answered {status}", self.of("name")),
            format!("POST {path}"),
        )
    }

    fn role(&self) -> Option<Role> {
        let arn = text(self.attrs, "role_arn").or(self.provider.role.as_deref())?;
        Some(Role {
            arn: arn.to_string(),
            ..self.provider.base.clone()
        })
    }

    async fn sign_in(&self) -> Result<Way, ProviderError> {
        let role = self.role();
        if !self.of("aws_service").is_empty() {
            let role = role.ok_or_else(|| {
                refused(
                    "residue: an AWS entry has no role to be",
                    "declare its role_arn or provider.residue.role_arn",
                )
            })?;
            return Ok(Way::Aws(role.enter(self.http).await?));
        }
        let path = self.of("sign_in_path");
        if path.is_empty() {
            return Ok(Way::Token(String::new()));
        }
        let body = self.of("sign_in_body");
        let identity = match &role {
            Some(role) if body.contains("{identity}") => {
                identity::caller_token(&role.enter(self.http).await?, chrono::Utc::now())
            }
            None if body.contains("{identity}") => {
                return Err(refused(
                    "residue: sign_in_body names {identity}, and the provider has no role_arn",
                    "declare provider.residue.role_arn",
                ));
            }
            _ => String::new(),
        };
        let (status, answer) = self
            .call(
                &Way::Token(String::new()),
                "sign_in",
                &filled(body, &[("{identity}", &identity)])?,
            )
            .await?;
        if !status.is_success() {
            return Err(self.said(path, status));
        }
        answer
            .get(self.of("sign_in_token"))
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(|t| Way::Token(t.to_string()))
            .ok_or_else(|| refused(format!("residue: {path} gave no token"), ""))
    }

    async fn find(&self, way: &Way) -> Result<Vec<String>, ProviderError> {
        let path = self.of("find_path");
        let (status, answer) = self
            .call(
                way,
                "find",
                &filled(self.of("find_body"), &[("{token}", way.token())])?,
            )
            .await?;
        if !status.is_success() {
            return Err(self.said(path, status));
        }
        let all = match answer.get(self.of("find_list")) {
            Some(Value::Array(all)) => all.as_slice(),
            Some(Value::Null) => &[],
            _ => {
                return Err(refused(
                    format!("residue: {path} gave no list {}", self.of("find_list")),
                    "an answer that cannot be read is not an empty one",
                ));
            }
        };
        if answer
            .get("nextToken")
            .and_then(Value::as_str)
            .is_some_and(|t| !t.is_empty())
        {
            return Err(refused(
                format!("residue: {path} has more pages than one"),
                "narrow find_body to the entries of this one part",
            ));
        }
        let (ends, has, key) = (
            self.of("find_ends"),
            self.of("find_has"),
            self.of("find_key"),
        );
        let mine: Vec<String> = all
            .iter()
            .filter_map(|x| if key.is_empty() { Some(x) } else { x.get(key) })
            .filter_map(Value::as_str)
            .filter(|v| {
                if has.is_empty() {
                    v.ends_with(ends)
                } else {
                    v.contains(has)
                }
            })
            .map(str::to_string)
            .collect();
        if has.is_empty() && mine.len() > 1 {
            return Err(refused(
                format!(
                    "residue: {} entries end with {ends:?}, none is removed",
                    mine.len()
                ),
                mine.join(", "),
            ));
        }
        Ok(mine)
    }

    async fn look(&self) -> Result<(), ProviderError> {
        let began = Instant::now();
        loop {
            let seen = match self.sign_in().await {
                Ok(way) => self.find(&way).await.map(|_| ()),
                Err(e) => Err(e),
            };
            match seen {
                Err(e) if passes(&e) && began.elapsed() < LOOK => tokio::time::sleep(PAUSE).await,
                other => return other,
            }
        }
    }

    async fn round(&self) -> Result<Round, ProviderError> {
        let way = self.sign_in().await?;
        let found = self.find(&way).await?;
        if found.is_empty() {
            return Ok(Round::Gone);
        }
        let mut last = String::new();
        for one in &found {
            let body = filled(
                self.of("drop_body"),
                &[("{token}", way.token()), ("{found}", one.as_str())],
            )?;
            let (status, answer) = self.call(&way, "drop", &body).await?;
            if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                return Err(self.said(self.of("drop_path"), status));
            }
            last = format!("the last removal answered {status} {answer}");
        }
        let left = self.find(&way).await?;
        if left.is_empty() {
            return Ok(Round::Gone);
        }
        Ok(Round::There(format!("{}; {last}", left.join(", "))))
    }

    async fn remove(&self) -> Result<(), ProviderError> {
        let of = |key, default| {
            Duration::from_secs(seconds(self.attrs, key, default).unwrap_or(default))
        };
        let (wait, every) = (
            of("wait_seconds", WAIT_SECONDS),
            of("every_seconds", EVERY_SECONDS),
        );
        let began = Instant::now();
        loop {
            let why = match self.round().await {
                Ok(Round::Gone) => return Ok(()),
                Ok(Round::There(why)) => why,
                Err(e) if passes(&e) => e.to_string(),
                Err(e) => return Err(e),
            };
            if began.elapsed() + every > wait {
                return Err(refused(
                    format!(
                        "residue: {} is not proven gone after {} s",
                        self.of("name"),
                        began.elapsed().as_secs()
                    ),
                    why,
                ));
            }
            tokio::time::sleep(every).await;
        }
    }
}

enum Way {
    Token(String),
    Aws(identity::Session),
}

impl Way {
    fn token(&self) -> &str {
        match self {
            Self::Token(t) => t,
            Self::Aws(_) => "",
        }
    }
}

enum Round {
    Gone,
    There(String),
}

fn passes(e: &ProviderError) -> bool {
    matches!(e, ProviderError::Transport(_))
}

#[async_trait::async_trait]
impl Provider for ResidueProvider {
    async fn get_schema(&mut self) -> Result<ProviderSchema, ProviderError> {
        Ok(schema())
    }

    async fn configure(&mut self, config: &DynamicValue, _: &str) -> Result<(), ProviderError> {
        let attrs = attrs_of(config, &schema().provider_config)?.unwrap_or_default();
        let or = |key: &str, default: &str| text(&attrs, key).unwrap_or(default).to_string();
        self.role = text(&attrs, "role_arn").map(str::to_string);
        self.base = Role {
            arn: String::new(),
            token_file: or("token_file", DEFAULT_TOKEN_FILE),
            session_name: or("session_name", "residue"),
            sts: or("sts_endpoint", DEFAULT_STS),
        };
        self.http = Some(
            reqwest::Client::builder()
                .timeout(CALL)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| ProviderError::Transport(e.to_string()))?,
        );
        Ok(())
    }

    async fn plan_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        proposed_new_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<PlannedChange, ProviderError> {
        let ty = entry_type("plan", type_name)?;
        let same = |state| {
            Ok(PlannedChange {
                state,
                requires_replace: Vec::new(),
            })
        };
        if attrs_of(proposed_new_state, &ty)?.is_none() {
            return same(proposed_new_state.clone());
        }
        let mut planned = attrs_of(config, &ty)?.unwrap_or_default();
        validate(&planned)?;
        let id = attrs_of(prior_state, &ty)?
            .and_then(|p| p.get("id").cloned())
            .filter(|v| !matches!(v, CtyValue::Null))
            .or_else(|| planned.get("name").cloned())
            .unwrap_or(CtyValue::Unknown);
        planned.insert("id".into(), id);
        same(DynamicValue::marshal(&CtyValue::Object(planned), &ty).map_err(|e| codec(&e))?)
    }

    async fn apply_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        planned_state: &DynamicValue,
        _: &DynamicValue,
    ) -> Result<DynamicValue, ProviderError> {
        let ty = entry_type("apply", type_name)?;
        let http = self
            .http
            .as_ref()
            .ok_or_else(|| refused("residue: the provider is not configured", ""))?;
        let entry = |attrs| Entry {
            provider: self,
            http,
            attrs,
        };
        if let Some(planned) = attrs_of(planned_state, &ty)? {
            validate(&planned)?;
            entry(&planned).look().await?;
            return Ok(planned_state.clone());
        }
        if let Some(prior) = attrs_of(prior_state, &ty)? {
            entry(&prior).remove().await?;
        }
        Ok(planned_state.clone())
    }

    async fn read_resource(
        &mut self,
        type_name: &str,
        current_state: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        let ty = entry_type("read", type_name)?;
        Ok(attrs_of(current_state, &ty)?.map(|_| current_state.clone()))
    }

    async fn read_data_source(
        &mut self,
        type_name: &str,
        _: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        Err(refused(
            format!("residue: no data source {type_name:?}"),
            "residue serves none",
        ))
    }

    async fn import_resource_state(
        &mut self,
        _: &str,
        _: &str,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        Err(refused(
            "residue: an entry cannot be imported",
            "declare it; making it changes nothing",
        ))
    }

    async fn upgrade_resource_state(
        &mut self,
        type_name: &str,
        _: i64,
        raw_json: &[u8],
    ) -> Result<DynamicValue, ProviderError> {
        let ty = entry_type("upgrade", type_name)?;
        let stored: Value = serde_json::from_slice(raw_json)
            .map_err(|e| refused("residue: stored state is not JSON", e.to_string()))?;
        let CtyType::Object(fields) = &ty else {
            return Err(refused("residue: schema is not an object", ""));
        };
        let kept: Map<String, Value> = fields
            .keys()
            .map(|k| {
                (
                    k.clone(),
                    stored.get(k).cloned().unwrap_or_else(|| json!(null)),
                )
            })
            .collect();
        DynamicValue::from_json(&Value::Object(kept), &ty).map_err(|e| codec(&e))
    }
}
