use std::time::Duration;

use magma_provider_api::ProviderError;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use serde_json::Value;

use crate::refused;

const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Paper,
    Live,
}

impl Environment {
    pub fn parse(name: Option<&str>) -> Result<Self, ProviderError> {
        match name {
            None | Some("paper") => Ok(Self::Paper),
            Some("live") => Ok(Self::Live),
            Some(other) => Err(refused(
                format!("alpaca provider: environment {other:?} is not legal"),
                r#"legal: "paper", "live""#,
            )),
        }
    }

    #[must_use]
    pub const fn endpoint(self) -> &'static str {
        match self {
            Self::Paper => "https://paper-api.alpaca.markets",
            Self::Live => "https://api.alpaca.markets",
        }
    }
}

pub(crate) struct Client {
    endpoint: String,
    http: reqwest::Client,
}

impl Client {
    pub(crate) fn new(
        endpoint: String,
        key_id: &str,
        secret_key: &str,
    ) -> Result<Self, ProviderError> {
        let secret = |name: &str, value: &str| {
            let mut v = HeaderValue::from_str(value.trim()).map_err(|_| {
                refused(format!("alpaca provider: {name} is not a header value"), "")
            })?;
            v.set_sensitive(true);
            Ok::<_, ProviderError>(v)
        };
        let mut headers = HeaderMap::new();
        headers.insert("APCA-API-KEY-ID", secret("key_id", key_id)?);
        headers.insert("APCA-API-SECRET-KEY", secret("secret_key", secret_key)?);
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ProviderError::Transport(e.to_string()))?;
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            http,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>, ProviderError> {
        let mut request = self
            .http
            .request(method.clone(), format!("{}{path}", self.endpoint));
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|e| ProviderError::Transport(format!("alpaca {method} {path}: {e}")))?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let text = response
            .text()
            .await
            .map_err(|e| ProviderError::Transport(format!("alpaca {method} {path}: {e}")))?;
        if !status.is_success() {
            return Err(refused(
                format!("alpaca {method} {path} answered {status}"),
                text,
            ));
        }
        if text.trim().is_empty() {
            return Ok(Some(Value::Null));
        }
        serde_json::from_str(&text).map(Some).map_err(|e| {
            refused(
                format!("alpaca {method} {path} answered {status} without JSON"),
                e.to_string(),
            )
        })
    }

    async fn required(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ProviderError> {
        self.call(method.clone(), path, body)
            .await?
            .ok_or_else(|| refused(format!("alpaca {method} {path} answered 404"), ""))
    }

    pub(crate) async fn account(&self) -> Result<Value, ProviderError> {
        self.required(Method::GET, "/v2/account", None).await
    }

    pub(crate) async fn settings(&self) -> Result<Value, ProviderError> {
        self.required(Method::GET, "/v2/account/configurations", None)
            .await
    }

    pub(crate) async fn set_settings(&self, body: &Value) -> Result<Value, ProviderError> {
        self.required(Method::PATCH, "/v2/account/configurations", Some(body))
            .await
    }

    pub(crate) async fn watchlist(&self, id: &str) -> Result<Option<Value>, ProviderError> {
        self.call(Method::GET, &format!("/v2/watchlists/{id}"), None)
            .await
    }

    pub(crate) async fn create_watchlist(&self, body: &Value) -> Result<Value, ProviderError> {
        self.required(Method::POST, "/v2/watchlists", Some(body))
            .await
    }

    pub(crate) async fn update_watchlist(
        &self,
        id: &str,
        body: &Value,
    ) -> Result<Value, ProviderError> {
        self.required(Method::PUT, &format!("/v2/watchlists/{id}"), Some(body))
            .await
    }

    pub(crate) async fn delete_watchlist(&self, id: &str) -> Result<(), ProviderError> {
        self.call(Method::DELETE, &format!("/v2/watchlists/{id}"), None)
            .await
            .map(|_| ())
    }
}
