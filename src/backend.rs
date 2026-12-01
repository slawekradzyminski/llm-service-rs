//! The backend's internal API (`/internal/v1/llm/*` and `/internal/v1/traffic/records`, guarded by
//! `X-Service-Token: ${LLM_SERVICE_TOKEN}`). The backend owns the users, their system prompts,
//! the catalog and the traffic log; this service asks it for:
//!
//! * the caller behind a bearer token ([`Backend::introspect`]): the backend runs its own
//!   `JwtTokenFilter` logic, so revoked tokens and deleted users end exactly as they do there;
//! * the user's effective system prompts ([`Backend::prompts`]);
//! * the products the tool functions read ([`Backend::product`], [`Backend::product_summaries`]),
//!   as the backend's own JSON;
//! * the traffic record of every exchange this service answered ([`Backend::record_traffic`]).
//!
//! Every call carries the request's `X-Request-Id` and a child `traceparent`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::BackendConfig;
use crate::correlation;
use crate::security::Role;

const TOKEN_HEADER: &str = "x-service-token";

/// Why a backend call failed: the backend could not be reached or answered something
/// unexpected. The detail is for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unavailable(pub String);

/// What the backend's `JwtTokenFilter` made of a bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Introspection {
    User {
        username: String,
        roles: Vec<Role>,
    },
    /// A bad signature, a malformed or expired token, or a stale token version: 401.
    Invalid,
    /// The filter's catch-all (a valid token of a user that no longer exists): 500.
    Internal,
    /// The backend's database is down: 503.
    Unavailable,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntrospectionDto {
    outcome: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
}

/// The user's effective prompts (stored, or the default when blank).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Prompts {
    pub chat_system_prompt: String,
    pub tool_system_prompt: String,
}

/// `list_products` data: the matching products' ids and names, and how many match.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub(crate) struct ProductSummaries {
    pub products: Vec<ProductSummary>,
    pub total: i64,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub(crate) struct ProductSummary {
    pub id: i64,
    pub name: String,
}

/// Which product the snapshot function asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProductKey {
    Id(i64),
    Name(String),
}

/// A traffic record as `POST /internal/v1/traffic/records` takes it: what the backend's
/// `TrafficLoggingFilter` would have captured. Bodies are base64, headers keep their order and
/// repeats.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TrafficRecord {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub request_headers: Vec<(String, String)>,
    pub request_body: String,
    pub status: u16,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Option<String>,
    pub duration_ms: i64,
    pub owner: Option<String>,
}

/// The client of the backend's internal API.
#[derive(Debug, Clone)]
pub(crate) struct Backend {
    base_url: String,
    token: String,
    client: reqwest::Client,
}

impl Backend {
    #[must_use]
    pub(crate) fn new(config: &BackendConfig) -> Self {
        Backend {
            base_url: config.base_url.trim_end_matches('/').to_owned(),
            token: config.service_token.expose().to_owned(),
            client: reqwest::Client::builder()
                .connect_timeout(config.connect_timeout)
                .read_timeout(config.read_timeout)
                .timeout(config.read_timeout + Duration::from_secs(5))
                .build()
                .expect("an HTTP client"),
        }
    }

    fn request(&self, method: reqwest::Method, path: &str) -> (reqwest::RequestBuilder, Span) {
        let (request_id, traceparent, span) = correlation::outbound(method.as_str());
        let builder = self
            .client
            .request(method, format!("{}{path}", self.base_url))
            .header(TOKEN_HEADER, &self.token)
            .header(correlation::REQUEST_ID_HEADER, request_id)
            .header(correlation::TRACEPARENT_HEADER, traceparent);
        (builder, Span(span))
    }

    async fn send(
        &self,
        builder: reqwest::RequestBuilder,
        span: Span,
    ) -> Result<reqwest::Response, Unavailable> {
        let result = builder.send().await;
        let failed = match &result {
            Err(_) => true,
            Ok(response) => response.status().is_server_error(),
        };
        span.end(failed);
        result.map_err(|error| Unavailable(format!("backend unreachable: {error}")))
    }

    async fn json<T: serde::de::DeserializeOwned>(
        response: reqwest::Response,
    ) -> Result<T, Unavailable> {
        let status = response.status();
        if !status.is_success() {
            return Err(Unavailable(format!("backend answered {status}")));
        }
        response
            .json()
            .await
            .map_err(|error| Unavailable(format!("unreadable backend answer: {error}")))
    }

    /// `POST /internal/v1/llm/introspect` `{"token": ...}`.
    pub(crate) async fn introspect(&self, token: &str) -> Result<Introspection, Unavailable> {
        let (builder, span) = self.request(reqwest::Method::POST, "/internal/v1/llm/introspect");
        let builder = builder.json(&serde_json::json!({ "token": token }));
        let dto: IntrospectionDto = Self::json(self.send(builder, span).await?).await?;
        Ok(match dto.outcome.as_str() {
            "user" => Introspection::User {
                username: dto
                    .username
                    .ok_or_else(|| Unavailable("introspection without a username".into()))?,
                roles: dto
                    .roles
                    .iter()
                    .filter_map(|role| Role::from_authority(role))
                    .collect(),
            },
            "invalid" => Introspection::Invalid,
            "internal" => Introspection::Internal,
            "unavailable" => Introspection::Unavailable,
            other => {
                return Err(Unavailable(format!(
                    "unknown introspection outcome {other}"
                )));
            }
        })
    }

    /// `GET /internal/v1/llm/prompts?username=`: `None` when the user no longer exists.
    pub(crate) async fn prompts(&self, username: &str) -> Result<Option<Prompts>, Unavailable> {
        let (builder, span) = self.request(reqwest::Method::GET, "/internal/v1/llm/prompts");
        let response = self
            .send(builder.query(&[("username", username)]), span)
            .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::json(response).await.map(Some)
    }

    /// `GET /internal/v1/llm/products/{id}` or `GET /internal/v1/llm/products?name=`: the
    /// backend's `ProductDto` JSON text, `None` when there is no such product.
    pub(crate) async fn product(&self, key: &ProductKey) -> Result<Option<String>, Unavailable> {
        let (builder, span) = match key {
            ProductKey::Id(id) => self.request(
                reqwest::Method::GET,
                &format!("/internal/v1/llm/products/{id}"),
            ),
            ProductKey::Name(name) => {
                let (builder, span) =
                    self.request(reqwest::Method::GET, "/internal/v1/llm/products");
                (builder.query(&[("name", name)]), span)
            }
        };
        let response = self.send(builder, span).await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(Unavailable(format!("backend answered {status}")));
        }
        response
            .text()
            .await
            .map(Some)
            .map_err(|error| Unavailable(format!("unreadable backend answer: {error}")))
    }

    /// `GET /internal/v1/llm/product-summaries?category=&inStockOnly=&limit=&offset=`.
    pub(crate) async fn product_summaries(
        &self,
        category: &str,
        in_stock_only: bool,
        limit: i32,
        offset: i32,
    ) -> Result<ProductSummaries, Unavailable> {
        let (builder, span) =
            self.request(reqwest::Method::GET, "/internal/v1/llm/product-summaries");
        let builder = builder.query(&[
            ("category", category.to_owned()),
            ("inStockOnly", in_stock_only.to_string()),
            ("limit", limit.to_string()),
            ("offset", offset.to_string()),
        ]);
        Self::json(self.send(builder, span).await?).await
    }

    /// `POST /internal/v1/traffic/records`; 202 when stored or skipped by the capture policy.
    pub(crate) async fn record_traffic(&self, record: &TrafficRecord) -> Result<(), Unavailable> {
        let (builder, span) = self.request(reqwest::Method::POST, "/internal/v1/traffic/records");
        let response = self.send(builder.json(record), span).await?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(Unavailable(format!("backend answered {status}")))
        }
    }
}

/// The client span of one call (when tracing is on).
struct Span(Option<correlation::Scope>);

impl Span {
    fn end(self, failed: bool) {
        if let Some(scope) = &self.0 {
            correlation::end_span(scope, failed.then_some("error"));
        }
    }
}

/// The introspection request body for tests and the parity check.
#[must_use]
#[cfg(test)]
pub(crate) fn introspection_body(token: &str) -> serde_json::Value {
    serde_json::json!({ "token": token })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::{Query, State};
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use serde_json::Value;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(String, HeaderMap, String)>>>;

    async fn serve(seen: Seen) -> Backend {
        async fn introspect(
            State(seen): State<Seen>,
            headers: HeaderMap,
            body: String,
        ) -> axum::Json<Value> {
            seen.lock()
                .unwrap()
                .push(("introspect".into(), headers, body.clone()));
            let token: Value = serde_json::from_str(&body).unwrap();
            axum::Json(match token["token"].as_str().unwrap() {
                "good" => serde_json::json!({
                    "outcome": "user", "username": "alice", "roles": ["ROLE_CLIENT", "ROLE_ADMIN"]
                }),
                "gone" => serde_json::json!({ "outcome": "internal" }),
                "down" => serde_json::json!({ "outcome": "unavailable" }),
                _ => serde_json::json!({ "outcome": "invalid" }),
            })
        }
        async fn prompts(
            Query(query): Query<HashMap<String, String>>,
        ) -> Result<axum::Json<Value>, axum::http::StatusCode> {
            if query["username"] == "a b&c" {
                Ok(axum::Json(serde_json::json!({
                    "chatSystemPrompt": "chat", "toolSystemPrompt": "tool"
                })))
            } else {
                Err(axum::http::StatusCode::NOT_FOUND)
            }
        }
        async fn product_by_id() -> &'static str {
            "{\"id\":7,\"price\":10.00}"
        }
        async fn product_by_name(
            Query(query): Query<HashMap<String, String>>,
        ) -> Result<&'static str, axum::http::StatusCode> {
            if query["name"] == "Mac Book" {
                Ok("{\"id\":8}")
            } else {
                Err(axum::http::StatusCode::NOT_FOUND)
            }
        }
        async fn summaries(Query(query): Query<HashMap<String, String>>) -> axum::Json<Value> {
            assert_eq!(query["category"], "books");
            assert_eq!(query["inStockOnly"], "true");
            axum::Json(serde_json::json!({
                "products": [{"id": 1, "name": "A"}], "total": 3
            }))
        }
        async fn traffic(
            State(seen): State<Seen>,
            headers: HeaderMap,
            body: String,
        ) -> axum::http::StatusCode {
            seen.lock().unwrap().push(("traffic".into(), headers, body));
            axum::http::StatusCode::ACCEPTED
        }
        let app = Router::new()
            .route("/internal/v1/llm/introspect", post(introspect))
            .route("/internal/v1/llm/prompts", get(prompts))
            .route("/internal/v1/llm/products/{id}", get(product_by_id))
            .route("/internal/v1/llm/products", get(product_by_name))
            .route("/internal/v1/llm/product-summaries", get(summaries))
            .route("/internal/v1/traffic/records", post(traffic))
            .with_state(seen);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Backend::new(&BackendConfig {
            base_url: format!("http://{address}/"),
            service_token: "secret".to_owned().into(),
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
        })
    }

    #[tokio::test]
    async fn introspection_maps_every_outcome() {
        let seen = Seen::default();
        let backend = serve(Arc::clone(&seen)).await;
        assert_eq!(
            backend.introspect("good").await.unwrap(),
            Introspection::User {
                username: "alice".into(),
                roles: vec![Role::Client, Role::Admin]
            }
        );
        assert_eq!(
            backend.introspect("bad").await.unwrap(),
            Introspection::Invalid
        );
        assert_eq!(
            backend.introspect("gone").await.unwrap(),
            Introspection::Internal
        );
        assert_eq!(
            backend.introspect("down").await.unwrap(),
            Introspection::Unavailable
        );
        let calls = seen.lock().unwrap();
        let (_, headers, body) = &calls[0];
        assert_eq!(headers[TOKEN_HEADER], "secret");
        assert!(headers.contains_key(correlation::REQUEST_ID_HEADER));
        assert!(headers.contains_key(correlation::TRACEPARENT_HEADER));
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            introspection_body("good")
        );
    }

    #[tokio::test]
    async fn prompts_and_products_come_back_as_the_backend_wrote_them() {
        let backend = serve(Seen::default()).await;
        assert_eq!(
            backend.prompts("a b&c").await.unwrap(),
            Some(Prompts {
                chat_system_prompt: "chat".into(),
                tool_system_prompt: "tool".into()
            })
        );
        assert_eq!(backend.prompts("nobody").await.unwrap(), None);
        assert_eq!(
            backend
                .product(&ProductKey::Id(7))
                .await
                .unwrap()
                .as_deref(),
            Some("{\"id\":7,\"price\":10.00}")
        );
        assert_eq!(
            backend
                .product(&ProductKey::Name("Mac Book".into()))
                .await
                .unwrap()
                .as_deref(),
            Some("{\"id\":8}")
        );
        assert_eq!(
            backend
                .product(&ProductKey::Name("x".into()))
                .await
                .unwrap(),
            None
        );
        let summaries = backend
            .product_summaries("books", true, 25, 0)
            .await
            .unwrap();
        assert_eq!(summaries.total, 3);
        assert_eq!(summaries.products[0].name, "A");
    }

    #[tokio::test]
    async fn traffic_records_are_posted() {
        let seen = Seen::default();
        let backend = serve(Arc::clone(&seen)).await;
        let record = TrafficRecord {
            method: "POST".into(),
            path: "/api/v1/ollama/chat".into(),
            query: None,
            request_headers: vec![("accept".into(), "*/*".into())],
            request_body: "e30=".into(),
            status: 200,
            response_headers: Vec::new(),
            response_body: None,
            duration_ms: 3,
            owner: Some("alice".into()),
        };
        backend.record_traffic(&record).await.unwrap();
        let calls = seen.lock().unwrap();
        let body: Value = serde_json::from_str(&calls[0].2).unwrap();
        assert_eq!(
            body["requestHeaders"],
            serde_json::json!([["accept", "*/*"]])
        );
        assert_eq!(body["durationMs"], 3);
        assert_eq!(body["responseBody"], Value::Null);
    }

    #[tokio::test]
    async fn an_unreachable_backend_is_unavailable() {
        let backend = Backend::new(&BackendConfig {
            base_url: "http://127.0.0.1:9".into(),
            service_token: "secret".to_owned().into(),
            connect_timeout: Duration::from_millis(200),
            read_timeout: Duration::from_millis(200),
        });
        assert!(backend.introspect("good").await.is_err());
    }
}
