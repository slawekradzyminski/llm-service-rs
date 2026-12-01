//! The service end to end over real sockets, with a fake backend internal API and a fake Ollama.
//! The exact contract (byte for byte against backend-rs) is proved by the parity check and the
//! awesome-localstack e2e suite; these tests pin the wiring: authentication outcomes, the
//! prompts, the tool loop's catalog reads, the traffic records and the Spring MVC answers.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use llm_service_rs::config::Config;
use llm_service_rs::{AppState, routes};

#[derive(Default)]
struct Seen {
    traffic: Vec<Value>,
    ollama: Vec<Value>,
    tokens: Vec<String>,
}

type Shared = Arc<Mutex<Seen>>;

async fn listen(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    address
}

async fn fake_backend(seen: Shared) -> SocketAddr {
    async fn introspect(
        State(seen): State<Shared>,
        headers: axum::http::HeaderMap,
        axum::Json(body): axum::Json<Value>,
    ) -> Response {
        if headers
            .get("x-service-token")
            .map(axum::http::HeaderValue::as_bytes)
            != Some(b"test-token")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let token = body["token"].as_str().unwrap().to_owned();
        seen.lock().unwrap().tokens.push(token.clone());
        axum::Json(match token.as_str() {
            "alice" => json!({"outcome": "user", "username": "alice", "roles": ["ROLE_CLIENT"]}),
            "gone" => json!({"outcome": "internal"}),
            "dbdown" => json!({"outcome": "unavailable"}),
            _ => json!({"outcome": "invalid"}),
        })
        .into_response()
    }
    async fn prompts(Query(query): Query<HashMap<String, String>>) -> Response {
        if query["username"] == "alice" {
            axum::Json(json!({"chatSystemPrompt": "Be brief.", "toolSystemPrompt": "Use tools."}))
                .into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        }
    }
    async fn product(Path(id): Path<i64>) -> Response {
        if id == 1 {
            (
                [("content-type", "application/json")],
                "{\"id\":1,\"price\":10.00}",
            )
                .into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        }
    }
    async fn traffic(
        State(seen): State<Shared>,
        axum::Json(body): axum::Json<Value>,
    ) -> StatusCode {
        seen.lock().unwrap().traffic.push(body);
        StatusCode::ACCEPTED
    }
    listen(
        Router::new()
            .route("/internal/v1/llm/introspect", post(introspect))
            .route("/internal/v1/llm/prompts", get(prompts))
            .route("/internal/v1/llm/products/{id}", get(product))
            .route("/internal/v1/traffic/records", post(traffic))
            .with_state(seen),
    )
    .await
}

async fn fake_ollama(seen: Shared) -> SocketAddr {
    async fn chat(State(seen): State<Shared>, axum::Json(body): axum::Json<Value>) -> Response {
        let asked_tools = body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["role"] == "tool");
        let with_tools = !body["tools"].as_array().unwrap().is_empty();
        seen.lock().unwrap().ollama.push(body);
        let lines = if with_tools && !asked_tools {
            vec![
                json!({"model": "m", "created_at": "t", "message": {"role": "assistant", "content": "",
                "tool_calls": [{"function": {"name": "get_product_snapshot", "arguments": {"productId": 1}}}]},
                "done": true}),
            ]
        } else {
            vec![
                json!({"model": "m", "created_at": "t", "message": {"role": "assistant", "content": "Hi"}, "done": false}),
                json!({"model": "m", "created_at": "t", "message": {"role": "assistant", "content": "!"}, "done": true}),
            ]
        };
        let text: String = lines.iter().map(|l| l.to_string() + "\n").collect();
        Response::new(Body::from(text))
    }
    async fn generate() -> Response {
        (
            StatusCode::NOT_FOUND,
            [("content-type", "application/json")],
            "{\"error\":\"model 'x' not found\"}",
        )
            .into_response()
    }
    listen(
        Router::new()
            .route("/api/chat", post(chat))
            .route("/api/generate", post(generate))
            .with_state(seen),
    )
    .await
}

struct Service {
    base: String,
    seen: Shared,
    client: reqwest::Client,
}

async fn service() -> Service {
    let seen = Shared::default();
    let backend = fake_backend(Arc::clone(&seen)).await;
    let ollama = fake_ollama(Arc::clone(&seen)).await;
    let config = Config::from_vars(
        [
            ("LLM_SERVICE_TOKEN", "test-token".to_owned()),
            ("BACKEND_BASE_URL", format!("http://{backend}")),
            ("OLLAMA_BASE_URL", format!("http://{ollama}")),
            ("SECURITY_RATE_LIMIT_ENABLED", "true".to_owned()),
            ("SECURITY_RATE_LIMIT_OLLAMA_USER_CAPACITY", "3".to_owned()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect(),
    )
    .unwrap();
    let address = listen(routes::app(&AppState::new(config))).await;
    Service {
        base: format!("http://{address}"),
        seen,
        client: reqwest::Client::new(),
    }
}

impl Service {
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> reqwest::Response {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .header("x-client-session-id", "session-0123456789abcdef");
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.unwrap()
    }
}

fn chat_body() -> Value {
    json!({"model": "m", "messages": [{"role": "user", "content": "hello"}]})
}

#[tokio::test]
async fn authentication_outcomes_are_the_backend_filter_answers() {
    let service = service().await;
    for (token, status, message) in [
        (None, 401, "Unauthorized"),
        (Some("forged"), 401, "Invalid or expired token"),
        (Some("gone"), 500, "Internal server error"),
        (Some("dbdown"), 503, "Database unavailable"),
    ] {
        let response = service
            .send(
                reqwest::Method::POST,
                "/api/v1/ollama/chat",
                token,
                Some(chat_body()),
            )
            .await;
        assert_eq!(response.status().as_u16(), status, "{token:?}");
        assert_eq!(
            response.headers()["content-type"],
            "application/json;charset=UTF-8"
        );
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        assert!(response.headers().contains_key("x-request-id"));
        assert_eq!(
            response.text().await.unwrap(),
            format!("{{\n    \"message\": \"{message}\"\n}}\n")
        );
    }
    // Refused requests are not recorded; no handler ran.
    assert_eq!(service.seen.lock().unwrap().traffic, Vec::<Value>::new());
}

#[tokio::test]
async fn chat_streams_with_the_users_prompt_first_and_is_recorded() {
    let service = service().await;
    let response = service
        .send(
            reqwest::Method::POST,
            "/api/v1/ollama/chat",
            Some("alice"),
            Some(chat_body()),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let text = response.text().await.unwrap();
    let events: Vec<Value> = text
        .split("\n\n")
        .filter(|e| !e.is_empty())
        .map(|e| serde_json::from_str(e.strip_prefix("data:").unwrap()).unwrap())
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["message"]["content"], "Hi");
    assert_eq!(events[1]["done"], true);
    let seen = service.seen.lock().unwrap();
    let sent = &seen.ollama[0]["messages"];
    assert_eq!(sent[0]["role"], "system");
    assert_eq!(sent[0]["content"], "Be brief.");
    assert_eq!(sent[1]["content"], "hello");
    let record = &seen.traffic[0];
    assert_eq!(record["method"], "POST");
    assert_eq!(record["path"], "/api/v1/ollama/chat");
    assert_eq!(record["status"], 200);
    assert_eq!(record["owner"], "alice");
    assert_eq!(record["responseBody"], Value::Null);
    assert!(
        record["requestHeaders"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h[0] == "x-client-session-id")
    );
}

#[tokio::test]
async fn the_tool_loop_reads_the_product_from_the_backend() {
    let service = service().await;
    let body = json!({"model": "m", "messages": [{"role": "user", "content": "price?"}],
        "tools": [{"type": "function", "function": {"name": "get_product_snapshot"}}]});
    let response = service
        .send(
            reqwest::Method::POST,
            "/api/v1/ollama/chat/tools",
            Some("alice"),
            Some(body),
        )
        .await;
    assert_eq!(response.status(), 200);
    let text = response.text().await.unwrap();
    assert!(text.contains("\"role\":\"tool\""), "{text}");
    assert!(
        text.contains("{\\\"id\\\":1,\\\"price\\\":10.00}"),
        "{text}"
    );
    let seen = service.seen.lock().unwrap();
    assert_eq!(
        seen.ollama[0]["messages"][0]["content"],
        "Be brief.\n\nUse tools."
    );
    assert_eq!(seen.ollama.len(), 2);
}

#[tokio::test]
async fn upstream_errors_and_validation_answer_as_before() {
    let service = service().await;
    let response = service
        .send(
            reqwest::Method::POST,
            "/api/v1/ollama/generate",
            Some("alice"),
            Some(json!({"model": "x", "prompt": "p"})),
        )
        .await;
    assert_eq!(response.status(), 404);
    assert_eq!(
        response.text().await.unwrap(),
        "{\"error\":\"model 'x' not found\"}"
    );
    let response = service
        .send(
            reqwest::Method::POST,
            "/api/v1/ollama/chat",
            Some("alice"),
            Some(json!({"messages": []})),
        )
        .await;
    assert_eq!(response.status(), 400);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["model"], "must not be blank");
}

#[tokio::test]
async fn the_rate_limit_counts_per_user() {
    let service = service().await;
    for _ in 0..3 {
        let response = service
            .send(
                reqwest::Method::POST,
                "/api/v1/ollama/chat",
                Some("alice"),
                Some(chat_body()),
            )
            .await;
        assert_eq!(response.status(), 200);
        let _ = response.text().await;
    }
    let response = service
        .send(
            reqwest::Method::POST,
            "/api/v1/ollama/chat",
            Some("alice"),
            Some(chat_body()),
        )
        .await;
    assert_eq!(response.status(), 429);
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["message"],
        "Too many requests. Please try again later."
    );
}

#[tokio::test]
async fn spring_mvc_answers_other_methods_and_unknown_paths() {
    let service = service().await;
    let response = service
        .send(
            reqwest::Method::GET,
            "/api/v1/ollama/chat",
            Some("alice"),
            None,
        )
        .await;
    assert_eq!(response.status(), 405);
    assert_eq!(response.headers()["allow"], "POST");
    let response = service
        .send(
            reqwest::Method::OPTIONS,
            "/api/v1/ollama/chat/tools/definitions",
            Some("alice"),
            None,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["allow"], "GET,HEAD,OPTIONS");
    let response = service
        .send(
            reqwest::Method::GET,
            "/api/v1/ollama/chat/tools/definitions",
            Some("alice"),
            None,
        )
        .await;
    assert_eq!(response.status(), 200);
    let definitions: Value = response.json().await.unwrap();
    assert_eq!(definitions.as_array().unwrap().len(), 2);
    let response = service
        .send(reqwest::Method::GET, "/actuator/health", None, None)
        .await;
    assert_eq!(response.text().await.unwrap(), "{\"status\":\"UP\"}");
}
