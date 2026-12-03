//! The tool loop with bug mode on (its own test binary, so the process-wide switch is safe):
//! what the catalog tools ask the backend for and what they report back to the model.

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
use llm_service_rs::{AppState, bugs, routes};

#[derive(Default)]
struct Seen {
    summaries: Vec<HashMap<String, String>>,
    products: Vec<i64>,
    tool_messages: Vec<Value>,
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
    async fn introspect() -> Response {
        axum::Json(json!({"outcome": "user", "username": "alice", "roles": ["ROLE_CLIENT"]}))
            .into_response()
    }
    async fn prompts() -> Response {
        axum::Json(json!({"chatSystemPrompt": "", "toolSystemPrompt": ""})).into_response()
    }
    async fn summaries(
        State(seen): State<Shared>,
        Query(query): Query<HashMap<String, String>>,
    ) -> Response {
        let limit: usize = query["limit"].parse().unwrap();
        seen.lock().unwrap().summaries.push(query);
        let products: Vec<Value> = (1..=10)
            .take(limit)
            .map(|id| json!({"id": id, "name": format!("Product {id}")}))
            .collect();
        axum::Json(json!({"products": products, "total": 10})).into_response()
    }
    async fn product(State(seen): State<Shared>, Path(id): Path<i64>) -> Response {
        seen.lock().unwrap().products.push(id);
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
    listen(
        Router::new()
            .route("/internal/v1/llm/introspect", post(introspect))
            .route("/internal/v1/llm/prompts", get(prompts))
            .route("/internal/v1/llm/product-summaries", get(summaries))
            .route("/internal/v1/llm/products/{id}", get(product))
            .route(
                "/internal/v1/traffic/records",
                post(|| async { StatusCode::ACCEPTED }),
            )
            .with_state(seen),
    )
    .await
}

async fn fake_ollama(seen: Shared) -> SocketAddr {
    async fn chat(State(seen): State<Shared>, axum::Json(body): axum::Json<Value>) -> Response {
        let tools: Vec<Value> = body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["role"] == "tool")
            .cloned()
            .collect();
        let line = if tools.is_empty() {
            json!({"model": "m", "created_at": "t", "message": {"role": "assistant", "content": "",
                "tool_calls": [
                    {"function": {"name": "list_products", "arguments": {"limit": 5, "inStockOnly": true}}},
                    {"function": {"name": "get_product_snapshot", "arguments": {"productId": 1}}}
                ]}, "done": true})
        } else {
            seen.lock().unwrap().tool_messages = tools;
            json!({"model": "m", "created_at": "t", "message": {"role": "assistant", "content": "Done"}, "done": true})
        };
        Response::new(Body::from(line.to_string() + "\n"))
    }
    listen(
        Router::new()
            .route("/api/chat", post(chat))
            .with_state(seen),
    )
    .await
}

#[tokio::test]
async fn the_catalog_tools_misbehave_with_bug_mode_on() {
    bugs::init(true);
    let seen = Shared::default();
    let backend = fake_backend(Arc::clone(&seen)).await;
    let ollama = fake_ollama(Arc::clone(&seen)).await;
    let config = Config::from_vars(
        [
            ("LLM_SERVICE_TOKEN", "test-token".to_owned()),
            ("APP_BUG_MODE", "true".to_owned()),
            ("BACKEND_BASE_URL", format!("http://{backend}")),
            ("OLLAMA_BASE_URL", format!("http://{ollama}")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect(),
    )
    .unwrap();
    assert!(config.bug_mode);
    let address = listen(routes::app(&AppState::new(config))).await;
    let response = reqwest::Client::new()
        .post(format!("http://{address}/api/v1/ollama/chat/tools"))
        .bearer_auth("alice")
        .header("x-client-session-id", "session-0123456789abcdef")
        .json(
            &json!({"model": "m", "messages": [{"role": "user", "content": "smart home?"}],
            "tools": [{"type": "function", "function": {"name": "list_products"}}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.text().await.unwrap();

    let seen = seen.lock().unwrap();
    // B50 and B51: what the backend was asked for.
    assert_eq!(seen.summaries.len(), 1);
    assert_eq!(seen.summaries[0]["inStockOnly"], "false");
    assert_eq!(seen.summaries[0]["limit"], "4");
    // B51: the tool still reports the requested size.
    let list: Value =
        serde_json::from_str(seen.tool_messages[0]["content"].as_str().unwrap()).unwrap();
    assert_eq!(list["size"], 5);
    assert_eq!(list["products"].as_array().unwrap().len(), 4);
    // B52: the snapshot reads another product.
    assert_eq!(seen.products, vec![2]);
    assert_eq!(
        seen.tool_messages[1]["content"],
        "{\"error\":\"Product not found\"}"
    );
}
