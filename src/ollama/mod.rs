//! The Ollama proxy (`OllamaController`, `OllamaService`, `OllamaFunctionCallingService`,
//! `OllamaToolDefinitionCatalog`, the function handlers, `PromptInjector`,
//! `OllamaExceptionHandler`), moved here from backend-rs unchanged except for where the user's
//! prompts and the catalog come from: the backend's internal API ([`crate::backend`]).
//!
//! `generate`, `chat` and `chat/tools` stream server-sent events (`data:<json>` per chunk) of the
//! chunks Ollama answers (NDJSON), re-serialised in the shape of Java's DTOs. An upstream error
//! before the stream starts keeps its status and JSON body. `chat` and `chat/tools` put the
//! user's system prompt (and, for tools, the tool prompt) first. `chat/tools` runs the
//! function-calling loop: when the model asks for tools, the service executes them
//! (`get_product_snapshot`, `list_products`), streams their results as `role: tool` chunks and
//! asks the model again, at most `ollama.max-tool-call-iterations` times; only the terminal chunk
//! of the whole orchestration has `done: true`.
//!
//! Java's Jackson writes these chunks pretty-printed under `local` (one `data:` line per text
//! line); Rust writes one compact `data:` line per chunk, which SSE parsers join to the same JSON.

// Binding errors are finished responses (the Ollama advice's own body), passed up as they are.
#![allow(clippy::result_large_err)]

pub(crate) mod tools;

use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value};
use tokio::sync::mpsc;

use crate::AppState;
use crate::body;
use crate::error::{ApiError, ApiResult};
use crate::ratelimit::Client;
use crate::routing::{Access, Routes};
use crate::security::Principal;
use crate::validation::Violations;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) fn routes(routes: &mut Routes) {
    use Access::Authenticated;
    routes
        .route(
            Method::POST,
            "/api/v1/ollama/generate",
            Authenticated,
            generate,
        )
        .route(Method::POST, "/api/v1/ollama/chat", Authenticated, chat)
        .route(
            Method::POST,
            "/api/v1/ollama/chat/tools",
            Authenticated,
            chat_with_tools,
        )
        .route(
            Method::GET,
            "/api/v1/ollama/chat/tools/definitions",
            Authenticated,
            definitions,
        );
}

/// `OllamaExceptionHandler.handleMessageNotReadable`: `{status, message, timestamp}`.
fn not_readable(detail: &str) -> Response {
    let body = serde_json::json!({
        "status": 400,
        "message": format!("Invalid JSON format: {detail}"),
        "timestamp": crate::json::format_instant(chrono::Utc::now()),
    });
    crate::error::response(StatusCode::BAD_REQUEST, &body)
}

/// Body reading with the Ollama advice: unreadable bodies are `Invalid JSON format: ...`.
fn read(headers: &HeaderMap, bytes: &[u8]) -> Result<body::Object, Response> {
    body::read_object(headers, bytes).map_err(|error| match error {
        ApiError::Unreadable(field, message) if field == "error" => not_readable(&message),
        ApiError::Unreadable(field, message) => not_readable(&format!("{field}: {message}")),
        other => other.render(""),
    })
}

fn object_field(value: &Value, path: &str) -> Result<Option<Map<String, Value>>, Response> {
    match value {
        Value::Null => Ok(None),
        Value::Object(map) => Ok(Some(map.clone())),
        _ => Err(not_readable(&format!("{path}: Must be an object"))),
    }
}

/// `StreamedRequestDto`.
struct Streamed {
    model: String,
    prompt: String,
    options: Option<Map<String, Value>>,
    think: Option<bool>,
}

fn bind_streamed(headers: &HeaderMap, bytes: &[u8]) -> Result<Streamed, Response> {
    let object = read(headers, bytes)?;
    let (mut model, mut prompt, mut options, mut think) = (None, None, None, Some(false));
    let wrong = |error: ApiError| match error {
        ApiError::Unreadable(field, message) => not_readable(&format!("{field}: {message}")),
        other => other.render(""),
    };
    for (key, value) in &object.fields {
        match key.as_str() {
            "model" => model = body::string(value, key).map_err(wrong)?,
            "prompt" => prompt = body::string(value, key).map_err(wrong)?,
            "options" => options = object_field(value, key)?,
            "think" => think = body::boolean(value, key).map_err(wrong)?,
            _ => {}
        }
    }
    let mut v = Violations::new();
    v.field("model", model.as_deref())
        .not_blank("must not be blank");
    v.field("prompt", prompt.as_deref())
        .not_blank("must not be blank");
    v.finish().map_err(|error| error.render(""))?;
    Ok(Streamed {
        model: model.unwrap_or_default(),
        prompt: prompt.unwrap_or_default(),
        options,
        think,
    })
}

/// `ChatRequestDto`: the parts the proxy reads, the rest forwarded as sent.
#[derive(Debug, Clone)]
pub(crate) struct ChatRequest {
    pub model: String,
    pub messages: Vec<Value>,
    pub options: Option<Map<String, Value>>,
    pub tools: Vec<Value>,
    pub stream: Option<bool>,
    pub keep_alive: Option<i32>,
    pub think: Option<bool>,
}

impl ChatRequest {
    /// The upstream body (`bodyValue(ChatRequestDto)`).
    fn upstream(&self, messages: &[Value]) -> Value {
        serde_json::json!({
            "model": self.model,
            "messages": messages,
            "options": self.options,
            "tools": self.tools,
            "stream": self.stream,
            "keepAlive": self.keep_alive,
            "think": self.think,
        })
    }
}

fn blank(text: Option<&str>) -> bool {
    text.is_none_or(|t| t.trim().is_empty())
}

/// `ChatMessageDto` as bound: role, content, thinking, `tool_calls` (default `[]`), `tool_name`.
fn bind_message(value: &Value, index: usize, v: &mut Violations) -> Result<Value, Response> {
    let Value::Object(map) = value else {
        if value.is_null() {
            return Ok(Value::Null);
        }
        return Err(not_readable(&format!(
            "messages[{index}]: Must be an object"
        )));
    };
    let text = |name: &str| -> Result<Option<String>, Response> {
        match map.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(not_readable(&format!(
                "messages[{index}].{name}: Must be a string"
            ))),
        }
    };
    let role = text("role")?;
    let content = text("content")?;
    let thinking = text("thinking")?;
    let tool_name = text("tool_name")?;
    let tool_calls = match map.get("tool_calls") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(calls)) => calls.clone(),
        Some(_) => {
            return Err(not_readable(&format!(
                "messages[{index}].tool_calls: Must be an array"
            )));
        }
    };
    let path = |name: &str| format!("messages[{index}].{name}");
    let role_path = path("role");
    let mut field = v.field(&role_path, role.as_deref());
    field.not_blank("must not be blank");
    if let Some(role) = &role
        && !matches!(role.as_str(), "system" | "user" | "assistant" | "tool")
    {
        v.add(
            &role_path,
            "Pattern",
            "Role must be either 'system', 'user', 'assistant' or 'tool'",
        );
    }
    if blank(content.as_deref()) && blank(thinking.as_deref()) && tool_calls.is_empty() {
        v.add(
            &path("contentOrThinkingOrToolCallPresent"),
            "AssertTrue",
            "Either content, thinking, or tool calls must be present",
        );
    }
    if role.as_deref() == Some("tool") && blank(tool_name.as_deref()) {
        v.add(
            &path("toolNamePresentForToolRole"),
            "AssertTrue",
            "Tool messages must include tool_name",
        );
    }
    Ok(message_value(
        role, content, thinking, tool_calls, tool_name,
    ))
}

/// A `ChatMessageDto` as Jackson writes it: its fields, then the two validation getters.
fn message_value(
    role: Option<String>,
    content: Option<String>,
    thinking: Option<String>,
    tool_calls: Vec<Value>,
    tool_name: Option<String>,
) -> Value {
    let has_content =
        !blank(content.as_deref()) || !blank(thinking.as_deref()) || !tool_calls.is_empty();
    let tool_ok = role.as_deref() != Some("tool") || !blank(tool_name.as_deref());
    let mut map = Map::new();
    map.insert("role".into(), role.map_or(Value::Null, Value::String));
    map.insert("content".into(), content.map_or(Value::Null, Value::String));
    map.insert(
        "thinking".into(),
        thinking.map_or(Value::Null, Value::String),
    );
    map.insert("tool_calls".into(), Value::Array(tool_calls));
    map.insert(
        "tool_name".into(),
        tool_name.map_or(Value::Null, Value::String),
    );
    map.insert(
        "contentOrThinkingOrToolCallPresent".into(),
        Value::Bool(has_content),
    );
    map.insert("toolNamePresentForToolRole".into(), Value::Bool(tool_ok));
    Value::Object(map)
}

/// A message read leniently from Ollama (`bodyToFlux(ChatResponseDto)`).
fn message_from(value: &Value) -> Value {
    let text = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
    let calls = value
        .get("tool_calls")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |calls| {
            calls.iter().map(tool_call_value).collect()
        });
    message_value(
        text("role"),
        text("content"),
        text("thinking"),
        calls,
        text("tool_name"),
    )
}

/// `ToolCallDto`: `id`, `function: {name, arguments}`.
fn tool_call_value(value: &Value) -> Value {
    let function = value.get("function");
    serde_json::json!({
        "id": value.get("id").and_then(Value::as_str),
        "function": function.map(|f| serde_json::json!({
            "name": f.get("name").and_then(Value::as_str),
            "arguments": f.get("arguments").filter(|a| a.is_object()).cloned(),
        })),
    })
}

fn bind_chat(headers: &HeaderMap, bytes: &[u8]) -> Result<ChatRequest, Response> {
    let object = read(headers, bytes)?;
    let mut model = None;
    let mut messages: Option<Vec<Value>> = None;
    let mut options = None;
    let mut tools: Vec<Value> = Vec::new();
    let (mut stream, mut keep_alive, mut think) = (Some(true), Some(10_000), Some(false));
    let wrong = |error: ApiError| match error {
        ApiError::Unreadable(field, message) => not_readable(&format!("{field}: {message}")),
        other => other.render(""),
    };
    let mut v = Violations::new();
    for (key, value) in &object.fields {
        match key.as_str() {
            "model" => model = body::string(value, key).map_err(wrong)?,
            "messages" => {
                messages = match value {
                    Value::Null => None,
                    Value::Array(items) => Some(items.clone()),
                    _ => return Err(not_readable("messages: Must be an array")),
                };
            }
            "options" => options = object_field(value, key)?,
            "tools" => {
                tools = match value {
                    Value::Null => Vec::new(),
                    Value::Array(items) => items.clone(),
                    _ => return Err(not_readable("tools: Must be an array")),
                };
            }
            "stream" => stream = body::boolean(value, key).map_err(wrong)?,
            "keepAlive" => keep_alive = body::integer(value, key).map_err(wrong)?,
            "think" => think = body::boolean(value, key).map_err(wrong)?,
            _ => {}
        }
    }
    v.field("model", model.as_deref())
        .not_blank("must not be blank");
    let mut bound = Vec::new();
    match &messages {
        None => v.add("messages", "NotEmpty", "At least one message is required"),
        Some(list) if list.is_empty() => {
            v.add("messages", "NotEmpty", "At least one message is required");
        }
        Some(list) => {
            for (index, message) in list.iter().enumerate() {
                bound.push(bind_message(message, index, &mut v)?);
            }
        }
    }
    v.finish().map_err(|error| error.render(""))?;
    Ok(ChatRequest {
        model: model.unwrap_or_default(),
        messages: bound,
        options,
        tools,
        stream,
        keep_alive,
        think,
    })
}

/// The HTTP client of Ollama.
fn client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(RESPONSE_TIMEOUT)
                .build()
                .expect("an HTTP client")
        })
        .clone()
}

/// What the start of an upstream call gave.
enum Upstream {
    Stream(reqwest::Response),
    /// `WebClientResponseException`: Ollama's status and body, passed through as JSON.
    Rejected(StatusCode, Bytes),
}

async fn post(state: &AppState, path: &str, body: &Value) -> ApiResult<Upstream> {
    let (request_id, traceparent, span) = crate::correlation::outbound("POST");
    let url = format!(
        "{}{path}",
        state.config.ollama.base_url.trim_end_matches('/')
    );
    let result = client()
        .post(url)
        .header(crate::correlation::REQUEST_ID_HEADER, request_id)
        .header(crate::correlation::TRACEPARENT_HEADER, traceparent)
        .header(header::CONTENT_TYPE, "application/json")
        .body(crate::json::to_string(body))
        .send()
        .await;
    if let Some(span) = &span {
        crate::correlation::end_span(span, result.as_ref().err().map(|_| "error"));
    }
    let response = result.map_err(|error| {
        tracing::error!("Ollama request failed: {error}");
        ApiError::Internal
    })?;
    if response.status().is_success() {
        return Ok(Upstream::Stream(response));
    }
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let bytes = response.bytes().await.unwrap_or_default();
    Ok(Upstream::Rejected(status, bytes))
}

fn passthrough(status: StatusCode, bytes: Bytes) -> Response {
    let mut response = (status, bytes).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// The SSE response fed by `receiver` (`text/event-stream`).
fn event_stream(receiver: mpsc::Receiver<Bytes>) -> Response {
    let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
        receiver
            .recv()
            .await
            .map(|chunk| (Ok::<Bytes, std::io::Error>(chunk), receiver))
    });
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    response
}

/// One SSE event (`data:<json>\n\n`).
fn event(value: &Value) -> Bytes {
    Bytes::from(format!("data:{}\n\n", crate::json::to_string(value)))
}

/// The NDJSON objects of an upstream body as they arrive; `None` after the last.
struct Lines {
    response: reqwest::Response,
    buffer: Vec<u8>,
    done: bool,
}

impl Lines {
    fn new(response: reqwest::Response) -> Self {
        Lines {
            response,
            buffer: Vec::new(),
            done: false,
        }
    }

    async fn next(&mut self) -> Option<Result<Value, String>> {
        loop {
            if let Some(end) = self.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                let text = String::from_utf8_lossy(&line);
                let text = text.trim();
                if text.is_empty() {
                    continue;
                }
                return Some(serde_json::from_str(text).map_err(|e| e.to_string()));
            }
            if self.done {
                let rest = std::mem::take(&mut self.buffer);
                let text = String::from_utf8_lossy(&rest);
                let text = text.trim();
                if text.is_empty() {
                    return None;
                }
                return Some(serde_json::from_str(text).map_err(|e| e.to_string()));
            }
            match self.response.chunk().await {
                Ok(Some(chunk)) => self.buffer.extend_from_slice(&chunk),
                Ok(None) => self.done = true,
                Err(error) => return Some(Err(error.to_string())),
            }
        }
    }
}

/// `GenerateResponseDto` as Jackson writes it.
fn generate_chunk(value: &Value) -> Value {
    serde_json::json!({
        "model": value.get("model").and_then(Value::as_str),
        "created_at": value.get("created_at").and_then(Value::as_str),
        "response": value.get("response").and_then(Value::as_str),
        "thinking": value.get("thinking").and_then(Value::as_str),
        "done": value.get("done").and_then(Value::as_bool).unwrap_or(false),
        "context": value.get("context").filter(|c| c.is_array()).cloned(),
        "total_duration": value.get("total_duration").and_then(Value::as_i64),
    })
}

/// `ChatResponseDto` as Jackson writes it.
fn chat_chunk(value: &Value) -> Value {
    serde_json::json!({
        "model": value.get("model").and_then(Value::as_str),
        "created_at": value.get("created_at").and_then(Value::as_str),
        "message": value.get("message").filter(|m| m.is_object()).map(message_from),
        "done": value.get("done").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn username(principal: &Principal) -> Option<String> {
    principal.user().map(|user| user.username.clone())
}

/// `POST /api/v1/ollama/generate`.
async fn generate(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(client): Extension<Client>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult<Response> {
    let request = match bind_streamed(&headers, &bytes) {
        Ok(request) => request,
        Err(response) => return Ok(response),
    };
    state
        .rate_limiter
        .check_ollama(&client, username(&principal).as_deref())?;
    tracing::info!("Starting generate-text stream for model {}", request.model);
    let body = serde_json::json!({
        "model": request.model,
        "prompt": request.prompt,
        "stream": true,
        "options": request.options,
        "think": request.think,
    });
    let response = match post(&state, "/api/generate", &body).await? {
        Upstream::Rejected(status, bytes) => return Ok(passthrough(status, bytes)),
        Upstream::Stream(response) => response,
    };
    let (sender, receiver) = mpsc::channel(32);
    let scope = crate::correlation::current();
    let work = async move {
        let mut lines = Lines::new(response);
        while let Some(line) = lines.next().await {
            match line {
                Ok(value) => {
                    if sender.send(event(&generate_chunk(&value))).await.is_err() {
                        return;
                    }
                }
                Err(error) => {
                    tracing::warn!("Error during generate-text: {error}");
                    return;
                }
            }
        }
    };
    spawn_scoped(scope, work);
    Ok(event_stream(receiver))
}

fn spawn_scoped<F: std::future::Future<Output = ()> + Send + 'static>(
    scope: Option<crate::correlation::Scope>,
    work: F,
) {
    tokio::spawn(async move {
        match scope {
            Some(scope) => crate::correlation::run(scope, work).await,
            None => work.await,
        }
    });
}

/// `PromptInjector.augment`: the user's prompt(s) first, replacing copies the client resent.
async fn augment(
    state: &AppState,
    principal: &Principal,
    mut request: ChatRequest,
    tools: bool,
) -> ApiResult<ChatRequest> {
    // `whoAmI`: Spring's `/error` 404 when the token's user is gone meanwhile.
    let user = principal.user().ok_or(ApiError::Internal)?;
    let prompts = state
        .backend
        .prompts(&user.username)
        .await
        .map_err(|error| {
            tracing::warn!("Backend unavailable while reading the prompts: {}", error.0);
            ApiError::DatabaseUnavailable
        })?
        .ok_or(ApiError::BootError(StatusCode::NOT_FOUND))?;
    let chat_prompt = prompts.chat_system_prompt;
    let tool_prompt = tools.then_some(prompts.tool_system_prompt);
    let same = |message: &Value, prompt: &str| {
        message.get("role").and_then(Value::as_str) == Some("system")
            && message
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|content| content.trim() == prompt.trim())
    };
    let mut history = request.messages.clone();
    if history.first().is_some_and(|m| same(m, &chat_prompt)) {
        history.remove(0);
    }
    if let Some(tool_prompt) = &tool_prompt
        && history.first().is_some_and(|m| same(m, tool_prompt))
    {
        history.remove(0);
    }
    let merged = match &tool_prompt {
        Some(tool) if !tool.trim().is_empty() => {
            if chat_prompt.trim().is_empty() {
                tool.clone()
            } else {
                format!("{}\n\n{}", chat_prompt.trim(), tool.trim())
            }
        }
        _ => chat_prompt,
    };
    let mut messages = vec![message_value(
        Some("system".into()),
        Some(merged),
        None,
        Vec::new(),
        None,
    )];
    messages.extend(history);
    request.messages = messages;
    Ok(request)
}

/// `POST /api/v1/ollama/chat`.
async fn chat(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(client): Extension<Client>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult<Response> {
    let request = match bind_chat(&headers, &bytes) {
        Ok(request) => request,
        Err(response) => return Ok(response),
    };
    state
        .rate_limiter
        .check_ollama(&client, username(&principal).as_deref())?;
    tracing::info!("Initiating chat request: model={}", request.model);
    let request = augment(&state, &principal, request, false).await?;
    let response = match post(&state, "/api/chat", &request.upstream(&request.messages)).await? {
        Upstream::Rejected(status, bytes) => return Ok(passthrough(status, bytes)),
        Upstream::Stream(response) => response,
    };
    let (sender, receiver) = mpsc::channel(32);
    spawn_scoped(crate::correlation::current(), async move {
        let mut lines = Lines::new(response);
        while let Some(line) = lines.next().await {
            match line {
                Ok(value) => {
                    if sender.send(event(&chat_chunk(&value))).await.is_err() {
                        return;
                    }
                }
                Err(error) => {
                    tracing::warn!("Error during chat: {error}");
                    return;
                }
            }
        }
    });
    Ok(event_stream(receiver))
}

/// `POST /api/v1/ollama/chat/tools`.
async fn chat_with_tools(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(client): Extension<Client>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult<Response> {
    let request = match bind_chat(&headers, &bytes) {
        Ok(request) => request,
        Err(response) => return Ok(response),
    };
    state
        .rate_limiter
        .check_ollama(&client, username(&principal).as_deref())?;
    tracing::info!(
        "Initiating tool-enabled chat: model={} tools={}",
        request.model,
        request.tools.len()
    );
    let request = augment(&state, &principal, request, true).await?;
    if request.tools.is_empty() {
        return Err(ApiError::Argument(
            "At least one tool definition is required".into(),
        ));
    }
    let history = request.messages.clone();
    let first = match post(&state, "/api/chat", &request.upstream(&history)).await? {
        Upstream::Rejected(status, bytes) => return Ok(passthrough(status, bytes)),
        Upstream::Stream(response) => response,
    };
    let (sender, receiver) = mpsc::channel(32);
    let state_for_loop = state.clone();
    spawn_scoped(crate::correlation::current(), async move {
        tools::orchestrate(&state_for_loop, &request, history, first, &sender).await;
    });
    Ok(event_stream(receiver))
}

/// `GET /api/v1/ollama/chat/tools/definitions`.
async fn definitions(headers: HeaderMap) -> ApiResult<Response> {
    let content_type = body::negotiate_json(&headers).ok_or_else(body::not_acceptable)?;
    let mut response = crate::error::response(StatusCode::OK, &tools::definitions());
    if content_type != crate::error::APPLICATION_JSON
        && let Ok(value) = HeaderValue::from_str(&content_type)
    {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn json_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
        headers
    }

    async fn error_body(response: Response) -> (StatusCode, Value) {
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn chat_error(body: &str) -> (StatusCode, Value) {
        error_body(bind_chat(&json_headers(), body.as_bytes()).err().unwrap()).await
    }

    #[test]
    fn chat_requests_bind_with_their_defaults() {
        let request = bind_chat(
            &json_headers(),
            br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
        )
        .ok()
        .unwrap();
        assert_eq!(request.model, "m");
        assert_eq!(request.stream, Some(true));
        assert_eq!(request.keep_alive, Some(10_000));
        assert_eq!(request.think, Some(false));
        assert_eq!(request.tools, Vec::<Value>::new());
        let message = &request.messages[0];
        assert_eq!(message["tool_calls"], serde_json::json!([]));
        assert_eq!(message["contentOrThinkingOrToolCallPresent"], true);
        let upstream = request.upstream(&request.messages);
        let keys: Vec<&str> = upstream
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "model",
                "messages",
                "options",
                "tools",
                "stream",
                "keepAlive",
                "think"
            ]
        );
        assert_eq!(upstream["options"], Value::Null);
    }

    #[test]
    fn explicit_chat_settings_are_kept() {
        let request = bind_chat(
            &json_headers(),
            br#"{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"1"}]}],"stream":false,"keepAlive":0,"think":"true","options":{"t":1},"tools":[{"type":"function"}]}"#,
        )
        .ok()
        .unwrap();
        assert_eq!(request.stream, Some(false));
        assert_eq!(request.keep_alive, Some(0));
        assert_eq!(request.think, Some(true));
        assert_eq!(request.options.unwrap()["t"], 1);
        assert_eq!(request.tools.len(), 1);
        // A null message stays null.
        let request = bind_chat(&json_headers(), br#"{"model":"m","messages":[null]}"#)
            .ok()
            .unwrap();
        assert_eq!(request.messages, vec![Value::Null]);
    }

    #[tokio::test]
    async fn chat_validation_lists_every_broken_rule() {
        let (status, body) = chat_error(r#"{"messages":[]}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["model"], "must not be blank");
        assert_eq!(body["messages"], "At least one message is required");
        let (_, body) =
            chat_error(r#"{"model":"m","messages":[{"role":"bot","content":" "},{"role":"tool","content":"x"}]}"#)
                .await;
        assert_eq!(
            body["messages[0].role"],
            "Role must be either 'system', 'user', 'assistant' or 'tool'"
        );
        assert_eq!(
            body["messages[0].contentOrThinkingOrToolCallPresent"],
            "Either content, thinking, or tool calls must be present"
        );
        assert_eq!(
            body["messages[1].toolNamePresentForToolRole"],
            "Tool messages must include tool_name"
        );
    }

    #[tokio::test]
    async fn wrong_json_types_answer_invalid_json_format() {
        for (body, detail) in [
            (r#"{"messages":"x"}"#, "messages: Must be an array"),
            (r#"{"tools":{}}"#, "tools: Must be an array"),
            (r#"{"options":[]}"#, "options: Must be an object"),
            (r#"{"model":1}"#, "model: Must be a string"),
            (r#"{"messages":[1]}"#, "messages[0]: Must be an object"),
            (
                r#"{"messages":[{"role":1}]}"#,
                "messages[0].role: Must be a string",
            ),
            (
                r#"{"messages":[{"tool_calls":{}}]}"#,
                "messages[0].tool_calls: Must be an array",
            ),
            ("{bad", "Malformed JSON request body"),
        ] {
            let (status, value) = chat_error(body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(value["status"], 400);
            assert_eq!(
                value["message"],
                format!("Invalid JSON format: {detail}"),
                "{body}"
            );
            assert!(value["timestamp"].is_string());
        }
    }

    #[tokio::test]
    async fn generate_requests_need_model_and_prompt() {
        let bound = bind_streamed(&json_headers(), br#"{"model":"m","prompt":"p"}"#)
            .ok()
            .unwrap();
        assert_eq!((bound.model.as_str(), bound.prompt.as_str()), ("m", "p"));
        assert_eq!(bound.think, Some(false));
        assert!(bound.options.is_none());
        let response = bind_streamed(&json_headers(), br#"{"model":" ","think":null}"#)
            .err()
            .unwrap();
        let (status, body) = error_body(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["model"], "must not be blank");
        assert_eq!(body["prompt"], "must not be blank");
        let response = bind_streamed(&json_headers(), br#"{"think":"maybe"}"#)
            .err()
            .unwrap();
        let (_, body) = error_body(response).await;
        assert_eq!(
            body["message"],
            "Invalid JSON format: think: Must be true or false"
        );
    }

    #[test]
    fn upstream_chunks_are_rewritten_with_every_field() {
        let chunk = generate_chunk(&serde_json::json!({
            "model": "m", "response": "hi", "done": true, "context": [1, 2], "extra": 1
        }));
        assert_eq!(
            chunk,
            serde_json::json!({
                "model": "m", "created_at": null, "response": "hi", "thinking": null,
                "done": true, "context": [1, 2], "total_duration": null
            })
        );
        assert_eq!(generate_chunk(&serde_json::json!({}))["done"], false);
        let chat = chat_chunk(&serde_json::json!({
            "model": "m",
            "message": {"role": "assistant", "tool_calls": [
                {"id": "c1", "function": {"name": "list_products", "arguments": "not an object"}}
            ]}
        }));
        let call = &chat["message"]["tool_calls"][0];
        assert_eq!(call["id"], "c1");
        assert_eq!(call["function"]["name"], "list_products");
        assert_eq!(call["function"]["arguments"], Value::Null);
        assert_eq!(chat["message"]["contentOrThinkingOrToolCallPresent"], true);
        assert_eq!(
            chat_chunk(&serde_json::json!({"message": "x"}))["message"],
            Value::Null
        );
        assert_eq!(
            &event(&serde_json::json!({"a": 1}))[..],
            b"data:{\"a\":1}\n\n"
        );
    }

    #[test]
    fn blank_means_missing_or_whitespace() {
        assert!(blank(None));
        assert!(blank(Some("")));
        assert!(blank(Some(" \n")));
        assert!(!blank(Some("x")));
    }
}
