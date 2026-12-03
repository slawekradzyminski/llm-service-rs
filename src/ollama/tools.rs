//! Backend function calling (`OllamaFunctionCallingService`, `OllamaToolRegistry`,
//! `OllamaToolDefinitionCatalog`, `ProductSnapshotFunctionHandler`,
//! `ProductCatalogFunctionHandler`).

use std::sync::OnceLock;

use axum::body::Bytes;
use regex::Regex;
use serde_json::{Map, Value};
use tokio::sync::mpsc;

use crate::AppState;
use crate::backend::ProductKey;
use crate::bugs::Bug;

use super::{ChatRequest, Lines, Upstream, chat_chunk, event, message_value, post};

const SNAPSHOT: &str = "get_product_snapshot";
const LIST: &str = "list_products";

fn property(kind: &str, description: &str) -> Value {
    serde_json::json!({ "type": kind, "description": description, "enum": null })
}

/// `OllamaToolDefinitionCatalog.getDefinitions`.
#[must_use]
pub(crate) fn definitions() -> Value {
    let snapshot_properties: Map<String, Value> = [
        (
            "productId",
            property("integer", "Numeric product id shown in the catalog."),
        ),
        (
            "name",
            property("string", "Exact product name when the id is unknown."),
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    let list_properties: Map<String, Value> = [
        ("offset", property("integer", "Zero-based offset into the catalog (default 0).")),
        ("limit", property("integer", "Number of products to fetch (default 25, max 100).")),
        (
            "category",
            property(
                "string",
                "Plain case-insensitive category name, e.g., 'electronics'. Never include XML or <parameter> markup in this value.",
            ),
        ),
        ("inStockOnly", property("boolean", "If true, only return products with stockQuantity > 0.")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    serde_json::json!([
        {
            "type": "function",
            "function": {
                "name": SNAPSHOT,
                "description": "Anchor every catalog response with real price/stock/description data. Small local models can hallucinate if they guess, so always lead with this snapshot and keep it paired with list_products inside the catalog lane.",
                "parameters": {
                    "type": "object",
                    "properties": snapshot_properties,
                    "required": null,
                    "oneOf": [{ "required": ["productId"] }, { "required": ["name"] }],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": LIST,
                "description": "Return a lightweight catalog slice (id + name only). Use for discovery by category before calling get_product_snapshot for details.",
                "parameters": {
                    "type": "object",
                    "properties": list_properties,
                    "required": null,
                    "oneOf": null,
                },
            },
        },
    ])
}

/// A `role: tool` message with the tool's JSON answer.
fn tool_message(name: &str, content: String) -> Value {
    message_value(
        Some("tool".into()),
        Some(content),
        None,
        Vec::new(),
        Some(name.to_owned()),
    )
}

fn tool_error(name: &str, message: &str) -> Value {
    tool_message(name, serde_json::json!({ "error": message }).to_string())
}

/// `parseInt` of `list_products` (`Number.intValue`: truncating, like Java).
#[expect(clippy::cast_possible_truncation, reason = "Number.intValue truncates")]
fn int_argument(value: Option<&Value>, default: i32) -> Result<i32, String> {
    match value {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(number)) => Ok(number
            .as_i64()
            .map(|n| n as i32)
            .or_else(|| number.as_f64().map(|f| f as i32))
            .unwrap_or(default)),
        Some(Value::String(text)) if !text.trim().is_empty() => text
            .trim()
            .parse()
            .map_err(|_| "limit/offset must be numbers".to_owned()),
        Some(_) => Err("Unsupported number format".to_owned()),
    }
}

fn leaked_in_stock() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?is)^\s*([^<>]*?)\s*</parameter>\s*<parameter=inStockOnly>\s*(true|false)\s*(?:</parameter>)?\s*$",
        )
        .expect("a pattern")
    })
}

/// `Object.toString` of a JSON argument.
fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// `parseCategory`: the category, and an `inStockOnly` leaked into it as tool markup.
fn category_argument(value: Option<&Value>) -> Result<(Option<String>, Option<bool>), String> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok((None, None));
    };
    let category = as_text(value).trim().to_owned();
    if category.is_empty() {
        return Ok((None, None));
    }
    if let Some(caps) = leaked_in_stock().captures(&category) {
        let repaired = caps[1].trim().to_owned();
        let in_stock = caps[2].eq_ignore_ascii_case("true");
        tracing::warn!(
            "Repaired leaked tool markup in list_products category; category='{repaired}', inStockOnly={in_stock}"
        );
        return Ok(((!repaired.is_empty()).then_some(repaired), Some(in_stock)));
    }
    if category.contains(['<', '>']) {
        return Err("category must be a plain category name without tool markup".into());
    }
    Ok((Some(category), None))
}

fn bool_argument(value: Option<&Value>) -> Result<Option<bool>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(Value::String(text)) if !text.trim().is_empty() => {
            Ok(Some(text.trim().eq_ignore_ascii_case("true")))
        }
        Some(_) => Err("inStockOnly must be a boolean".into()),
    }
}

/// The `inStockOnly` filter asked of the backend.
fn in_stock_filter(in_stock: Option<bool>) -> bool {
    // Bug mode B50.
    if crate::bugs::on(Bug::B50) {
        return false;
    }
    in_stock == Some(true)
}

/// The page size asked of the backend.
fn backend_limit(limit: i32) -> i32 {
    // Bug mode B51.
    if crate::bugs::on(Bug::B51) {
        return limit - 1;
    }
    limit
}

/// The product id looked up.
fn snapshot_id(id: i64) -> i64 {
    // Bug mode B52.
    if crate::bugs::on(Bug::B52) {
        return id.wrapping_add(1);
    }
    id
}

/// `ProductCatalogFunctionHandler.handle` with `ProductService.listProducts`.
async fn list_products(state: &AppState, arguments: Option<&Map<String, Value>>) -> Value {
    let argument = |name: &str| arguments.and_then(|args| args.get(name));
    let parsed = (|| {
        let offset = int_argument(argument("offset"), 0)?;
        let limit = int_argument(argument("limit"), 25)?;
        let (category, leaked) = category_argument(argument("category"))?;
        let in_stock = bool_argument(argument("inStockOnly"))?.or(leaked);
        Ok::<_, String>((offset, limit, category, in_stock))
    })();
    let (offset, limit, category, in_stock) = match parsed {
        Ok(parsed) => parsed,
        Err(message) => {
            tracing::warn!("Invalid list_products arguments: {message}");
            return tool_error(LIST, &message);
        }
    };
    let offset = offset.max(0);
    let limit = limit.clamp(1, 100);
    let category = category
        .filter(|c| !c.trim().is_empty())
        .map_or_else(String::new, |c| c.to_lowercase());
    let result = state
        .backend
        .product_summaries(
            &category,
            in_stock_filter(in_stock),
            backend_limit(limit),
            offset,
        )
        .await;
    match result {
        Ok(summaries) => {
            let total = summaries.total;
            let products: Vec<Value> = summaries
                .products
                .into_iter()
                .map(|product| serde_json::json!({ "id": product.id, "name": product.name }))
                .collect();
            tool_message(
                LIST,
                serde_json::json!({ "products": products, "total": total, "page": offset, "size": limit })
                    .to_string(),
            )
        }
        Err(error) => {
            tracing::error!("Unexpected error executing list_products: {}", error.0);
            tool_error(LIST, "Internal error while listing products")
        }
    }
}

/// `ProductSnapshotFunctionHandler.handle`: the product by id, otherwise by name.
#[expect(
    clippy::cast_possible_truncation,
    reason = "Number.longValue truncates"
)]
async fn product_snapshot(state: &AppState, arguments: Option<&Map<String, Value>>) -> Value {
    let Some(arguments) = arguments.filter(|args| !args.is_empty()) else {
        return tool_error(SNAPSHOT, "Either productId or name must be provided");
    };
    let id = match arguments.get("productId") {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|f| f as i64)),
        Some(Value::String(text)) if !text.trim().is_empty() => match text.trim().parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => return tool_error(SNAPSHOT, "productId must be a number"),
        },
        None | Some(Value::Null | Value::String(_)) => None,
        Some(other) => {
            let kind = match other {
                Value::Bool(_) => "Boolean",
                Value::Array(_) => "ArrayList",
                _ => "LinkedHashMap",
            };
            return tool_error(SNAPSHOT, &format!("Unsupported productId type: {kind}"));
        }
    };
    let key = if let Some(id) = id {
        ProductKey::Id(snapshot_id(id))
    } else {
        let name = arguments
            .get("name")
            .filter(|v| !v.is_null())
            .map(as_text)
            .filter(|name| !name.trim().is_empty());
        let Some(name) = name else {
            return tool_error(SNAPSHOT, "name must be provided when productId is absent");
        };
        ProductKey::Name(name)
    };
    match state.backend.product(&key).await {
        Ok(Some(product)) => tool_message(SNAPSHOT, product),
        Ok(None) => tool_error(SNAPSHOT, "Product not found"),
        Err(error) => {
            tracing::error!(
                "Unexpected error executing get_product_snapshot: {}",
                error.0
            );
            tool_error(SNAPSHOT, "Internal error while executing function")
        }
    }
}

/// `OllamaToolRegistry.execute`: `Err` for a call without a function or an unknown tool.
async fn execute(state: &AppState, call: &Value) -> Result<Value, String> {
    let Some(function) = call.get("function").filter(|f| f.is_object()) else {
        return Err("Tool call missing function payload".into());
    };
    let name = function.get("name").and_then(Value::as_str).unwrap_or("");
    let arguments = function.get("arguments").and_then(Value::as_object);
    tracing::info!("Executing tool {name} with args {arguments:?}");
    match name {
        SNAPSHOT => Ok(product_snapshot(state, arguments).await),
        LIST => Ok(list_products(state, arguments).await),
        other => Err(format!("Unsupported tool: {other}")),
    }
}

fn tool_calls(chunk: &Value) -> Vec<Value> {
    chunk
        .get("message")
        .and_then(|m| m.get("tool_calls"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// `runIteration` and `processIterationResult`: stream each model iteration, run the tools it
/// asks for, feed the results back, until the model answers without tools.
pub(crate) async fn orchestrate(
    state: &AppState,
    request: &ChatRequest,
    mut history: Vec<Value>,
    first: reqwest::Response,
    sender: &mpsc::Sender<Bytes>,
) {
    let max = state.config.ollama.max_tool_call_iterations;
    let mut upstream = Some(first);
    for iteration in 0.. {
        if iteration >= max {
            tracing::error!(
                "Exceeded maximum tool call iterations ({max}) for model {}",
                request.model
            );
            return;
        }
        tracing::info!(
            "Iteration {}: forwarding {} historical messages to Ollama (tools={})",
            iteration + 1,
            history.len(),
            request.tools.len()
        );
        let response = match upstream.take() {
            Some(response) => response,
            None => match post(state, "/api/chat", &request.upstream(&history)).await {
                Ok(Upstream::Stream(response)) => response,
                Ok(Upstream::Rejected(status, _)) => {
                    tracing::warn!(
                        "Error during chat-tools for model {}: {status}",
                        request.model
                    );
                    return;
                }
                Err(_) => return,
            },
        };
        let mut lines = Lines::new(response);
        let mut chunks: Vec<Value> = Vec::new();
        let mut requested = false;
        while let Some(line) = lines.next().await {
            let value = match line {
                Ok(value) => value,
                Err(error) => {
                    tracing::warn!(
                        "Error during chat-tools for model {}: {error}",
                        request.model
                    );
                    return;
                }
            };
            let chunk = chat_chunk(&value);
            if !tool_calls(&chunk).is_empty() {
                requested = true;
            }
            let mut for_client = chunk.clone();
            if requested && chunk.get("done").and_then(Value::as_bool) == Some(true) {
                for_client["done"] = Value::Bool(false);
            }
            if sender.send(event(&for_client)).await.is_err() {
                return;
            }
            chunks.push(chunk);
        }
        tracing::info!(
            "Iteration {}: Ollama responded with {} chunk(s)",
            iteration + 1,
            chunks.len()
        );
        if chunks.is_empty() {
            return;
        }
        let Some(request_message) = chunks
            .iter()
            .rev()
            .filter_map(|c| c.get("message").filter(|m| m.is_object()))
            .find(|m| {
                m.get("tool_calls")
                    .and_then(Value::as_array)
                    .is_some_and(|c| !c.is_empty())
            })
            .cloned()
        else {
            if let Some(message) = chunks
                .iter()
                .rev()
                .find_map(|c| c.get("message").filter(|m| m.is_object()))
            {
                history.push(message.clone());
            }
            return;
        };
        history.push(request_message.clone());
        let calls = request_message
            .get("tool_calls")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut responses = Vec::new();
        for call in &calls {
            match execute(state, call).await {
                Ok(output) => {
                    history.push(output.clone());
                    responses.push(serde_json::json!({
                        "model": request.model,
                        "created_at": crate::json::format_instant(chrono::Utc::now()),
                        "message": output,
                        "done": false,
                    }));
                }
                Err(error) => {
                    tracing::warn!(
                        "Error during chat-tools for model {}: {error}",
                        request.model
                    );
                    return;
                }
            }
        }
        for response in &responses {
            if sender.send(event(response)).await.is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_parse_like_java() {
        assert_eq!(int_argument(Some(&Value::from(5.9)), 0), Ok(5));
        assert_eq!(int_argument(Some(&Value::String(" 7 ".into())), 0), Ok(7));
        assert!(int_argument(Some(&Value::Bool(true)), 0).is_err());
        assert_eq!(
            category_argument(Some(&Value::String(
                "beauty</parameter><parameter=inStockOnly>true".into()
            ))),
            Ok((Some("beauty".into()), Some(true)))
        );
        assert!(category_argument(Some(&Value::String("<x>".into()))).is_err());
        assert_eq!(
            bool_argument(Some(&Value::String("TRUE".into()))),
            Ok(Some(true))
        );
        let defs = definitions();
        assert_eq!(defs[0]["function"]["name"], "get_product_snapshot");
        assert_eq!(defs[1]["function"]["parameters"]["oneOf"], Value::Null);
    }

    #[test]
    fn integer_arguments_default_truncate_or_fail() {
        assert_eq!(int_argument(None, 10), Ok(10));
        assert_eq!(int_argument(Some(&Value::Null), 10), Ok(10));
        assert_eq!(int_argument(Some(&Value::from(-3)), 0), Ok(-3));
        assert_eq!(int_argument(Some(&Value::from(-2.7)), 0), Ok(-2));
        // `Number.intValue` keeps the low 32 bits.
        assert_eq!(
            int_argument(Some(&Value::from(4_294_967_301_i64)), 0),
            Ok(5)
        );
        assert_eq!(
            int_argument(Some(&Value::String("  ".into())), 0),
            Err("Unsupported number format".into())
        );
        assert_eq!(
            int_argument(Some(&Value::String("2.5".into())), 0),
            Err("limit/offset must be numbers".into())
        );
        assert!(int_argument(Some(&serde_json::json!([1])), 0).is_err());
    }

    #[test]
    fn categories_are_trimmed_and_markup_is_repaired_or_refused() {
        let category = |value: Value| category_argument(Some(&value));
        assert_eq!(category_argument(None), Ok((None, None)));
        assert_eq!(category(Value::Null), Ok((None, None)));
        assert_eq!(category(Value::String("  ".into())), Ok((None, None)));
        assert_eq!(
            category(Value::String(" Books ".into())),
            Ok((Some("Books".into()), None))
        );
        assert_eq!(category(Value::from(7)), Ok((Some("7".into()), None)));
        assert_eq!(
            category(Value::String(
                " </parameter>\n<parameter=inStockOnly> FALSE </parameter>".into()
            )),
            Ok((None, Some(false)))
        );
        assert_eq!(
            category(Value::String("a>b".into())),
            Err("category must be a plain category name without tool markup".into())
        );
    }

    #[test]
    fn boolean_arguments_accept_text() {
        assert_eq!(bool_argument(None), Ok(None));
        assert_eq!(bool_argument(Some(&Value::Bool(false))), Ok(Some(false)));
        assert_eq!(
            bool_argument(Some(&Value::String("yes".into()))),
            Ok(Some(false))
        );
        assert_eq!(
            bool_argument(Some(&Value::String(" ".into()))),
            Err("inStockOnly must be a boolean".into())
        );
        assert!(bool_argument(Some(&Value::from(1))).is_err());
        assert_eq!(as_text(&Value::String("x".into())), "x");
        assert_eq!(as_text(&serde_json::json!({"a":1})), r#"{"a":1}"#);
    }

    #[test]
    fn tool_messages_carry_the_tool_name_and_json_errors() {
        let message = tool_error("list_products", "boom");
        assert_eq!(message["role"], "tool");
        assert_eq!(message["tool_name"], "list_products");
        assert_eq!(message["content"], r#"{"error":"boom"}"#);
        assert_eq!(message["toolNamePresentForToolRole"], true);
        assert_eq!(
            tool_calls(&serde_json::json!({"message": {"tool_calls": [{"id": "1"}]}})).len(),
            1
        );
        assert_eq!(
            tool_calls(&serde_json::json!({"message": {}})),
            Vec::<Value>::new()
        );
        assert_eq!(tool_calls(&serde_json::json!({})), Vec::<Value>::new());
    }

    #[test]
    fn the_backend_gets_the_arguments_as_given() {
        assert!(in_stock_filter(Some(true)));
        assert!(!in_stock_filter(Some(false)));
        assert!(!in_stock_filter(None));
        assert_eq!(backend_limit(5), 5);
        assert_eq!(backend_limit(1), 1);
        assert_eq!(snapshot_id(7), 7);
    }

    #[test]
    fn bug_mode_b50_drops_the_in_stock_filter() {
        crate::bugs::with_mode(true, || {
            assert!(!in_stock_filter(Some(true)));
            assert!(!in_stock_filter(None));
        });
    }

    #[test]
    fn bug_mode_b51_asks_for_one_product_fewer() {
        crate::bugs::with_mode(true, || {
            assert_eq!(backend_limit(5), 4);
            assert_eq!(backend_limit(25), 24);
        });
    }

    #[test]
    fn bug_mode_b52_looks_up_the_next_id() {
        crate::bugs::with_mode(true, || {
            assert_eq!(snapshot_id(7), 8);
            assert_eq!(snapshot_id(i64::MAX), i64::MIN);
        });
    }

    #[test]
    fn both_tool_definitions_are_functions_with_parameters() {
        let defs = definitions();
        let list = defs.as_array().unwrap();
        assert_eq!(list.len(), 2);
        for def in list {
            assert_eq!(def["type"], "function");
            assert_eq!(def["function"]["parameters"]["type"], "object");
        }
        assert_eq!(defs[1]["function"]["name"], "list_products");
    }
}
