//! `@RequestBody` reading as Spring MVC and the backend's strict Jackson mapper do it
//! (`StrictRequestJsonConfig`, `RequestFormatExceptionHandler`, `UnreadableBodyMessages`):
//!
//! 1. The content type must be `application/json` or `application/*+json`, else 415
//!    `Content type <type/subtype> is not supported`. Without a content type an empty body is
//!    a missing body and a non-empty one is `application/octet-stream`.
//! 2. An empty body or the literal `null`: 400 `{"error":"Request body is required"}`.
//! 3. Anything that is not one JSON object (syntax errors, trailing tokens, other root types,
//!    whitespace only): 400 `{"error":"Malformed JSON request body"}`.
//! 4. Fields are bound in document order; the first value of the wrong JSON type stops binding
//!    with `{"<path>":"Must be a string"}` (and the other expected-type texts). No scalar
//!    coercion: numbers and booleans are not strings, strings and decimals are not integers.
//!    Unknown fields are ignored; for a repeated field the last value wins.
//!
//! [`accepts_json`] is the content negotiation of a JSON success response (406 otherwise).

use std::fmt;

use axum::http::{HeaderMap, StatusCode, header};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde_json::Value;

use crate::error::ApiError;

/// A JSON object's members in document order, duplicates kept.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Object {
    pub fields: Vec<(String, Value)>,
}

enum Root {
    Null,
    Object(Object),
    Other,
}

struct RootVisitor;

impl<'de> Visitor<'de> for RootVisitor {
    type Value = Root;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Root, E> {
        Ok(Root::Null)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Root, A::Error> {
        let mut fields = Vec::new();
        while let Some((key, value)) = map.next_entry::<String, Value>()? {
            fields.push((key, value));
        }
        Ok(Root::Object(Object { fields }))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Root, E> {
        Ok(Root::Other)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Root, E> {
        Ok(Root::Other)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Root, E> {
        Ok(Root::Other)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Root, E> {
        Ok(Root::Other)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Root, E> {
        Ok(Root::Other)
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Root, A::Error> {
        while seq.next_element::<de::IgnoredAny>()?.is_some() {}
        Ok(Root::Other)
    }
}

impl<'de> de::Deserialize<'de> for Root {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Root, D::Error> {
        deserializer.deserialize_any(RootVisitor)
    }
}

pub(crate) const MALFORMED: &str = "Malformed JSON request body";
pub(crate) const MISSING: &str = "Request body is required";

fn malformed() -> ApiError {
    ApiError::Unreadable("error".into(), MALFORMED.into())
}

fn missing() -> ApiError {
    ApiError::Unreadable("error".into(), MISSING.into())
}

/// Whether a `Content-Type` value parses as a media type (`MediaType.parseMediaType`).
#[must_use]
pub(crate) fn parses_as_media_type(value: &str) -> bool {
    media_type(value).is_some()
}

/// The media type of a header value as Spring parses it: `type/subtype`, lower-cased; `None`
/// when it does not parse.
fn media_type(value: &str) -> Option<(String, String)> {
    let essence = value.split(';').next()?.trim();
    let (kind, subtype) = essence.split_once('/')?;
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b))
    };
    if !token(kind) || !token(subtype) {
        return None;
    }
    Some((kind.to_ascii_lowercase(), subtype.to_ascii_lowercase()))
}

/// Steps 1 to 3 of the module documentation: the body as a JSON object.
pub(crate) fn read_object(headers: &HeaderMap, body: &[u8]) -> Result<Object, ApiError> {
    let body = check_json(headers, body)?;
    let root = match parse_root(body) {
        Ok(root) => root,
        // Jackson accepts escaped lone surrogates; Java then writes them as `?` (UTF-8 encoding
        // of a Java string), which is what the rest of the backend sees.
        Err(()) => match replace_lone_surrogates(body) {
            Some(fixed) => parse_root(&fixed).map_err(|()| malformed())?,
            None => return Err(malformed()),
        },
    };
    match root {
        Root::Null => Err(missing()),
        Root::Object(object) => Ok(object),
        Root::Other => Err(malformed()),
    }
}

/// Steps 1 and 2: a JSON content type and a non-empty body (without a UTF-8 byte order mark).
fn check_json<'a>(headers: &HeaderMap, body: &'a [u8]) -> Result<&'a [u8], ApiError> {
    match headers.get(header::CONTENT_TYPE) {
        None => {
            if body.is_empty() {
                return Err(missing());
            }
            return Err(unsupported("application/octet-stream"));
        }
        Some(value) => {
            let parsed = value.to_str().ok().and_then(media_type);
            match parsed {
                None => return Err(unsupported("(none)")),
                Some((kind, _)) if kind == "*" => {
                    return Err(ApiError::Argument(
                        "Content-Type cannot contain wildcard type '*'".into(),
                    ));
                }
                Some((_, subtype)) if subtype == "*" => {
                    return Err(ApiError::Argument(
                        "Content-Type cannot contain wildcard subtype '*'".into(),
                    ));
                }
                Some((kind, subtype)) => {
                    let json =
                        kind == "application" && (subtype == "json" || subtype.ends_with("+json"));
                    if !json {
                        return Err(unsupported(&format!("{kind}/{subtype}")));
                    }
                }
            }
        }
    }
    if body.is_empty() {
        return Err(missing());
    }
    Ok(body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body))
}

/// The root value: its raw text decides the type first, so that only objects go through the
/// visitor (with `arbitrary_precision` `serde_json` hands a root number to `visit_map` under a
/// private marker key; dispatching on the raw text avoids relying on that).
fn parse_root(body: &[u8]) -> Result<Root, ()> {
    let raw: Box<serde_json::value::RawValue> = serde_json::from_slice(body).map_err(|_| ())?;
    match raw.get().as_bytes().first() {
        Some(b'{') => {
            let mut deserializer = serde_json::Deserializer::from_str(raw.get());
            let root = deserializer.deserialize_map(RootVisitor).map_err(|_| ())?;
            deserializer.end().map_err(|_| ())?;
            Ok(root)
        }
        Some(b'n') => Ok(Root::Null),
        _ => Ok(Root::Other),
    }
}

/// The body with every `\uXXXX` escape of an unpaired surrogate replaced by `?`; `None` when
/// there is none.
fn replace_lone_surrogates(body: &[u8]) -> Option<Vec<u8>> {
    let unit = |at: usize| -> Option<u16> {
        let hex = body.get(at..at + 4)?;
        u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
    };
    let escape_at = |at: usize| body.get(at) == Some(&b'\\') && body.get(at + 1) == Some(&b'u');
    let mut out = Vec::with_capacity(body.len());
    let mut changed = false;
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'\\' && i + 1 < body.len() {
            if body[i + 1] == b'u'
                && let Some(code) = unit(i + 2)
            {
                let high = (0xD800..0xDC00).contains(&code);
                let low = (0xDC00..0xE000).contains(&code);
                let paired = high
                    && escape_at(i + 6)
                    && unit(i + 8).is_some_and(|next| (0xDC00..0xE000).contains(&next));
                if paired {
                    out.extend_from_slice(&body[i..i + 12]);
                    i += 12;
                    continue;
                }
                if high || low {
                    out.push(b'?');
                    changed = true;
                    i += 6;
                    continue;
                }
            }
            out.extend_from_slice(&body[i..i + 2]);
            i += 2;
            continue;
        }
        out.push(body[i]);
        i += 1;
    }
    changed.then_some(out)
}

fn unsupported(content_type: &str) -> ApiError {
    ApiError::Custom(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        format!("Content type {content_type} is not supported"),
    )
}

/// The field error of a value of the wrong JSON type.
#[must_use]
pub(crate) fn mismatch(path: &str, expected: &str) -> ApiError {
    ApiError::Unreadable(path.to_owned(), expected.to_owned())
}

/// A `String` field: a JSON string or `null`.
pub(crate) fn string(value: &Value, path: &str) -> Result<Option<String>, ApiError> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text.clone())),
        _ => Err(mismatch(path, "Must be a string")),
    }
}

fn number_text(value: &Value) -> Option<String> {
    match value {
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn is_integer_token(text: &str) -> bool {
    !text.contains(['.', 'e', 'E'])
}

/// An `Integer` field under the strict mapper: a JSON integer in the `int` range (a larger one
/// is a parse error: `Malformed JSON request body`), `null` or `""` for null; floats, strings,
/// booleans and containers are `Must be a whole number`.
pub(crate) fn integer(value: &Value, path: &str) -> Result<Option<i32>, ApiError> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) if text.is_empty() => Ok(None),
        Value::Number(_) => {
            let text = number_text(value).unwrap_or_default();
            if !is_integer_token(&text) {
                return Err(mismatch(path, "Must be a whole number"));
            }
            text.parse::<i32>().map(Some).or_else(|_| {
                // "-0" and other forms Rust refuses but Jackson reads.
                text.parse::<i64>()
                    .ok()
                    .and_then(|v| i32::try_from(v).ok())
                    .map(Some)
                    .ok_or_else(malformed)
            })
        }
        _ => Err(mismatch(path, "Must be a whole number")),
    }
}

/// A `Boolean` field: `true`/`false`, a JSON integer (non-zero is true), the strings `true` and
/// `false` (any of Jackson's three spellings), `null` or `""` for null.
pub(crate) fn boolean(value: &Value, path: &str) -> Result<Option<bool>, ApiError> {
    let invalid = || mismatch(path, "Must be true or false");
    match value {
        Value::Null => Ok(None),
        Value::Bool(flag) => Ok(Some(*flag)),
        Value::Number(_) => {
            let text = number_text(value).unwrap_or_default();
            if !is_integer_token(&text) {
                return Err(invalid());
            }
            Ok(Some(
                !text
                    .trim_start_matches('-')
                    .trim_start_matches('0')
                    .is_empty(),
            ))
        }
        Value::String(text) => match crate::validation::java_trim(text) {
            "" => Ok(None),
            "true" | "True" | "TRUE" => Ok(Some(true)),
            "false" | "False" | "FALSE" => Ok(Some(false)),
            _ => Err(invalid()),
        },
        _ => Err(invalid()),
    }
}

/// The content type of a JSON success response under this `Accept` header (Spring's content
/// negotiation with Jackson's `application/json` and `application/*+json`): `None` when the
/// caller accepts neither (406). A concrete JSON type the caller names is used with its
/// parameters (`application/problem+json`, `application/json;charset=UTF-8`); wildcards give
/// `application/json`.
#[must_use]
pub(crate) fn negotiate_json(headers: &HeaderMap) -> Option<String> {
    // (quality, specificity, content type)
    let mut entries: Vec<(f32, u8, String)> = Vec::new();
    let mut any = false;
    for value in headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        for item in value.split(',') {
            let mut parts = item.split(';');
            let essence = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            if essence.is_empty() {
                continue;
            }
            any = true;
            let mut quality = 1.0_f32;
            let mut params = Vec::new();
            for param in parts {
                let param = param.trim();
                match param.split_once('=') {
                    Some((name, value)) if name.trim().eq_ignore_ascii_case("q") => {
                        quality = value.trim().parse().unwrap_or(1.0);
                    }
                    _ if !param.is_empty() => params.push(param.to_owned()),
                    _ => {}
                }
            }
            let Some((kind, subtype)) = essence.split_once('/') else {
                continue;
            };
            let compatible = (kind == "*" && subtype == "*")
                || (kind == "application"
                    && (subtype == "*" || subtype == "json" || subtype.ends_with("+json")));
            if !compatible {
                continue;
            }
            let (specificity, content_type) = if subtype == "*" {
                (u8::from(kind != "*"), "application/json".to_owned())
            } else {
                let mut text = essence.clone();
                for param in &params {
                    text.push(';');
                    text.push_str(param);
                }
                (2, text)
            };
            entries.push((quality, specificity, content_type));
        }
    }
    if !any {
        return Some("application/json".to_owned());
    }
    entries.retain(|entry| entry.0 > 0.0);
    // The most specific, then the preferred type wins (`MimeTypeUtils.sortBySpecificity`).
    entries.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then(b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal))
    });
    entries.into_iter().next().map(|entry| entry.2)
}

/// The 406 of a JSON success response that the caller does not accept.
#[must_use]
pub(crate) fn not_acceptable() -> ApiError {
    ApiError::custom(
        StatusCode::NOT_ACCEPTABLE,
        "The requested response media type is not available",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn json_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers
    }

    fn error(headers: &HeaderMap, body: &str) -> ApiError {
        read_object(headers, body.as_bytes()).unwrap_err()
    }

    #[test]
    fn bodies_fail_like_spring() {
        let headers = json_headers();
        assert_eq!(error(&headers, ""), missing());
        assert_eq!(error(&headers, "null"), missing());
        assert_eq!(error(&headers, " "), malformed());
        assert_eq!(error(&headers, "[]"), malformed());
        assert_eq!(error(&headers, "12"), malformed());
        assert_eq!(error(&headers, "\"x\""), malformed());
        assert_eq!(error(&headers, "{} x"), malformed());
        assert_eq!(error(&headers, "{bad"), malformed());
        assert_eq!(error(&HeaderMap::new(), ""), missing());
        assert_eq!(
            error(&HeaderMap::new(), "{}"),
            unsupported("application/octet-stream")
        );
        let mut text = HeaderMap::new();
        text.insert(header::CONTENT_TYPE, HeaderValue::from_static("Text/Plain"));
        assert_eq!(error(&text, "{}"), unsupported("text/plain"));
        let object = read_object(&headers, br#"{"a":1,"a":"x","b":null}"#).unwrap();
        assert_eq!(object.fields.len(), 3);
        assert_eq!(
            string(&object.fields[1].1, "a").unwrap().as_deref(),
            Some("x")
        );
        assert!(string(&object.fields[0].1, "a").is_err());
        // Numbers keep their text, at the root and inside objects.
        for root in [
            "1",
            "-0",
            "1e+400",
            "123456789012345678901234567890",
            "1.50",
            "true",
        ] {
            assert_eq!(error(&headers, root), malformed(), "{root}");
        }
        assert_eq!(error(&headers, "{\"a\":1e}"), malformed());
        assert_eq!(error(&headers, "{\"a\":01}"), malformed());
        let object = read_object(
            &headers,
            br#"{"n":1.50,"b":123456789012345678901234567890,"e":1e400,"z":-0,"$serde_json::private::Number":"x"}"#,
        )
        .unwrap();
        let texts: Vec<String> = object.fields.iter().map(|(_, v)| v.to_string()).collect();
        assert_eq!(
            texts,
            [
                "1.50",
                "123456789012345678901234567890",
                "1e+400",
                "-0",
                "\"x\""
            ]
        );
        assert_eq!(object.fields[4].0, "$serde_json::private::Number");
        let object = read_object(&headers, br#"{"a":"x\ud800y\ud83d\ude00\\ud800"}"#).unwrap();
        assert_eq!(
            string(&object.fields[0].1, "a").unwrap().as_deref(),
            Some("x?y\u{1F600}\\ud800")
        );
    }

    fn content_type(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(value));
        headers
    }

    #[test]
    fn json_content_types_are_accepted_case_insensitively_with_parameters() {
        for accepted in [
            "application/json",
            "Application/JSON; charset=UTF-8",
            "application/problem+json",
            "application/merge-patch+json;x=1",
        ] {
            assert!(
                read_object(&content_type(accepted), b"{}").is_ok(),
                "{accepted}"
            );
        }
        assert_eq!(
            error(&content_type("application/xml"), "{}"),
            unsupported("application/xml")
        );
        assert_eq!(error(&content_type("json"), "{}"), unsupported("(none)"));
        assert_eq!(
            error(&content_type("*/json"), "{}"),
            ApiError::Argument("Content-Type cannot contain wildcard type '*'".into())
        );
        assert_eq!(
            error(&content_type("application/*"), "{}"),
            ApiError::Argument("Content-Type cannot contain wildcard subtype '*'".into())
        );
        // An empty JSON body is missing, before the body is parsed.
        assert_eq!(error(&json_headers(), ""), missing());
    }

    #[test]
    fn media_types_need_two_tokens() {
        assert!(parses_as_media_type("text/plain"));
        assert!(parses_as_media_type(" text/plain ; q=1"));
        assert!(parses_as_media_type("*/*"));
        for invalid in [
            "",
            "text",
            "text/",
            "/plain",
            "te xt/plain",
            "text/pl@in",
            "a/b/c",
        ] {
            assert!(!parses_as_media_type(invalid), "{invalid}");
        }
    }

    #[test]
    fn lone_surrogates_become_question_marks() {
        let fixed = |body: &str| {
            replace_lone_surrogates(body.as_bytes()).map(|out| String::from_utf8(out).unwrap())
        };
        assert_eq!(fixed(r#""ok""#), None);
        assert_eq!(fixed(r#""😀""#), None);
        assert_eq!(fixed(r#""\udc00""#).as_deref(), Some(r#""?""#));
        assert_eq!(fixed(r#""\ud800A""#).as_deref(), Some(r#""?A""#));
        assert_eq!(fixed(r#""\ud800\ud800""#).as_deref(), Some(r#""??""#));
        // An escaped backslash is not the start of an escape.
        assert_eq!(fixed(r#""\\ud800""#), None);
        assert_eq!(fixed(r#""\ud8""#), None);
    }

    #[test]
    fn booleans_take_jacksons_coercions() {
        use serde_json::json;
        let parse = |value: Value| boolean(&value, "b");
        assert_eq!(parse(json!(true)).unwrap(), Some(true));
        assert_eq!(parse(json!(0)).unwrap(), Some(false));
        assert_eq!(parse(json!(2)).unwrap(), Some(true));
        assert_eq!(parse(json!(-1)).unwrap(), Some(true));
        assert_eq!(parse(json!("True")).unwrap(), Some(true));
        assert_eq!(parse(json!(" FALSE ")).unwrap(), Some(false));
        assert_eq!(parse(json!("")).unwrap(), None);
        assert_eq!(parse(json!(null)).unwrap(), None);
        let invalid = mismatch("b", "Must be true or false");
        for bad in [
            json!("tRue"),
            json!("yes"),
            json!(1.5),
            json!([]),
            json!("1"),
        ] {
            assert_eq!(parse(bad.clone()).unwrap_err(), invalid, "{bad}");
        }
        let object = read_object(&json_headers(), br#"{"z":-0}"#).unwrap();
        assert_eq!(boolean(&object.fields[0].1, "z").unwrap(), Some(false));
    }

    #[test]
    fn negotiation_prefers_specific_types_and_respects_quality() {
        let accept = |values: &[&'static str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::ACCEPT, HeaderValue::from_static(value));
            }
            negotiate_json(&headers)
        };
        assert_eq!(accept(&[]).as_deref(), Some("application/json"));
        assert_eq!(accept(&[""]).as_deref(), Some("application/json"));
        assert_eq!(accept(&["*/*"]).as_deref(), Some("application/json"));
        assert_eq!(
            accept(&["application/*"]).as_deref(),
            Some("application/json")
        );
        assert_eq!(
            accept(&["*/*, application/problem+json"]).as_deref(),
            Some("application/problem+json")
        );
        assert_eq!(
            accept(&["Application/JSON;charset=UTF-8"]).as_deref(),
            Some("application/json;charset=UTF-8")
        );
        assert_eq!(
            accept(&["application/json;q=0.5, application/vnd.a+json"]).as_deref(),
            Some("application/vnd.a+json")
        );
        assert_eq!(accept(&["application/json;q=0"]), None);
        assert_eq!(accept(&["text/html", "application/xml"]), None);
        assert_eq!(
            accept(&["text/html", "application/json"]).as_deref(),
            Some("application/json")
        );
        assert_eq!(accept(&["garbage"]), None);
        assert_eq!(
            not_acceptable(),
            ApiError::Custom(
                StatusCode::NOT_ACCEPTABLE,
                "The requested response media type is not available".into()
            )
        );
    }
}
