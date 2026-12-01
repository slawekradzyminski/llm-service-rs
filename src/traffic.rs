//! The traffic log's capture for the exchanges this service answers. The backend's
//! `TrafficLoggingFilter` used to record them; now this service builds the same record and the
//! backend stores it ([`crate::backend::Backend::record_traffic`]), applying its capture policy
//! (excluded paths), masking, session ownership and live feed as before. The record is sent
//! before the response leaves, so a client that reads its traffic right after the call finds it,
//! as it did when the backend captured it.

use axum::http::{HeaderMap, Method};
use base64::Engine;

use crate::backend::TrafficRecord;

/// The streaming endpoints: their response body is never recorded.
const STREAMING_PREFIXES: [&str; 2] = ["/api/v1/ollama/generate", "/api/v1/ollama/chat"];

/// Marks a response a documented handler produced, with the authenticated user (`TrafficOwner`).
#[derive(Debug, Clone)]
pub(crate) struct Handled {
    pub owner: Option<String>,
}

/// Marks a Spring Boot error page (`sendError`): recorded without body or content type.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SentError;

/// Marks a refusal made before the body binder read the body: without Logbook buffering, no
/// request body is kept.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BodyUnread;

/// Marks the router's own 404/405 answers (no handler ran).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Unmatched;

/// `HttpTrafficRecorder.shouldCaptureResponseBody`.
#[must_use]
pub(crate) fn captures_response_body(path: &str, accept: Option<&str>) -> bool {
    if STREAMING_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return false;
    }
    let Some(accept) = accept.filter(|a| !a.trim().is_empty()) else {
        return true;
    };
    !accept.split(',').any(|item| {
        let candidate = item.trim().split(';').next().unwrap_or("").trim();
        candidate.eq_ignore_ascii_case("text/event-stream")
            || candidate.eq_ignore_ascii_case("application/octet-stream")
            || candidate
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("image/"))
    })
}

/// One finished exchange.
#[derive(Debug, Clone)]
pub(crate) struct Exchange {
    pub method: Method,
    pub raw_path: String,
    pub query: Option<String>,
    pub request_headers: HeaderMap,
    pub request_body: Vec<u8>,
    pub status: u16,
    pub response_headers: HeaderMap,
    pub response_body: Option<Vec<u8>>,
    pub duration_ms: i64,
    pub owner: Option<String>,
}

/// Header values as Tomcat reads them: ISO-8859-1, one character per byte.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| char::from(byte)).collect()
}

fn headers(map: &HeaderMap) -> Vec<(String, String)> {
    map.iter()
        .map(|(name, value)| (name.as_str().to_owned(), latin1(value.as_bytes())))
        .collect()
}

impl Exchange {
    #[must_use]
    pub(crate) fn record(&self) -> TrafficRecord {
        let base64 = base64::engine::general_purpose::STANDARD;
        TrafficRecord {
            method: self.method.as_str().to_owned(),
            path: self.raw_path.clone(),
            query: self.query.clone(),
            request_headers: headers(&self.request_headers),
            request_body: base64.encode(&self.request_body),
            status: self.status,
            response_headers: headers(&self.response_headers),
            response_body: self.response_body.as_ref().map(|body| base64.encode(body)),
            duration_ms: self.duration_ms,
            owner: self.owner.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn streaming_and_binary_responses_are_recorded_without_body() {
        assert!(!captures_response_body("/api/v1/ollama/chat", None));
        assert!(!captures_response_body("/api/v1/ollama/chat/tools", None));
        assert!(!captures_response_body("/api/v1/ollama/generate", None));
        // The definitions share the `/api/v1/ollama/chat` prefix, so the backend never kept
        // their body either.
        assert!(!captures_response_body(
            "/api/v1/ollama/chat/tools/definitions",
            Some("application/json")
        ));
        assert!(captures_response_body("/x", None));
        assert!(captures_response_body("/x", Some("application/json")));
        assert!(!captures_response_body(
            "/x",
            Some("application/json, Text/Event-Stream;q=0.5")
        ));
        assert!(!captures_response_body("/x", Some("IMAGE/png")));
    }

    #[test]
    fn records_keep_header_order_repeats_and_raw_bytes() {
        let mut request_headers = HeaderMap::new();
        request_headers.append("x-a", HeaderValue::from_static("1"));
        request_headers.append("x-a", HeaderValue::from_static("2"));
        request_headers.append("x-b", HeaderValue::from_bytes(b"caf\xe9").unwrap());
        let record = Exchange {
            method: Method::POST,
            raw_path: "/api/v1/ollama/chat".into(),
            query: Some("a=%20".into()),
            request_headers,
            request_body: b"{\"a\":1}".to_vec(),
            status: 200,
            response_headers: HeaderMap::new(),
            response_body: None,
            duration_ms: 5,
            owner: Some("alice".into()),
        }
        .record();
        assert_eq!(
            record.request_headers,
            vec![
                ("x-a".to_owned(), "1".to_owned()),
                ("x-a".to_owned(), "2".to_owned()),
                ("x-b".to_owned(), "café".to_owned()),
            ]
        );
        assert_eq!(record.request_body, "eyJhIjoxfQ==");
        assert_eq!(record.response_body, None);
        assert_eq!(record.query.as_deref(), Some("a=%20"));
    }
}
