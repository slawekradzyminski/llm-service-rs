//! Requests the Java backend refuses before any controller runs, in the order it refuses them
//! (all observed on the v3.25.2 image):
//!
//! 1. **Tomcat** (before every filter, so no `X-Request-Id`): bytes outside `0x21..=0x7E` or one
//!    of `"<>[\]^`{|}` in the request target, an invalid `%` escape, or an encoded `/`, `\` or
//!    NUL in the path: 400 with Tomcat's HTML page. `CONNECT`: 501, same page.
//! 2. **Tomcat after the correlation filter** (`TRACE` is disabled): 405, `Allow: OPTIONS` and
//!    Spring Boot's `/error` body, without the security headers.
//! 3. **Spring Security's `StrictHttpFirewall`**: an HTTP method outside the standard seven, a
//!    path that is not normalised (`//`, `/./`, `/../`, a trailing `/.` or `/..`), `;`, or an
//!    encoded `.`, `%`, `;`, CR, LF or line/paragraph separator: 400 with the `/error` body,
//!    `X-Request-Id` but no security headers.

use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::Response;

use crate::error;

/// Characters Tomcat refuses anywhere in the request target (`relaxedPathChars` and
/// `relaxedQueryChars` are not set).
const TOMCAT_REJECTED: &[u8] = b"\"<>[\\]^`{|}";

/// Step 1: what Tomcat's request-line parser and URI decoder reject.
#[must_use]
pub(crate) fn tomcat(method: &Method, uri: &Uri) -> Option<Response> {
    if method == Method::CONNECT {
        return Some(error::tomcat_error(StatusCode::NOT_IMPLEMENTED));
    }
    let path = uri.path().as_bytes();
    let query = uri.query().unwrap_or("").as_bytes();
    let invalid_byte = |b: &u8| !(0x21..=0x7E).contains(b) || TOMCAT_REJECTED.contains(b);
    if path.iter().any(invalid_byte) || query.iter().any(invalid_byte) {
        return Some(error::tomcat_error(StatusCode::BAD_REQUEST));
    }
    if !valid_escapes(path) {
        return Some(error::tomcat_error(StatusCode::BAD_REQUEST));
    }
    let lower = uri.path().to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00") {
        return Some(error::tomcat_error(StatusCode::BAD_REQUEST));
    }
    None
}

/// Whether every `%` starts a two-digit hex escape.
#[must_use]
pub(crate) fn valid_escapes(text: &[u8]) -> bool {
    let mut i = 0;
    while i < text.len() {
        if text[i] == b'%' {
            if i + 2 >= text.len() {
                return false;
            }
            if !(text[i + 1].is_ascii_hexdigit() && text[i + 2].is_ascii_hexdigit()) {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

/// Step 2: `TRACE` (Tomcat's `allowTrace=false`).
#[must_use]
pub(crate) fn trace(method: &Method, path: &str) -> Option<Response> {
    if method != Method::TRACE {
        return None;
    }
    let mut response = error::boot_error(StatusCode::METHOD_NOT_ALLOWED, path);
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("OPTIONS"));
    Some(response)
}

const ALLOWED_METHODS: [Method; 7] = [
    Method::DELETE,
    Method::GET,
    Method::HEAD,
    Method::OPTIONS,
    Method::PATCH,
    Method::POST,
    Method::PUT,
];

/// Encoded sequences `StrictHttpFirewall` refuses (compared case-insensitively).
const ENCODED_BLOCKLIST: [&str; 7] = ["%2e", "%25", "%3b", "%0a", "%0d", "%e2%80%a8", "%e2%80%a9"];

/// Step 3: `StrictHttpFirewall.getFirewalledRequest`.
#[must_use]
pub(crate) fn strict(method: &Method, path: &str) -> Option<Response> {
    if rejects(method, path) {
        Some(error::boot_error(StatusCode::BAD_REQUEST, path))
    } else {
        None
    }
}

fn rejects(method: &Method, path: &str) -> bool {
    if !ALLOWED_METHODS.contains(method) {
        return true;
    }
    if path.contains(';') {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    if ENCODED_BLOCKLIST
        .iter()
        .any(|blocked| lower.contains(blocked))
    {
        return true;
    }
    !is_normalized(path)
}

/// `StrictHttpFirewall.isNormalized`: no empty segment and no `.` or `..` segment.
fn is_normalized(path: &str) -> bool {
    if path.contains("//") {
        return false;
    }
    !path
        .split('/')
        .skip(1)
        .any(|segment| segment == "." || segment == "..")
}

/// Percent-decodes `text` as UTF-8; `None` for an invalid escape or invalid UTF-8 (what makes
/// Tomcat's parameter parsing throw for a query string).
#[must_use]
pub(crate) fn percent_decode(text: &str, plus_as_space: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3)?;
                // from_str_radix alone would accept a sign ("%+1").
                if !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                let hex = std::str::from_utf8(hex).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Whether every name and value of a query string decodes (Tomcat throws for the first one
/// that does not, which the backend's filter turns into a 500).
#[must_use]
pub(crate) fn query_decodes(query: &str) -> bool {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .all(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            percent_decode(name, true).is_some() && percent_decode(value, true).is_some()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(text: &str) -> Uri {
        text.parse().unwrap()
    }

    #[test]
    fn tomcat_rejects_what_the_java_image_rejects() {
        for bad in [
            "/api/v1/products/%",
            "/api/v1/a%2",
            "/api/v1/a%2Fb",
            "/api/v1/a%5Cb",
            "/api/v1/%00",
            "/api/v1/a%zzb",
            "/actuator/health?x=%7C|",
        ] {
            assert!(tomcat(&Method::GET, &uri(bad)).is_some(), "{bad}");
        }
        for good in [
            "/api/v1/a%7Bb",
            "/api/v1/a'b",
            "/api/v1/%C3%A9",
            "/actuator/health?x=%zz",
            "/api/v1/a%25b",
        ] {
            assert!(tomcat(&Method::GET, &uri(good)).is_none(), "{good}");
        }
        assert!(tomcat(&Method::CONNECT, &uri("/x")).is_some());
    }

    #[test]
    fn the_strict_firewall_rejects_unnormalised_and_encoded_paths() {
        for bad in [
            "//api/v1/users/me",
            "/api/v1/../actuator/health",
            "/actuator/./health",
            "/actuator/health/.",
            "/actuator/health/..",
            "/api/v1/%2e%2e/actuator/health",
            "/api/v1/%2E",
            "/api/v1/a%25b",
            "/actuator/health;jsessionid=1",
            "/api/v1/%3B",
            "/api/v1/%0a",
            "/api/v1/%0D",
            "/api/v1/%E2%80%A8",
        ] {
            assert!(rejects(&Method::GET, bad), "{bad}");
        }
        for good in [
            "/",
            "/actuator/health/",
            "/api/v1/a%20b",
            "/api/v1/.well",
            "/a/..b",
        ] {
            assert!(!rejects(&Method::GET, good), "{good}");
        }
        assert!(rejects(&Method::from_bytes(b"FOO").unwrap(), "/"));
        assert!(!rejects(&Method::PATCH, "/"));
    }

    #[test]
    fn query_strings_decode_like_tomcat() {
        assert!(query_decodes("x=a%2Bb+c&y"));
        assert!(query_decodes("a=%00"));
        assert!(query_decodes("x=%E2%80%A8"));
        assert!(!query_decodes("x=%zz"));
        assert!(!query_decodes("%zz=1"));
        assert!(!query_decodes("x=%2"));
        assert!(!query_decodes("x=%"));
        assert!(!query_decodes("x=%C3"));
    }

    fn status(response: Option<Response>) -> Option<StatusCode> {
        response.map(|response| response.status())
    }

    #[test]
    fn tomcat_statuses_and_rejected_characters() {
        assert_eq!(
            status(tomcat(&Method::CONNECT, &uri("/x"))),
            Some(StatusCode::NOT_IMPLEMENTED)
        );
        assert_eq!(
            status(tomcat(&Method::GET, &uri("/a%2fb"))),
            Some(StatusCode::BAD_REQUEST)
        );
        for path in ["/a%5c", "/a%00b", "/a%2F"] {
            assert!(tomcat(&Method::GET, &uri(path)).is_some(), "{path}");
        }
        // Encoded slashes are fine in the query.
        assert!(tomcat(&Method::GET, &uri("/a?x=%2F%5C%00")).is_none());
        assert!(tomcat(&Method::POST, &uri("/api/v1/users/signin")).is_none());
    }

    #[test]
    fn escapes_need_two_hex_digits() {
        assert!(valid_escapes(b""));
        assert!(valid_escapes(b"plain"));
        assert!(valid_escapes(b"%41%4a%4F"));
        assert!(!valid_escapes(b"%"));
        assert!(!valid_escapes(b"%4"));
        assert!(!valid_escapes(b"a%4"));
        assert!(!valid_escapes(b"%g1"));
        assert!(!valid_escapes(b"%1g"));
        assert!(valid_escapes(b"%41"));
        assert!(valid_escapes(b"a%41"));
    }

    #[test]
    fn trace_is_refused_with_an_allow_header() {
        assert!(trace(&Method::GET, "/x").is_none());
        let response = trace(&Method::TRACE, "/x").unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers()[header::ALLOW], "OPTIONS");
    }

    #[test]
    fn the_strict_firewall_allows_the_seven_standard_methods() {
        for method in ALLOWED_METHODS {
            assert!(strict(&method, "/api/v1/products").is_none(), "{method}");
        }
        assert_eq!(
            status(strict(&Method::TRACE, "/")),
            Some(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            status(strict(&Method::CONNECT, "/")),
            Some(StatusCode::BAD_REQUEST)
        );
        assert!(rejects(&Method::GET, "/a/%E2%80%A9"));
        assert!(rejects(&Method::GET, "/.."));
        assert!(rejects(&Method::GET, "/."));
        assert!(!rejects(&Method::GET, "/..."));
        assert!(!rejects(&Method::GET, ""));
    }

    #[test]
    fn percent_decoding_handles_plus_utf8_and_bad_escapes() {
        assert_eq!(percent_decode("a+b", true).as_deref(), Some("a b"));
        assert_eq!(percent_decode("a+b", false).as_deref(), Some("a+b"));
        assert_eq!(percent_decode("%2B", true).as_deref(), Some("+"));
        assert_eq!(percent_decode("%e2%82%ac", false).as_deref(), Some("€"));
        assert_eq!(percent_decode("", true).as_deref(), Some(""));
        assert_eq!(percent_decode("%", true), None);
        assert_eq!(percent_decode("%4", true), None);
        assert_eq!(percent_decode("%FF", true), None);
        assert_eq!(percent_decode("%C3%28", true), None);
        assert_eq!(percent_decode("ä", true).as_deref(), Some("ä"));
    }

    #[test]
    fn a_signed_escape_does_not_decode() {
        assert_eq!(percent_decode("%+1", true), None);
        assert!(!query_decodes("x=%+1"));
    }

    #[test]
    fn query_decoding_skips_empty_pairs() {
        assert!(query_decodes(""));
        assert!(query_decodes("&&"));
        assert!(query_decodes("=&a=&=b"));
        assert!(!query_decodes("a=1&b=%G0"));
    }
}
