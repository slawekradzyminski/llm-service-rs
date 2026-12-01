//! The Spring Security part of the backend's filter chain (backend-rs `security.rs`): the caller
//! ([`Principal`], whose bearer token the backend checks), the URL authorization rules evaluated
//! before any body is read, and the headers Spring Security and the CORS filter add to every
//! response.

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::backend::{Backend, Introspection};
use crate::config::Config;
use crate::error::{
    self, ACCESS_DENIED, DATABASE_UNAVAILABLE, INTERNAL_ERROR, INVALID_TOKEN, UNAUTHORIZED,
};
use crate::routing::{RouteTable, Rule};

/// `com.awesome.testing.dto.user.Role`. The discriminants are the ordinals stored in
/// `user_entity_roles.roles` and must never change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i16)]
pub(crate) enum Role {
    Admin = 0,
    Client = 1,
    Warehouse = 2,
}

impl Role {
    /// The authority name (`ROLE_ADMIN`, ...), as JSON and the JWT `auth` claim carry it.
    #[must_use]
    pub(crate) fn authority(self) -> &'static str {
        match self {
            Role::Admin => "ROLE_ADMIN",
            Role::Client => "ROLE_CLIENT",
            Role::Warehouse => "ROLE_WAREHOUSE",
        }
    }

    /// The role of an authority name (`ROLE_ADMIN`, ...).
    #[must_use]
    pub(crate) fn from_authority(authority: &str) -> Option<Self> {
        [Role::Admin, Role::Client, Role::Warehouse]
            .into_iter()
            .find(|role| role.authority() == authority)
    }
}

/// An authenticated user (`CustomPrincipal`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct User {
    pub username: String,
    pub roles: Vec<Role>,
}

impl User {
    #[must_use]
    pub(crate) fn is_admin(&self) -> bool {
        self.roles.contains(&Role::Admin)
    }
}

/// The caller of a request, stored in the request extensions by the pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum Principal {
    #[default]
    Anonymous,
    User(User),
}

impl Principal {
    #[must_use]
    pub(crate) fn user(&self) -> Option<&User> {
        match self {
            Principal::Anonymous => None,
            Principal::User(user) => Some(user),
        }
    }

    #[must_use]
    pub(crate) fn is_authenticated(&self) -> bool {
        matches!(self, Principal::User(_))
    }
}

/// The token of `Authorization: Bearer <token>` (exact, case-sensitive prefix); any other
/// scheme leaves the request anonymous.
#[must_use]
pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?;
    let token = value.as_bytes().strip_prefix(b"Bearer ")?;
    // Tomcat decodes header bytes as ISO-8859-1; a token is ASCII when it is valid at all.
    Some(std::str::from_utf8(token).unwrap_or("\u{FFFD}"))
}

/// `JwtTokenFilter`, decided by the backend: no bearer token stays anonymous; otherwise the
/// backend verifies the token as its own filter does (signature, expiry, the user's
/// `token_version`, the user still existing) and answers with the outcome. An invalid, expired
/// or revoked token is 401 `Invalid or expired token`, even on public endpoints; a valid token
/// of a deleted user is 500 `Internal server error` (the course's stale-JWT bug, kept); a
/// backend that cannot be reached counts as the database being unavailable (503).
pub(crate) async fn authenticate(
    backend: &Backend,
    headers: &HeaderMap,
) -> Result<Principal, AuthFailure> {
    let Some(token) = bearer_token(headers) else {
        return Ok(Principal::Anonymous);
    };
    match backend.introspect(token).await {
        Ok(Introspection::User { username, roles }) => {
            Ok(Principal::User(User { username, roles }))
        }
        Ok(Introspection::Invalid) => Err(AuthFailure::InvalidToken),
        Ok(Introspection::Internal) => Err(AuthFailure::Internal),
        Ok(Introspection::Unavailable) => Err(AuthFailure::DatabaseUnavailable),
        Err(error) => {
            tracing::warn!("Backend unavailable while authenticating: {}", error.0);
            Err(AuthFailure::DatabaseUnavailable)
        }
    }
}

/// Why `JwtTokenFilter` stopped a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthFailure {
    /// A bad signature, a malformed or expired token, or a stale token version: 401.
    InvalidToken,
    /// The catch-all: 500 `Internal server error`.
    Internal,
    /// `DatabaseUnavailable.isCause`: 503 `Database unavailable`.
    DatabaseUnavailable,
}

impl AuthFailure {
    /// The filter's text-block response.
    #[must_use]
    pub(crate) fn response(self) -> Response {
        match self {
            AuthFailure::InvalidToken => {
                error::filter_error(StatusCode::UNAUTHORIZED, INVALID_TOKEN)
            }
            AuthFailure::Internal => {
                error::filter_error(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR)
            }
            AuthFailure::DatabaseUnavailable => {
                error::filter_error(StatusCode::SERVICE_UNAVAILABLE, DATABASE_UNAVAILABLE)
            }
        }
    }
}

/// Spring's `PathPattern` matching for the patterns the rules use: literal segments, `{var}`
/// (one non-empty segment) and a trailing `/**` (zero or more segments).
#[must_use]
pub(crate) fn path_matches(pattern: &str, path: &str) -> bool {
    path_variables(pattern, path).is_some()
}

/// Like [`path_matches`], returning the `{var}` values.
#[must_use]
pub(crate) fn path_variables<'a>(
    pattern: &'a str,
    path: &'a str,
) -> Option<Vec<(&'a str, &'a str)>> {
    let mut variables = Vec::new();
    let (pattern, rest_wildcard) = match pattern.strip_suffix("/**") {
        Some(prefix) => (prefix, true),
        None => (pattern, false),
    };
    let pattern_segments: Vec<&str> = pattern.split('/').skip(1).collect();
    let pattern_segments = if pattern.is_empty() {
        Vec::new()
    } else {
        pattern_segments
    };
    let path_segments: Vec<&str> = path.split('/').skip(1).collect();
    if path_segments.len() < pattern_segments.len() {
        return None;
    }
    if !rest_wildcard && path_segments.len() != pattern_segments.len() {
        return None;
    }
    for (expected, actual) in pattern_segments.iter().zip(&path_segments) {
        if let Some(name) = expected
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
        {
            if actual.is_empty() {
                return None;
            }
            variables.push((name, *actual));
        } else if expected != actual {
            return None;
        }
    }
    Some(variables)
}

/// `InternalApi.isInternalPath` (no CORS `Vary` headers there).
fn is_internal_path(path: &str) -> bool {
    path == "/internal" || path.starts_with("/internal/")
}

/// The URL authorization of `WebSecurityConfig`, with the rules the route declarations carry
/// ([`crate::routing`]): `None` lets the request through; otherwise the
/// entry point's 401 (anonymous caller) or the access-denied handler's 403, both as the filter
/// text block.
#[must_use]
pub(crate) fn authorize(
    table: &RouteTable,
    method: &Method,
    path: &str,
    principal: &Principal,
) -> Option<Response> {
    let (rule, username) = table.access(method, path);
    let allowed = match (rule, principal.user()) {
        (Rule::PermitAll, _) | (Rule::Authenticated, Some(_)) => true,
        (_, None) => false,
        (Rule::Admin, Some(user)) => user.is_admin(),
        (Rule::AdminOrSelf, Some(user)) => {
            // The path variable is matched decoded, as Spring's PathPattern does.
            let decoded = username.and_then(|name| crate::firewall::percent_decode(name, false));
            user.is_admin() || decoded.as_deref() == Some(user.username.as_str())
        }
    };
    if allowed {
        None
    } else if principal.is_authenticated() {
        Some(error::filter_error(StatusCode::FORBIDDEN, ACCESS_DENIED))
    } else {
        Some(error::filter_error(StatusCode::UNAUTHORIZED, UNAUTHORIZED))
    }
}

/// The response headers of Spring Security's `HeaderWriterFilter` (cache headers only when the
/// response has none and is not a 304, so a cached representation stays usable) and the `Vary` headers of the CORS filter (not on `/internal/**`, which
/// has no CORS configuration).
pub(crate) fn add_headers(response: &mut Response, path: &str) {
    let headers = response.headers_mut();
    if !is_internal_path(path) {
        for vary in [
            "Origin",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
        ] {
            headers.append(header::VARY, HeaderValue::from_static(vary));
        }
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_XSS_PROTECTION, HeaderValue::from_static("0"));
    let not_modified = response.status() == axum::http::StatusCode::NOT_MODIFIED;
    let headers = response.headers_mut();
    if !not_modified
        && !headers.contains_key(header::CACHE_CONTROL)
        && !headers.contains_key(header::EXPIRES)
        && !headers.contains_key(header::PRAGMA)
    {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-store, max-age=0, must-revalidate"),
        );
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
    }
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
}

/// What Spring's `CorsFilter` decided before the rest of the chain runs.
#[derive(Debug)]
pub(crate) enum Cors {
    /// Go on; these headers go on whatever the request ends with.
    Continue(Vec<(HeaderName, HeaderValue)>),
    /// The filter answers itself: a preflight (200, empty) or `Invalid CORS request` (403).
    Respond(Response),
}

const CORS_METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const CORS_ALLOWED_HEADERS: [&str; 13] = [
    "Authorization",
    "Content-Type",
    "X-Requested-With",
    "X-Client-Session-Id",
    "Accept",
    "Cache-Control",
    "Last-Event-ID",
    "x-requested-with",
    "Idempotency-Key",
    "If-Match",
    "If-None-Match",
    "X-Request-Id",
    "traceparent",
];
const CORS_EXPOSED_HEADERS: &str = "Content-Type, X-Client-Session-Id, X-Requested-With, Cache-Control, Last-Event-ID, ETag, Idempotent-Replayed, Content-Disposition, X-Request-Id";

/// `CorsConfiguration.OriginPattern`: `*` matches anything, `:[*]` or `:[p1,p2]` a port list,
/// case-sensitive, trailing `/` ignored.
fn origin_matches(pattern: &str, origin: &str) -> bool {
    let pattern = pattern.trim();
    let pattern = pattern.strip_suffix('/').unwrap_or(pattern);
    if pattern == "*" {
        return true;
    }
    let (base, ports) = match pattern.rfind(":[") {
        Some(at) if pattern.ends_with(']') => {
            let list = &pattern[at + 2..pattern.len() - 1];
            let valid = list == "*"
                || (!list.is_empty()
                    && list
                        .split(',')
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())));
            if valid {
                (&pattern[..at], Some(list))
            } else {
                (pattern, None)
            }
        }
        _ => (pattern, None),
    };
    let mut regex = String::from("^");
    for (index, piece) in base.split('*').enumerate() {
        if index > 0 {
            regex.push_str(".*");
        }
        regex.push_str(&regex::escape(piece));
    }
    match ports {
        Some("*") => regex.push_str(r"(:\d+)?"),
        Some(list) => {
            regex.push_str(":(");
            regex.push_str(&list.replace(',', "|"));
            regex.push(')');
        }
        None => {}
    }
    regex.push('$');
    regex::Regex::new(&regex).is_ok_and(|regex| regex.is_match(origin))
}

/// `scheme`, host and port of an `Origin` value (`UriComponentsBuilder.fromUriString`).
fn origin_parts(origin: &str) -> Option<(String, String, Option<u16>)> {
    let (scheme, rest) = origin.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(end) = authority.strip_prefix('[').and_then(|a| a.find(']')) {
        let host = &authority[..end + 2];
        let port = authority[end + 2..].strip_prefix(':');
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(port) => Some(port.parse().ok()?),
        None => None,
    };
    Some((scheme.to_owned(), host.to_owned(), port))
}

fn default_port(scheme: &str, port: Option<u16>) -> Option<u16> {
    port.or(match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    })
}

/// The request's own scheme, host and port (`getScheme`, `getServerName`, `getServerPort`),
/// honouring `X-Forwarded-*` when the server trusts them.
#[must_use]
pub(crate) fn request_origin(headers: &HeaderMap, trust_forwarded: bool) -> (String, String, u16) {
    let first = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let mut scheme = "http".to_owned();
    let mut host_header = first("host").unwrap_or_default();
    let mut forwarded_port = None;
    if trust_forwarded {
        if let Some(proto) = first("x-forwarded-proto") {
            scheme = proto.to_ascii_lowercase();
        }
        if let Some(host) = first("x-forwarded-host") {
            host_header = host;
        }
        forwarded_port = first("x-forwarded-port").and_then(|port| port.parse().ok());
    }
    let (host, port) = match origin_parts(&format!("{scheme}://{host_header}")) {
        Some((_, host, port)) => (host, port),
        None => (host_header.clone(), None),
    };
    let port = forwarded_port
        .or(port)
        .or_else(|| default_port(&scheme, None))
        .unwrap_or(80);
    (scheme, host, port)
}

fn invalid_cors() -> Response {
    let mut response = (StatusCode::FORBIDDEN, "Invalid CORS request").into_response();
    response.headers_mut().remove(header::CONTENT_TYPE);
    response
}

/// `CorsFilter` with `DefaultCorsProcessor` and the backend's configuration (none for
/// `/internal/**`).
#[must_use]
pub(crate) fn cors(config: &Config, method: &Method, path: &str, headers: &HeaderMap) -> Cors {
    let text = |name: &HeaderName| headers.get(name).and_then(|value| value.to_str().ok());
    let origin = text(&header::ORIGIN);
    let preflight = method == Method::OPTIONS
        && origin.is_some()
        && headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let empty = || error::empty(StatusCode::OK);
    if is_internal_path(path) {
        return if preflight {
            Cors::Respond(empty())
        } else {
            Cors::Continue(Vec::new())
        };
    }
    let Some(origin) = origin else {
        return Cors::Continue(Vec::new());
    };
    let (scheme, host, port) = request_origin(headers, config.trusts_forwarded_headers());
    if let Some((o_scheme, o_host, o_port)) = origin_parts(origin)
        && o_scheme == scheme
        && o_host == host
        && default_port(&o_scheme, o_port) == Some(port)
    {
        // Same origin: not a CORS request.
        return if preflight {
            Cors::Respond(empty())
        } else {
            Cors::Continue(Vec::new())
        };
    }
    if !crate::validation::has_text(origin) {
        return Cors::Respond(invalid_cors());
    }
    let trimmed = origin.strip_suffix('/').unwrap_or(origin);
    if !config
        .cors_allowed_origin_patterns
        .iter()
        .flat_map(|patterns| patterns.split(','))
        .any(|pattern| origin_matches(pattern, trimmed))
    {
        return Cors::Respond(invalid_cors());
    }
    let requested_method = if preflight {
        text(&header::ACCESS_CONTROL_REQUEST_METHOD)
            .unwrap_or("")
            .to_owned()
    } else {
        method.as_str().to_owned()
    };
    if !CORS_METHODS.contains(&requested_method.as_str()) {
        return Cors::Respond(invalid_cors());
    }
    let mut allowed_headers: Vec<String> = Vec::new();
    if preflight {
        let requested: Vec<String> = headers
            .get_all(header::ACCESS_CONTROL_REQUEST_HEADERS)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect();
        if !requested.is_empty() {
            let max = requested.len().min(CORS_ALLOWED_HEADERS.len());
            for name in &requested {
                if CORS_ALLOWED_HEADERS
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(name))
                {
                    allowed_headers.push(name.clone());
                }
                if allowed_headers.len() == max {
                    break;
                }
            }
            if allowed_headers.is_empty() {
                return Cors::Respond(invalid_cors());
            }
        }
    }
    let mut out: Vec<(HeaderName, HeaderValue)> = Vec::new();
    let mut push = |name: HeaderName, value: &str| {
        if let Ok(value) = HeaderValue::from_str(value) {
            out.push((name, value));
        }
    };
    push(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    if preflight {
        push(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            &CORS_METHODS.join(","),
        );
        if !allowed_headers.is_empty() {
            push(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                &allowed_headers.join(", "),
            );
        }
    }
    push(header::ACCESS_CONTROL_EXPOSE_HEADERS, CORS_EXPOSED_HEADERS);
    push(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    if preflight {
        push(header::ACCESS_CONTROL_MAX_AGE, "3600");
        let mut response = empty();
        for (name, value) in out {
            response.headers_mut().append(name, value);
        }
        return Cors::Respond(response);
    }
    Cors::Continue(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn patterns_match_like_spring() {
        assert!(path_matches("/actuator/health/**", "/actuator/health"));
        assert!(path_matches("/actuator/health/**", "/actuator/health/"));
        assert!(path_matches("/actuator/health/**", "/actuator/health/a/b"));
        assert!(!path_matches("/actuator/health/**", "/actuator/healthz"));
        assert!(path_matches("/api/v1/products/{id}", "/api/v1/products/7"));
        assert!(!path_matches("/api/v1/products/{id}", "/api/v1/products/"));
        assert!(!path_matches(
            "/api/v1/products/{id}",
            "/api/v1/products/7/x"
        ));
        assert!(!path_matches(
            "/api/v1/users/signin",
            "/api/v1/users/signin/"
        ));
    }

    #[test]
    fn only_bearer_tokens_are_read() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer_token(&headers), None);
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer_token(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer abc"),
        );
        assert_eq!(bearer_token(&headers), None);
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(bearer_token(&headers), Some(""));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(bearer_token(&headers), Some("abc"));
    }

    #[test]
    fn origin_patterns_follow_spring() {
        assert!(origin_matches(
            "http://localhost:8081",
            "http://localhost:8081"
        ));
        assert!(!origin_matches(
            "http://localhost:8081",
            "http://LOCALHOST:8081"
        ));
        assert!(origin_matches(
            "https://*.byst.re",
            "https://awesome.byst.re"
        ));
        assert!(origin_matches("http://localhost:[*]", "http://localhost:1"));
        assert!(origin_matches("http://localhost:[*]", "http://localhost"));
        assert!(origin_matches(
            "http://localhost:[80,81]",
            "http://localhost:81"
        ));
        assert!(!origin_matches(
            "http://localhost:[80,81]",
            "http://localhost:82"
        ));
        assert!(origin_matches("*", "null"));
    }

    fn config_with(vars: &[(&str, &str)]) -> Config {
        let mut map: HashMap<String, String> =
            [("SPRING_PROFILES_ACTIVE".to_owned(), "local".to_owned())].into();
        for (name, value) in vars {
            map.insert((*name).to_owned(), (*value).to_owned());
        }
        Config::for_test(map)
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn path_variables_are_captured_in_order() {
        assert_eq!(
            path_variables(
                "/api/v1/users/{username}/orders/{id}",
                "/api/v1/users/bob/orders/7"
            ),
            Some(vec![("username", "bob"), ("id", "7")])
        );
        assert_eq!(path_variables("/a/**", "/a"), Some(vec![]));
        assert_eq!(path_variables("/**", "/anything/at/all"), Some(vec![]));
        assert_eq!(path_variables("/{x}/**", "/v/rest"), Some(vec![("x", "v")]));
        assert_eq!(path_variables("/{x}/**", "/"), None);
        assert_eq!(path_variables("/a/b", "/a"), None);
        assert!(path_matches("/a/%7Bx%7D", "/a/%7Bx%7D"));
        assert!(!path_matches("/a/{x}", "/a//"));
    }

    #[test]
    fn auth_failures_answer_with_the_filter_text_block() {
        for (failure, status) in [
            (AuthFailure::InvalidToken, 401),
            (AuthFailure::Internal, 500),
            (AuthFailure::DatabaseUnavailable, 503),
        ] {
            let response = failure.response();
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(response.headers()[header::CONTENT_TYPE], error::FILTER_JSON);
        }
    }

    #[test]
    fn non_ascii_bearer_tokens_become_a_replacement_character() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        assert_eq!(bearer_token(&headers), Some("\u{FFFD}"));
    }

    #[test]
    fn security_headers_and_cache_control() {
        let mut response = StatusCode::OK.into_response();
        add_headers(&mut response, "/api/v1/products");
        let h = response.headers();
        assert_eq!(h.get_all(header::VARY).iter().count(), 3);
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::X_XSS_PROTECTION], "0");
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(
            h[header::CACHE_CONTROL],
            "no-cache, no-store, max-age=0, must-revalidate"
        );
        assert_eq!(h[header::PRAGMA], "no-cache");
        assert_eq!(h[header::EXPIRES], "0");

        let mut internal = StatusCode::OK.into_response();
        add_headers(&mut internal, "/internal/v1/jwks.json");
        assert!(internal.headers().get(header::VARY).is_none());

        let mut cached = StatusCode::OK.into_response();
        cached.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=60"),
        );
        add_headers(&mut cached, "/x");
        assert_eq!(cached.headers()[header::CACHE_CONTROL], "max-age=60");
        assert!(cached.headers().get(header::PRAGMA).is_none());

        let mut not_modified = StatusCode::NOT_MODIFIED.into_response();
        add_headers(&mut not_modified, "/x");
        assert!(not_modified.headers().get(header::CACHE_CONTROL).is_none());
        assert_eq!(not_modified.headers()[header::X_FRAME_OPTIONS], "DENY");
    }

    #[test]
    fn origins_split_into_scheme_host_and_port() {
        assert_eq!(
            origin_parts("http://localhost:8081"),
            Some(("http".into(), "localhost".into(), Some(8081)))
        );
        assert_eq!(
            origin_parts("https://user@example.com/path?q#f"),
            Some(("https".into(), "example.com".into(), None))
        );
        assert_eq!(
            origin_parts("http://[::1]:9"),
            Some(("http".into(), "[::1]".into(), Some(9)))
        );
        assert_eq!(
            origin_parts("http://[::1]"),
            Some(("http".into(), "[::1]".into(), None))
        );
        assert_eq!(origin_parts("localhost:8081"), None);
        assert_eq!(origin_parts("http://h:99999"), None);
        assert_eq!(origin_parts("http://h:x"), None);
        assert_eq!(default_port("HTTPS", None), Some(443));
        assert_eq!(default_port("wss", None), Some(443));
        assert_eq!(default_port("ws", None), Some(80));
        assert_eq!(default_port("ftp", None), None);
        assert_eq!(default_port("http", Some(1)), Some(1));
    }

    #[test]
    fn the_request_origin_honours_forwarded_headers_only_when_trusted() {
        let h = headers(&[
            ("host", "backend:4001"),
            ("x-forwarded-proto", "HTTPS, http"),
            ("x-forwarded-host", "shop.example.com"),
            ("x-forwarded-port", "8443"),
        ]);
        assert_eq!(
            request_origin(&h, false),
            ("http".into(), "backend".into(), 4001)
        );
        assert_eq!(
            request_origin(&h, true),
            ("https".into(), "shop.example.com".into(), 8443)
        );
        let h = headers(&[("host", "example.com"), ("x-forwarded-proto", "https")]);
        assert_eq!(
            request_origin(&h, true),
            ("https".into(), "example.com".into(), 443)
        );
        assert_eq!(
            request_origin(&HeaderMap::new(), false),
            ("http".into(), String::new(), 80)
        );
    }

    type Pairs = Vec<(String, String)>;

    fn cors_headers(outcome: Cors) -> Result<Pairs, (u16, Pairs)> {
        let pairs = |headers: &HeaderMap| {
            headers
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap().to_owned()))
                .collect::<Vec<_>>()
        };
        match outcome {
            Cors::Continue(list) => Ok(list
                .into_iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap().to_owned()))
                .collect()),
            Cors::Respond(response) => Err((response.status().as_u16(), pairs(response.headers()))),
        }
    }

    #[test]
    fn simple_cors_requests_from_allowed_origins_get_the_headers() {
        let config = config_with(&[("SERVER_FORWARD_HEADERS_STRATEGY", "none")]);
        let h = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://localhost:8081"),
        ]);
        let out = cors_headers(cors(&config, &Method::GET, "/api/v1/products", &h)).unwrap();
        let names: Vec<&str> = out.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "access-control-allow-origin",
                "access-control-expose-headers",
                "access-control-allow-credentials"
            ]
        );
        assert_eq!(out[0].1, "http://localhost:8081");
        // No origin, same origin and internal paths are not CORS requests.
        let none = headers(&[("host", "localhost:4001")]);
        assert_eq!(
            cors_headers(cors(&config, &Method::GET, "/x", &none)).unwrap(),
            Pairs::new()
        );
        let same = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://localhost:4001"),
        ]);
        assert_eq!(
            cors_headers(cors(&config, &Method::GET, "/x", &same)).unwrap(),
            Pairs::new()
        );
        let internal = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://evil.example"),
        ]);
        assert_eq!(
            cors_headers(cors(
                &config,
                &Method::GET,
                "/internal/v1/events",
                &internal
            ))
            .unwrap(),
            Pairs::new()
        );
    }

    #[test]
    fn disallowed_origins_and_methods_are_invalid_cors_requests() {
        let config = config_with(&[("SERVER_FORWARD_HEADERS_STRATEGY", "none")]);
        let evil = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://evil.example"),
        ]);
        assert_eq!(
            cors_headers(cors(&config, &Method::GET, "/x", &evil))
                .unwrap_err()
                .0,
            403
        );
        let blank = headers(&[("host", "localhost:4001"), ("origin", " ")]);
        assert_eq!(
            cors_headers(cors(&config, &Method::GET, "/x", &blank))
                .unwrap_err()
                .0,
            403
        );
        let ok = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://localhost:8081/"),
        ]);
        assert!(cors_headers(cors(&config, &Method::GET, "/x", &ok)).is_ok());
        assert_eq!(
            cors_headers(cors(&config, &Method::HEAD, "/x", &ok))
                .unwrap_err()
                .0,
            403
        );
    }

    #[test]
    fn preflights_answer_themselves() {
        let config = config_with(&[("SERVER_FORWARD_HEADERS_STRATEGY", "none")]);
        let h = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://localhost:8081"),
            ("access-control-request-method", "PATCH"),
            (
                "access-control-request-headers",
                "content-type, X-Unknown, authorization",
            ),
        ]);
        let (status, out) = cors_headers(cors(&config, &Method::OPTIONS, "/x", &h)).unwrap_err();
        assert_eq!(status, 200);
        let get = |name: &str| out.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
        assert_eq!(
            get("access-control-allow-methods"),
            Some("GET,POST,PUT,PATCH,DELETE,OPTIONS")
        );
        assert_eq!(
            get("access-control-allow-headers"),
            Some("content-type, authorization")
        );
        assert_eq!(get("access-control-max-age"), Some("3600"));
        assert_eq!(get("access-control-allow-credentials"), Some("true"));

        let unknown = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://localhost:8081"),
            ("access-control-request-method", "GET"),
            ("access-control-request-headers", "x-unknown"),
        ]);
        assert_eq!(
            cors_headers(cors(&config, &Method::OPTIONS, "/x", &unknown))
                .unwrap_err()
                .0,
            403
        );
        let bad_method = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://localhost:8081"),
            ("access-control-request-method", "TRACE"),
        ]);
        assert_eq!(
            cors_headers(cors(&config, &Method::OPTIONS, "/x", &bad_method))
                .unwrap_err()
                .0,
            403
        );
        let internal = headers(&[
            ("host", "localhost:4001"),
            ("origin", "http://evil.example"),
            ("access-control-request-method", "GET"),
        ]);
        assert_eq!(
            cors_headers(cors(&config, &Method::OPTIONS, "/internal/x", &internal)).unwrap_err(),
            (200, vec![])
        );
    }

    #[test]
    fn origin_pattern_edge_cases() {
        assert!(origin_matches(" http://a.example/ ", "http://a.example"));
        assert!(!origin_matches("http://a.example", "http://a.example.evil"));
        assert!(!origin_matches("https://*.byst.re", "https://byst.re"));
        // A malformed port list is a literal pattern.
        assert!(!origin_matches("http://h:[x]", "http://h:1"));
        assert!(origin_matches("http://h:[x]", "http://h:[x]"));
        assert!(!origin_matches("http://h:[]", "http://h:1"));
        // Regex metacharacters in a pattern are literal.
        assert!(!origin_matches("http://a.b", "http://aXb"));
    }
}
