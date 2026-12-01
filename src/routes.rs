//! The HTTP front: the backend's filter chain (backend-rs `routes.rs`) for the Ollama paths, so
//! every answer has the status, headers and body the backend gave before the split.
//!
//! 1. Tomcat rejects malformed request targets (HTML 400) and `CONNECT` (501).
//! 2. `X-Request-Id` is kept or generated and returned on every response from here on.
//! 3. `TRACE` is refused (405 `/error` body, no security headers).
//! 4. `StrictHttpFirewall` rejects odd methods and unnormalised or suspiciously encoded paths.
//! 5. Spring Security's headers; CORS; the bearer token checked by the backend
//!    ([`crate::backend::Backend::introspect`]); the URL rules answer 401 or 403.
//! 6. An invalid query escape: the filter's catch-all 500 text block.
//! 7. A handler; `OPTIONS` answered from the mappings; a known path with another method 405
//!    with `Allow`; anything else 404 `Resource not found`.
//! 8. A handled exchange is recorded in the backend's traffic log ([`crate::traffic`]).
//!
//! Tomcat closes the connection after 400, 408, 411, 413, 414, 500, 501 and 503.

use std::net::SocketAddr;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;

use crate::AppState;
use crate::correlation::{self, REQUEST_ID_HEADER, TRACEPARENT_HEADER};
use crate::error::{self, ApiError, INTERNAL_ERROR, Pending, RESOURCE_NOT_FOUND};
use crate::firewall;
use crate::ratelimit::Client;
use crate::routing::Routes;
use crate::security::{self, Principal};
use crate::traffic::{self, Exchange};

fn join(methods: &[Method], separator: &str) -> String {
    methods
        .iter()
        .map(Method::as_str)
        .collect::<Vec<_>>()
        .join(separator)
}

/// Spring MVC's answer when no handler took the request.
fn unmatched(state: &AppState, method: &Method, path: &str) -> Response {
    let Some(methods) = state.routes.allowed(path) else {
        return error::message(StatusCode::NOT_FOUND, RESOURCE_NOT_FOUND);
    };
    if method == Method::OPTIONS {
        // `HttpOptionsHandler`: the declared methods, HEAD with GET, and OPTIONS.
        let mut allow = methods.clone();
        if allow.contains(&Method::GET) && !allow.contains(&Method::HEAD) {
            let at = allow.iter().position(|m| m == Method::GET).unwrap_or(0) + 1;
            allow.insert(at, Method::HEAD);
        }
        if !allow.contains(&Method::OPTIONS) {
            allow.push(Method::OPTIONS);
        }
        let mut response = error::empty(StatusCode::OK);
        let headers = response.headers_mut();
        if let Ok(value) = HeaderValue::from_str(&join(&allow, ",")) {
            headers.insert(header::ALLOW, value);
        }
        headers.insert("accept-patch", HeaderValue::from_static(""));
        return response;
    }
    let effective = if method == Method::HEAD {
        &Method::GET
    } else {
        method
    };
    if methods.contains(effective) {
        tracing::error!("No handler for {method} {path} although a mapping declares it");
        return error::message(StatusCode::NOT_FOUND, RESOURCE_NOT_FOUND);
    }
    let mut response = error::message(
        StatusCode::METHOD_NOT_ALLOWED,
        &format!("Method {method} is not supported for this endpoint"),
    );
    if let Ok(value) = HeaderValue::from_str(&join(&methods, ",")) {
        response.headers_mut().insert(header::ALLOW, value);
    }
    response
}

async fn fallback(State(state): State<AppState>, request: Request) -> Response {
    let mut response = unmatched(&state, request.method(), request.uri().path());
    response.extensions_mut().insert(traffic::Unmatched);
    response
}

fn closes_connection(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        400 | 408 | 411 | 413 | 414 | 500 | 501 | 503
    )
}

/// The backend's filter chain in front of every handler (see the module documentation).
pub(crate) async fn pipeline(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = if let Some(rejected) = firewall::tomcat(request.method(), request.uri()) {
        rejected
    } else {
        correlated(state, request, next).await
    };
    if closes_connection(response.status()) {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

async fn correlated(state: AppState, request: Request, next: Next) -> Response {
    let (request_id, traceparent) = {
        let header_text = |name: &str| {
            request
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        (
            header_text(REQUEST_ID_HEADER),
            header_text(TRACEPARENT_HEADER),
        )
    };
    let name = format!("http {}", request.method().as_str().to_ascii_lowercase());
    let scope =
        correlation::for_request(request_id.as_deref(), traceparent.as_deref(), name.clone());
    let id = scope.ids.request_id.clone();
    let path = request.uri().path().to_owned();
    // Every request is buffered for the traffic record; the backend applies its capture policy.
    let (parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    let seen = (
        parts.method.clone(),
        parts.uri.query().map(str::to_owned),
        parts.headers.clone(),
        bytes.to_vec(),
    );
    // `ContentCachingRequestWrapper` keeps only the bytes something read: without Logbook
    // buffering, a request refused before its handler read the body is recorded with none.
    let read = (!state.config.logging.logbook_buffers_bodies())
        .then(|| std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let body = match &read {
        Some(flag) => axum::body::Body::new(ReadMarker {
            inner: http_body_util::Full::new(bytes),
            read: std::sync::Arc::clone(flag),
        }),
        None => axum::body::Body::from(bytes),
    };
    let request = Request::from_parts(parts, body);
    let started = std::time::Instant::now();
    let backend = state.backend.clone();
    let mut response = correlation::run(scope.clone(), secured(state, request, next)).await;
    if let Some(route) = response.extensions().get::<crate::metrics::RouteTemplate>() {
        correlation::rename_span(&scope, format!("{name} {}", route.0));
    }
    correlation::end_span(
        &scope,
        response
            .status()
            .is_server_error()
            .then_some(response.status().as_str()),
    );
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    let (method, query, request_headers, request_body) = seen;
    let Some(handled) = response.extensions().get::<traffic::Handled>().cloned() else {
        return response;
    };
    let accept = request_headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok());
    let with_body = traffic::captures_response_body(&path, accept);
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let sent_error = response.extensions().get::<traffic::SentError>().is_some();
    let body_unread = response.extensions().get::<traffic::BodyUnread>().is_some();
    let (parts, body) = response.into_parts();
    let (body, response_body) = if sent_error {
        (body, Some(Vec::new()))
    } else if with_body {
        let bytes = axum::body::to_bytes(body, usize::MAX)
            .await
            .unwrap_or_default();
        (axum::body::Body::from(bytes.clone()), Some(bytes.to_vec()))
    } else {
        (body, None)
    };
    let exchange = Exchange {
        method,
        raw_path: path,
        query,
        request_headers,
        request_body: match read {
            Some(flag) if body_unread || !flag.load(std::sync::atomic::Ordering::Relaxed) => {
                Vec::new()
            }
            _ => request_body,
        },
        status: parts.status.as_u16(),
        response_headers: {
            let mut headers = parts.headers.clone();
            if sent_error {
                headers.remove(header::CONTENT_TYPE);
            }
            headers
        },
        response_body,
        duration_ms,
        owner: handled.owner,
    };
    let record = exchange.record();
    if let Err(error) =
        correlation::run(scope, async { backend.record_traffic(&record).await }).await
    {
        tracing::warn!("Traffic record not stored: {}", error.0);
    }
    Response::from_parts(parts, body)
}

pin_project_lite::pin_project! {
    /// A buffered request body that notes whether anything polled it.
    struct ReadMarker {
        #[pin]
        inner: http_body_util::Full<axum::body::Bytes>,
        read: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
}

impl http_body::Body for ReadMarker {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        this.read.store(true, std::sync::atomic::Ordering::Relaxed);
        this.inner.poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

async fn secured(state: AppState, request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    if let Some(rejected) = firewall::trace(&method, &path) {
        return rejected;
    }
    if let Some(rejected) = firewall::strict(&method, &path) {
        return rejected;
    }
    let mut response = match security::cors(&state.config, &method, &path, request.headers()) {
        security::Cors::Respond(response) => response,
        security::Cors::Continue(cors_headers) => {
            let mut response = authenticated(&state, request, next, &method, &path).await;
            for (name, value) in cors_headers {
                response.headers_mut().insert(name, value);
            }
            response
        }
    };
    security::add_headers(&mut response, &path);
    response
}

/// From `JwtTokenFilter` to the handler.
async fn authenticated(
    state: &AppState,
    mut request: Request,
    next: Next,
    method: &Method,
    path: &str,
) -> Response {
    let principal = match security::authenticate(&state.backend, request.headers()).await {
        Err(failure) => return failure.response(),
        Ok(principal) => principal,
    };
    if let Some(denied) = security::authorize(&state.routes, method, path, &principal) {
        return denied;
    }
    if request
        .uri()
        .query()
        .is_some_and(|query| !firewall::query_decodes(query))
    {
        tracing::error!("Unexpected error while processing {method} {path}");
        return error::filter_error(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let client = Client::from_request(
        request.headers(),
        peer,
        state.config.trusts_forwarded_headers(),
    );
    let owner = principal.user().map(|user| user.username.clone());
    request.extensions_mut().insert::<Principal>(principal);
    request.extensions_mut().insert::<Client>(client);
    let html = error::prefers_html(request.headers());
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let response = next.run(request).await;
    let unmatched = response.extensions().get::<traffic::Unmatched>().is_some();
    let template = response
        .extensions()
        .get::<crate::metrics::RouteTemplate>()
        .cloned();
    // Spring Boot's error page is written by the error dispatch, after the traffic filter took
    // its copy (`sendError`): the capture sees the status without a body or content type.
    let sent_error = matches!(
        response.extensions().get::<Pending>(),
        Some(Pending(ApiError::BootError(_)))
    );
    let body_unread = match response.extensions().get::<Pending>() {
        // Spring reads the body of an unsupported but valid media type (and of none) before
        // it refuses; a content type that does not parse is refused unread.
        Some(Pending(ApiError::Custom(status, _))) => {
            *status == StatusCode::UNSUPPORTED_MEDIA_TYPE
                && content_type
                    .as_deref()
                    .is_some_and(|value| !crate::body::parses_as_media_type(value))
        }
        Some(Pending(ApiError::Argument(message))) => crate::params::is_conversion_error(message),
        _ => false,
    };
    let mut response = match response.extensions().get::<Pending>() {
        // `BasicErrorController.errorHtml` answers browsers with the Whitelabel page.
        Some(Pending(ApiError::BootError(status))) if html => error::whitelabel(*status),
        Some(Pending(failure)) => failure.render(path),
        None => response,
    };
    if let Some(template) = template {
        response.extensions_mut().insert(template);
    }
    if sent_error {
        response.extensions_mut().insert(traffic::SentError);
    }
    if body_unread {
        response.extensions_mut().insert(traffic::BodyUnread);
    }
    if !unmatched {
        response.extensions_mut().insert(traffic::Handled { owner });
    }
    response
}

/// Every declaration of the service: the Ollama handlers and the backend's catch-all rule.
#[must_use]
pub(crate) fn routes() -> Routes {
    let mut routes = Routes::new();
    crate::ollama::routes(&mut routes);
    routes
}

/// The whole application behind [`pipeline`].
pub fn router(state: &AppState) -> Router {
    let (routes, table) = routes().build();
    let state = state.with_routes(table);
    let inner = routes
        .fallback(fallback)
        .method_not_allowed_fallback(fallback)
        .layer(catch_panics())
        .with_state(state.clone());
    // The pipeline wraps the whole router rather than each route: a route's method router adds
    // its own `Allow` header to whatever its fallback answers, including firewall rejections.
    Router::new()
        .fallback_service(inner)
        .layer(middleware::from_fn_with_state(state, pipeline))
}

/// A panicking handler ends like an unhandled `RuntimeException` in the backend: the filter's
/// catch-all 500 text block, inside the pipeline.
#[must_use]
pub(crate) fn catch_panics()
-> tower_http::catch_panic::CatchPanicLayer<fn(Box<dyn std::any::Any + Send + 'static>) -> Response>
{
    fn respond(_panic: Box<dyn std::any::Any + Send + 'static>) -> Response {
        error::filter_error(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR)
    }
    tower_http::catch_panic::CatchPanicLayer::custom(
        respond as fn(Box<dyn std::any::Any + Send + 'static>) -> Response,
    )
}

/// `GET /actuator/health`: `{"status":"UP"}` once the service listens (not behind the gateway).
async fn health() -> Response {
    let mut response = Response::new(axum::body::Body::from("{\"status\":\"UP\"}"));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.spring-boot.actuator.v3+json"),
    );
    response
}

/// The served application: the health probe beside the [`router`].
pub fn app(state: &AppState) -> Router {
    Router::new()
        .route("/actuator/health", axum::routing::get(health))
        .fallback_service(router(state))
}
