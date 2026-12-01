//! Correlation ids (`X-Request-Id`, W3C `traceparent`) and, with tracing on, the
//! OpenTelemetry span of the current unit of work.
//!
//! The ids live in a task-local [`Scope`], the Rust counterpart of the Java backend's MDC
//! (`CorrelationIds`, `CorrelationFilter`): the log formatter reads it, outbound calls copy it
//! into headers, and the outboxes store it with their rows. With tracing off every id is
//! generated or taken over from the caller as `CorrelationIds` does; with tracing on the trace
//! and span ids are those of the current span (`ServerSpanCorrelationFilter`).

use std::future::Future;
use std::sync::OnceLock;

use opentelemetry::trace::{
    SpanContext, SpanId, SpanKind, Status, TraceContextExt, TraceFlags, TraceId, TraceState,
    Tracer as _,
};
use opentelemetry::{Context, KeyValue};
use rand::RngExt;

pub(crate) const REQUEST_ID_HEADER: &str = "x-request-id";
pub(crate) const TRACEPARENT_HEADER: &str = "traceparent";

const ZERO_TRACE_ID: &str = "00000000000000000000000000000000";
const ZERO_SPAN_ID: &str = "0000000000000000";

/// The ids of one unit of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ids {
    pub request_id: String,
    pub trace_id: String,
    pub span_id: String,
    pub sampled: bool,
}

/// What a task runs under: its ids and, with tracing on, its OpenTelemetry context.
#[derive(Clone)]
pub(crate) struct Scope {
    pub ids: Ids,
    pub otel: Option<Context>,
}

tokio::task_local! {
    static CURRENT: Scope;
}

static TRACING: OnceLock<bool> = OnceLock::new();

/// Switches span recording on for the process (called once at start-up).
pub(crate) fn set_tracing_enabled(enabled: bool) {
    let _ = TRACING.set(enabled);
}

fn tracing_enabled() -> bool {
    TRACING.get().copied().unwrap_or(false)
}

fn tracer() -> opentelemetry::global::BoxedTracer {
    opentelemetry::global::tracer("backend")
}

impl Ids {
    /// Fresh ids for work without a caller.
    #[must_use]
    pub(crate) fn generate() -> Self {
        Ids {
            request_id: new_request_id(),
            trace_id: new_trace_id(),
            span_id: new_span_id(),
            sampled: true,
        }
    }

    /// Ids of an incoming request or a stored hand-off: a valid request id and the trace id of
    /// a valid `traceparent` are kept, everything else is generated; the span id is new.
    #[must_use]
    pub(crate) fn from_headers(request_id: Option<&str>, traceparent: Option<&str>) -> Self {
        Ids {
            request_id: valid_request_id(request_id).unwrap_or_else(new_request_id),
            trace_id: Traceparent::parse(traceparent).map_or_else(new_trace_id, |t| t.trace_id),
            span_id: new_span_id(),
            sampled: true,
        }
    }

    /// The `traceparent` of this hop, as stored with a hand-off.
    #[must_use]
    pub(crate) fn traceparent(&self) -> String {
        format!(
            "00-{}-{}-{}",
            self.trace_id,
            self.span_id,
            if self.sampled { "01" } else { "00" }
        )
    }

    /// A `traceparent` for an outbound call: same trace id, new parent id, sampled.
    #[must_use]
    pub(crate) fn child_traceparent(&self) -> String {
        format!("00-{}-{}-01", self.trace_id, new_span_id())
    }
}

/// The parts of a valid W3C `traceparent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Traceparent {
    pub trace_id: String,
    pub span_id: String,
    pub sampled: bool,
}

impl Traceparent {
    /// Version `00` with non-zero 32-hex trace and 16-hex parent ids; anything else is `None`.
    #[must_use]
    pub(crate) fn parse(value: Option<&str>) -> Option<Self> {
        let value = value?;
        let parts: Vec<&str> = value.split('-').collect();
        if parts.len() != 4 || parts[0] != "00" || parts[3].len() != 2 || !lower_hex(parts[3]) {
            return None;
        }
        let trace_id = valid_trace_id(Some(parts[1]))?;
        let span_id = valid_span_id(Some(parts[2]))?;
        let flags = u8::from_str_radix(parts[3], 16).ok()?;
        Some(Traceparent {
            trace_id,
            span_id,
            sampled: flags & 1 == 1,
        })
    }
}

fn lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[must_use]
pub(crate) fn valid_request_id(value: Option<&str>) -> Option<String> {
    let value = value?;
    let ok = (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then(|| value.to_owned())
}

#[must_use]
pub(crate) fn valid_trace_id(value: Option<&str>) -> Option<String> {
    let value = value?;
    (value.len() == 32 && lower_hex(value) && value != ZERO_TRACE_ID).then(|| value.to_owned())
}

#[must_use]
pub(crate) fn valid_span_id(value: Option<&str>) -> Option<String> {
    let value = value?;
    (value.len() == 16 && lower_hex(value) && value != ZERO_SPAN_ID).then(|| value.to_owned())
}

#[must_use]
pub(crate) fn new_request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[must_use]
pub(crate) fn new_trace_id() -> String {
    loop {
        let value: u128 = rand::rng().random();
        if value != 0 {
            return format!("{value:032x}");
        }
    }
}

#[must_use]
pub(crate) fn new_span_id() -> String {
    loop {
        let value: u64 = rand::rng().random();
        if value != 0 {
            return format!("{value:016x}");
        }
    }
}

/// The scope of the current task, if a request, job or event set one.
#[must_use]
pub(crate) fn current() -> Option<Scope> {
    CURRENT.try_with(Clone::clone).ok()
}

/// The ids of the current task, if any.
#[must_use]
pub(crate) fn current_ids() -> Option<Ids> {
    CURRENT.try_with(|scope| scope.ids.clone()).ok()
}

/// Runs `work` under `scope`.
pub(crate) async fn run<F: Future>(scope: Scope, work: F) -> F::Output {
    CURRENT.scope(scope, work).await
}

fn ids_of(request_id: Option<&str>, span: &SpanContext) -> Ids {
    Ids {
        request_id: valid_request_id(request_id).unwrap_or_else(new_request_id),
        trace_id: span.trace_id().to_string(),
        span_id: span.span_id().to_string(),
        sampled: span.is_sampled(),
    }
}

fn remote_parent(trace_id: &str, span_id: &str, sampled: bool) -> Option<Context> {
    let trace_id = TraceId::from_hex(trace_id).ok()?;
    let span_id = SpanId::from_hex(span_id).ok()?;
    let flags = if sampled {
        TraceFlags::SAMPLED
    } else {
        TraceFlags::default()
    };
    let context = SpanContext::new(trace_id, span_id, flags, true, TraceState::default());
    Some(Context::new().with_remote_span_context(context))
}

fn start_span(
    name: String,
    kind: SpanKind,
    parent: &Context,
    attributes: Vec<KeyValue>,
    request_id: Option<&str>,
) -> Scope {
    let span = tracer()
        .span_builder(name)
        .with_kind(kind)
        .with_attributes(attributes)
        .start_with_context(&tracer(), parent);
    let context = parent.with_span(span);
    let ids = ids_of(request_id, &context.span().span_context().clone());
    Scope {
        ids,
        otel: Some(context),
    }
}

/// Renames the span of `scope` (if any): a server span gets its route template once routing
/// has matched, as Spring's `http post /api/v1/orders`.
pub(crate) fn rename_span(scope: &Scope, name: String) {
    if let Some(context) = &scope.otel {
        context.span().update_name(name);
    }
}

/// Ends the span of `scope` (if any), as an error when `error` is set.
pub(crate) fn end_span(scope: &Scope, error: Option<&str>) {
    if let Some(context) = &scope.otel {
        let span = context.span();
        if let Some(error) = error {
            span.set_status(Status::error(error.to_owned()));
        }
        span.end();
    }
}

/// The scope of an incoming request; with tracing on a `SERVER` span parented by a valid
/// incoming `traceparent`.
#[must_use]
pub(crate) fn for_request(
    request_id: Option<&str>,
    traceparent: Option<&str>,
    name: String,
) -> Scope {
    if !tracing_enabled() {
        return Scope {
            ids: Ids::from_headers(request_id, traceparent),
            otel: None,
        };
    }
    let parent = Traceparent::parse(traceparent)
        .and_then(|t| remote_parent(&t.trace_id, &t.span_id, t.sampled))
        .unwrap_or_default();
    start_span(name, SpanKind::Server, &parent, Vec::new(), request_id)
}

/// The headers of an outbound backend call and, with tracing on, its `CLIENT` span (ended by
/// the caller with [`end_span`]).
#[must_use]
pub(crate) fn outbound(method: &str) -> (String, String, Option<Scope>) {
    let scope = current().unwrap_or_else(|| Scope {
        ids: Ids::generate(),
        otel: None,
    });
    match (&scope.otel, tracing_enabled()) {
        (Some(parent), true) => {
            let child = start_span(
                format!("http {}", method.to_lowercase()),
                SpanKind::Client,
                parent,
                Vec::new(),
                Some(&scope.ids.request_id),
            );
            let traceparent = child.ids.traceparent();
            (scope.ids.request_id.clone(), traceparent, Some(child))
        }
        _ => (
            scope.ids.request_id.clone(),
            scope.ids.child_traceparent(),
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_request_ids_are_kept_and_invalid_ones_replaced() {
        for valid in ["abc", "smoke-req.1", "A_b-9", &"x".repeat(128)] {
            assert_eq!(Ids::from_headers(Some(valid), None).request_id, valid);
        }
        for invalid in ["", "not valid!", "ä", &"x".repeat(129)] {
            let generated = Ids::from_headers(Some(invalid), None).request_id;
            assert_ne!(generated, invalid);
            assert!(uuid::Uuid::parse_str(&generated).is_ok());
        }
    }

    #[test]
    fn the_trace_id_of_a_valid_traceparent_is_kept_with_a_new_span() {
        let ids = Ids::from_headers(
            None,
            Some("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"),
        );
        assert_eq!(ids.trace_id, "0af7651916cd43dd8448eb211c80319c");
        assert_ne!(ids.span_id, "b7ad6b7169203331");
    }

    #[test]
    fn invalid_traceparents_get_a_new_trace() {
        for invalid in [
            "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            "00-00000000000000000000000000000000-b7ad6b7169203331-01",
            "00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
            "00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331",
            "garbage",
        ] {
            assert!(Traceparent::parse(Some(invalid)).is_none(), "{invalid}");
            assert_ne!(
                Ids::from_headers(None, Some(invalid)).trace_id,
                "0af7651916cd43dd8448eb211c80319c"
            );
        }
    }

    #[test]
    fn traceparents_carry_the_sampled_flag_and_children_get_a_new_parent() {
        let parsed = Traceparent::parse(Some(
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00",
        ))
        .unwrap();
        assert!(!parsed.sampled);
        let ids = Ids::generate();
        let child = ids.child_traceparent();
        assert!(child.starts_with(&format!("00-{}-", ids.trace_id)));
        assert!(!child.contains(&ids.span_id));
        assert!(child.ends_with("-01"));
        assert_eq!(
            ids.traceparent(),
            format!("00-{}-{}-01", ids.trace_id, ids.span_id)
        );
    }

    #[test]
    fn generated_ids_are_well_formed() {
        for _ in 0..100 {
            assert!(valid_trace_id(Some(&new_trace_id())).is_some());
            assert!(valid_span_id(Some(&new_span_id())).is_some());
        }
    }

    const TRACE: &str = "0af7651916cd43dd8448eb211c80319c";
    const SPAN: &str = "b7ad6b7169203331";

    #[test]
    fn traceparent_parsing_checks_every_part() {
        let parsed = Traceparent::parse(Some(&format!("00-{TRACE}-{SPAN}-01"))).unwrap();
        assert_eq!(parsed.trace_id, TRACE);
        assert_eq!(parsed.span_id, SPAN);
        assert!(parsed.sampled);
        // Only the low bit of the flags is the sampled flag.
        assert!(
            Traceparent::parse(Some(&format!("00-{TRACE}-{SPAN}-03")))
                .unwrap()
                .sampled
        );
        assert!(
            !Traceparent::parse(Some(&format!("00-{TRACE}-{SPAN}-02")))
                .unwrap()
                .sampled
        );
        for invalid in [
            format!("00-{TRACE}-{SPAN}-1"),
            format!("00-{TRACE}-{SPAN}-0g"),
            format!("00-{TRACE}-{SPAN}-0A"),
            format!("00-{TRACE}-{SPAN}-01-extra"),
            format!("00-{TRACE}x-{SPAN}-01"),
            format!("00-{TRACE}-{SPAN}0-01"),
            format!("0-{TRACE}-{SPAN}-01"),
            format!("ff-{TRACE}-{SPAN}-01"),
            String::new(),
            "---".to_owned(),
        ] {
            assert!(Traceparent::parse(Some(&invalid)).is_none(), "{invalid}");
        }
        assert!(Traceparent::parse(None).is_none());
    }

    #[test]
    fn id_validators_check_length_and_alphabet() {
        assert_eq!(valid_request_id(None), None);
        assert_eq!(
            valid_request_id(Some("a.b_c-D9")).as_deref(),
            Some("a.b_c-D9")
        );
        for invalid in ["a b", "a/b", "a\nb", "ą", "a:b"] {
            assert_eq!(valid_request_id(Some(invalid)), None, "{invalid}");
        }
        assert_eq!(valid_trace_id(Some(TRACE)).as_deref(), Some(TRACE));
        assert_eq!(valid_trace_id(Some(&TRACE[1..])), None);
        assert_eq!(valid_trace_id(Some(&TRACE.to_uppercase())), None);
        assert_eq!(valid_trace_id(Some(ZERO_TRACE_ID)), None);
        assert_eq!(valid_trace_id(None), None);
        assert_eq!(valid_span_id(Some(SPAN)).as_deref(), Some(SPAN));
        assert_eq!(valid_span_id(Some(ZERO_SPAN_ID)), None);
        assert_eq!(valid_span_id(Some("b7ad6b716920333z")), None);
        assert_eq!(valid_span_id(Some(TRACE)), None);
    }

    #[test]
    fn missing_headers_generate_every_id() {
        let ids = Ids::from_headers(None, None);
        assert!(uuid::Uuid::parse_str(&ids.request_id).is_ok());
        assert!(valid_trace_id(Some(&ids.trace_id)).is_some());
        assert!(valid_span_id(Some(&ids.span_id)).is_some());
        assert!(ids.sampled);
        // An unsampled caller still yields sampled ids (the flag is not taken over).
        let ids = Ids::from_headers(None, Some(&format!("00-{TRACE}-{SPAN}-00")));
        assert_eq!(ids.trace_id, TRACE);
        assert!(ids.sampled);
    }

    #[test]
    fn an_unsampled_hop_writes_flags_zero() {
        let ids = Ids {
            request_id: "r".into(),
            trace_id: TRACE.into(),
            span_id: SPAN.into(),
            sampled: false,
        };
        assert_eq!(ids.traceparent(), format!("00-{TRACE}-{SPAN}-00"));
        let child = Traceparent::parse(Some(&ids.child_traceparent())).unwrap();
        assert_eq!(child.trace_id, TRACE);
        assert!(child.sampled);
    }
}
