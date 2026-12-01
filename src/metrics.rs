//! What the copied backend modules record about requests. The service has no metrics endpoint
//! (production runs no metrics stack); these are the hooks those modules call.

/// The route template a handler answered for (set by [`crate::routing`]).
#[derive(Debug, Clone)]
pub(crate) struct RouteTemplate(pub std::sync::Arc<str>);

/// A counter increment (rate-limit decisions); logged at trace level.
pub(crate) fn increment(name: &'static str, labels: &[(&'static str, &str)]) {
    tracing::trace!("{name} {labels:?}");
}
