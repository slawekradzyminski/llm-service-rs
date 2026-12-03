//! `llm-service-rs`: the Awesome Testing shop's Ollama API (`/api/v1/ollama/*`), split out of
//! backend-rs with the same observable behaviour. The gateway routes the four Ollama paths here;
//! the backend keeps the users, their system prompts, the catalog and the traffic log, and this
//! service reaches them through the backend's internal API ([`backend`]).

pub(crate) mod backend;
pub(crate) mod body;
pub mod bugs;
pub mod config;
pub(crate) mod correlation;
pub(crate) mod domain;
pub(crate) mod error;
pub(crate) mod firewall;
pub(crate) mod json;
pub mod logging;
pub(crate) mod metrics;
pub(crate) mod ollama;
pub(crate) mod params;
pub(crate) mod ratelimit;
pub mod routes;
pub(crate) mod routing;
pub(crate) mod security;
pub mod telemetry;
pub(crate) mod traffic;
pub(crate) mod validation;

use std::ops::Deref;
use std::sync::Arc;

use crate::backend::Backend;
use crate::config::Config;
use crate::ratelimit::RateLimiter;
use crate::routing::RouteTable;

/// Everything the handlers share.
pub struct Inner {
    pub config: Config,
    pub(crate) routes: RouteTable,
    pub(crate) rate_limiter: Arc<RateLimiter>,
    pub(crate) backend: Backend,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    #[must_use]
    pub fn new(config: Config) -> Self {
        AppState(Arc::new(Inner {
            rate_limiter: Arc::new(RateLimiter::new(config.rate_limit.clone())),
            backend: Backend::new(&config.backend),
            routes: RouteTable::default(),
            config,
        }))
    }

    /// The same state with the router's mapping table.
    #[must_use]
    pub(crate) fn with_routes(&self, routes: RouteTable) -> Self {
        AppState(Arc::new(Inner {
            config: self.config.clone(),
            routes,
            rate_limiter: Arc::clone(&self.rate_limiter),
            backend: self.backend.clone(),
        }))
    }
}
