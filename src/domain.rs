//! The domain outcomes of the service's rules, independent of HTTP (backend-rs `domain.rs`,
//! reduced to what the Ollama API can end with).

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum DomainError {
    /// `RateLimitExceededException`: 429 with the policy's message.
    #[error("{0}")]
    RateLimited(String),
}
