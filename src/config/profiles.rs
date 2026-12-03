//! The backend's profile defaults (backend-rs `config/profiles.rs`) for the settings this service
//! reads, keyed by the environment variable that overrides each one. The same
//! `SPRING_PROFILES_ACTIVE` gives the same values in both services.

pub type Layer = &'static [(&'static str, &'static str)];

/// `application.yml`.
pub const BASE: Layer = &[
    ("LOGGING_FILE_NAME", "logs/application.log"),
    (
        "LOGGING_PATTERN_CONSOLE",
        "%d{yyyy-MM-dd HH:mm:ss} [%thread] %-5level [%X{traceId:-},%X{requestId:-}] %logger{36} - %msg%n",
    ),
    (
        "LOGGING_PATTERN_FILE",
        "%d{yyyy-MM-dd HH:mm:ss} [%thread] %-5level [%X{traceId:-},%X{requestId:-}] %logger{36} - %msg%n",
    ),
    ("LOGGING_LEVEL_ROOT", "INFO"),
    ("LOGGING_LEVEL_COM_AWESOME_TESTING", "DEBUG"),
    ("SECURITY_RATE_LIMIT_ENABLED", "false"),
    ("SECURITY_RATE_LIMIT_TRUST_FORWARDED_HEADERS", "false"),
    ("SECURITY_RATE_LIMIT_CACHE_MAXIMUM_SIZE", "10000"),
    ("SECURITY_RATE_LIMIT_CACHE_EXPIRE_AFTER_ACCESS", "1h"),
    ("SECURITY_RATE_LIMIT_OLLAMA_USER_CAPACITY", "20"),
    ("SECURITY_RATE_LIMIT_OLLAMA_USER_WINDOW", "5m"),
    ("SECURITY_RATE_LIMIT_OLLAMA_IP_CAPACITY", "20"),
    ("SECURITY_RATE_LIMIT_OLLAMA_IP_WINDOW", "5m"),
    ("TRACING_ENABLED", "false"),
    (
        "APP_CORS_ALLOWED_ORIGIN_PATTERNS",
        "http://localhost:8081,http://127.0.0.1:8081,http://host.docker.internal:8081",
    ),
    ("OLLAMA_BASE_URL", "http://localhost:11434"),
    ("TRACING_SAMPLING_PROBABILITY", "1.0"),
    ("TRACING_OTLP_ENDPOINT", "http://jaeger:4318/v1/traces"),
    ("APP_BUG_MODE", "false"),
];

const LOCAL: Layer = &[
    ("LOGGING_LEVEL_ROOT", "INFO"),
    ("LOGGING_LEVEL_ORG_ZALANDO_LOGBOOK", "TRACE"),
    (
        "LOGGING_PATTERN_CONSOLE",
        "%d{HH:mm:ss.SSS} [%thread] %-5level [%X{traceId:-},%X{requestId:-}] %logger{36} - %msg%n",
    ),
    ("OLLAMA_BASE_URL", "http://localhost:11434"),
];

const DOCKER: Layer = &[
    ("LOGGING_LEVEL_ROOT", "INFO"),
    ("LOGGING_LEVEL_ORG_ZALANDO_LOGBOOK", "TRACE"),
    (
        "LOGGING_PATTERN_CONSOLE",
        "%d{HH:mm:ss.SSS} [%thread] %-5level [%X{traceId:-},%X{requestId:-}] %logger{36} - %msg%n",
    ),
    ("OLLAMA_BASE_URL", "http://ollama:11434"),
];

const SERVER: Layer = &[("LOGGING_LEVEL_ORG_ZALANDO_LOGBOOK", "INFO")];

const AITESTERS: Layer = &[
    ("LOGGING_LEVEL_ROOT", "INFO"),
    ("LOGGING_LEVEL_ORG_ZALANDO_LOGBOOK", "INFO"),
    ("OLLAMA_BASE_URL", "http://ollama-mock:11434"),
];

/// The packaged file of a profile, if there is one (`graphql` has none).
#[must_use]
pub fn layer(profile: &str) -> Option<Layer> {
    match profile {
        "local" => Some(LOCAL),
        "docker" => Some(DOCKER),
        "server" => Some(SERVER),
        "aitesters" => Some(AITESTERS),
        _ => None,
    }
}
