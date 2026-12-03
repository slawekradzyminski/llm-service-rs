//! The service's configuration: the backend-rs settings the Ollama API depends on, bound from
//! the same environment variables, Spring profiles and defaults as backend-rs, so the same
//! Compose environment gives both services the same behaviour. Plus the settings of its own:
//! `SERVER_PORT` (4007), `BACKEND_BASE_URL`, `LLM_SERVICE_TOKEN`, `APP_BUG_MODE` and
//! `APP_DEPLOYMENT`.

pub mod profiles;
pub mod properties;

use std::collections::HashMap;
use std::time::Duration;

pub use properties::{ConfigError, Properties, parse_bool, parse_duration, parse_size};

use properties::Result;

/// The port when `SERVER_PORT` is not set.
pub const DEFAULT_PORT: u16 = 4007;

/// A secret setting: used like a `String`, printed as `***` by `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() { "\"\"" } else { "***" })
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Secret(value)
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub port: u16,
    /// `none`, `framework` or `native` (the last two honour `X-Forwarded-*`).
    pub forward_headers_strategy: String,
}

#[derive(Debug, Clone)]
pub struct LoggingConfig {
    pub file_name: String,
    pub console_pattern: String,
    pub file_pattern: String,
    /// `logging.structured.format.console` (`ecs` in production).
    pub structured_console: Option<String>,
    pub root_level: String,
    pub app_level: String,
    /// `logging.level.org.zalando.logbook`: at `TRACE` the backend buffers every request body
    /// before the handler runs, so the traffic log has bodies no handler read.
    pub logbook_level: String,
}

impl LoggingConfig {
    #[must_use]
    pub fn logbook_buffers_bodies(&self) -> bool {
        matches!(
            self.logbook_level.to_ascii_uppercase().as_str(),
            "TRACE" | "ALL"
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    pub capacity: i64,
    pub window: Duration,
}

impl RateLimitPolicy {
    /// `Policy.isActive`: a positive capacity and a positive window.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.capacity > 0 && !self.window.is_zero()
    }
}

/// The rate-limit policies this service enforces (the backend's Ollama ones).
pub const RATE_LIMIT_POLICIES: [&str; 2] = ["ollama-user", "ollama-ip"];

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub trust_forwarded_headers: bool,
    pub cache_maximum_size: u64,
    pub cache_expire_after_access: Duration,
    pub policies: HashMap<&'static str, RateLimitPolicy>,
}

impl RateLimitConfig {
    /// The policy of `name` (one of [`RATE_LIMIT_POLICIES`]).
    #[must_use]
    pub fn policy(&self, name: &str) -> RateLimitPolicy {
        self.policies[name]
    }
}

#[derive(Debug, Clone)]
pub struct TracingConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub probability: f64,
}

#[derive(Debug, Clone)]
pub struct OllamaConfig {
    pub base_url: String,
    pub max_tool_call_iterations: i32,
}

/// The backend's internal API.
#[derive(Debug, Clone)]
pub struct BackendConfig {
    pub base_url: String,
    /// `X-Service-Token` of this service (`LLM_SERVICE_TOKEN`).
    pub service_token: Secret,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
}

/// The profiles of the shared deployments (production and the ai-testers course).
pub const SHARED_PROFILES: [&str; 2] = ["server", "aitesters"];

/// The start-up refusal of bug mode in production.
pub const BUG_MODE_IN_PRODUCTION: &str =
    "APP_BUG_MODE must be off in production: it plants defects for training";

/// The whole configuration of one start.
#[derive(Debug, Clone)]
pub struct Config {
    pub profiles: Vec<String>,
    pub server: ServerConfig,
    pub logging: LoggingConfig,
    pub rate_limit: RateLimitConfig,
    pub tracing: TracingConfig,
    pub cors_allowed_origin_patterns: Vec<String>,
    pub ollama: OllamaConfig,
    pub backend: BackendConfig,
    /// `APP_BUG_MODE`: the planted training defects ([`crate::bugs`]).
    pub bug_mode: bool,
}

/// The environment variable part of a rate-limit policy name (`ollama-ip` → `OLLAMA_IP`).
fn policy_env(name: &str) -> String {
    name.replace('-', "_").to_ascii_uppercase()
}

impl Config {
    /// Reads the configuration from the process environment.
    pub fn from_env() -> std::result::Result<Self, ConfigError> {
        Self::from_vars(std::env::vars().collect())
    }

    /// Reads the configuration from a snapshot of environment variables.
    pub fn from_vars(vars: HashMap<String, String>) -> std::result::Result<Self, ConfigError> {
        let props = Properties::new(vars);
        Self::from_properties(&props)
    }

    fn from_properties(p: &Properties) -> Result<Self> {
        let mut policies = HashMap::new();
        for name in RATE_LIMIT_POLICIES {
            policies.insert(
                name,
                RateLimitPolicy {
                    capacity: p.int(
                        &format!("SECURITY_RATE_LIMIT_{}_CAPACITY", policy_env(name)),
                        20,
                    )?,
                    window: p.duration(
                        &format!("SECURITY_RATE_LIMIT_{}_WINDOW", policy_env(name)),
                        "5m",
                    )?,
                },
            );
        }
        let bug_mode = p.boolean("APP_BUG_MODE", false)?;
        if bug_mode {
            let production = p
                .string("APP_DEPLOYMENT", "")?
                .trim()
                .eq_ignore_ascii_case("production");
            if production || SHARED_PROFILES.into_iter().any(|name| p.has_profile(name)) {
                return Err(ConfigError(BUG_MODE_IN_PRODUCTION.into()));
            }
        }
        let service_token = p.string("LLM_SERVICE_TOKEN", "")?;
        if service_token.trim().is_empty() {
            return Err(ConfigError(
                "LLM_SERVICE_TOKEN must be set: the backend's internal API refuses calls without it"
                    .into(),
            ));
        }
        Ok(Config {
            profiles: p.profiles().to_vec(),
            server: ServerConfig {
                port: p.int("SERVER_PORT", DEFAULT_PORT)?,
                forward_headers_strategy: p
                    .string("SERVER_FORWARD_HEADERS_STRATEGY", "none")?
                    .trim()
                    .to_ascii_lowercase(),
            },
            logging: LoggingConfig {
                file_name: p.string("LOGGING_FILE_NAME", "logs/application.log")?,
                console_pattern: p.string("LOGGING_PATTERN_CONSOLE", "")?,
                file_pattern: p.string("LOGGING_PATTERN_FILE", "")?,
                structured_console: p
                    .optional("LOGGING_STRUCTURED_FORMAT_CONSOLE")?
                    .map(|format| format.trim().to_ascii_lowercase())
                    .filter(|format| !format.is_empty()),
                root_level: p.string("LOGGING_LEVEL_ROOT", "INFO")?,
                app_level: p.string("LOGGING_LEVEL_COM_AWESOME_TESTING", "DEBUG")?,
                logbook_level: p.string("LOGGING_LEVEL_ORG_ZALANDO_LOGBOOK", "INFO")?,
            },
            rate_limit: RateLimitConfig {
                enabled: p.boolean("SECURITY_RATE_LIMIT_ENABLED", false)?,
                trust_forwarded_headers: p
                    .boolean("SECURITY_RATE_LIMIT_TRUST_FORWARDED_HEADERS", false)?,
                cache_maximum_size: p.int("SECURITY_RATE_LIMIT_CACHE_MAXIMUM_SIZE", 10_000u64)?,
                cache_expire_after_access: p
                    .duration("SECURITY_RATE_LIMIT_CACHE_EXPIRE_AFTER_ACCESS", "1h")?,
                policies,
            },
            tracing: TracingConfig {
                enabled: p.boolean("TRACING_ENABLED", false)?,
                endpoint: p.string("TRACING_OTLP_ENDPOINT", "http://jaeger:4318/v1/traces")?,
                probability: p.float("TRACING_SAMPLING_PROBABILITY", 0.1)?,
            },
            cors_allowed_origin_patterns: p.list(
                "APP_CORS_ALLOWED_ORIGIN_PATTERNS",
                "http://localhost:8081,http://127.0.0.1:8081,http://host.docker.internal:8081",
            )?,
            ollama: OllamaConfig {
                base_url: p.string("OLLAMA_BASE_URL", "")?,
                max_tool_call_iterations: p.int("OLLAMA_MAX_TOOL_CALL_ITERATIONS", 8)?,
            },
            backend: BackendConfig {
                base_url: p.string("BACKEND_BASE_URL", "http://backend:4001")?,
                service_token: service_token.into(),
                connect_timeout: p.duration("BACKEND_CONNECT_TIMEOUT", "PT2S")?,
                read_timeout: p.duration("BACKEND_READ_TIMEOUT", "PT10S")?,
            },
            bug_mode,
        })
    }

    /// [`Config::from_vars`] with a service token, for tests.
    #[cfg(test)]
    pub(crate) fn for_test(mut vars: HashMap<String, String>) -> Self {
        vars.entry("LLM_SERVICE_TOKEN".into())
            .or_insert_with(|| "test-token".into());
        Self::from_vars(vars).expect("a test configuration")
    }

    /// Whether `profile` is active.
    #[must_use]
    pub fn has_profile(&self, profile: &str) -> bool {
        self.profiles.iter().any(|active| active == profile)
    }

    /// Whether the `X-Forwarded-*` headers are honoured (`server.forward-headers-strategy`).
    #[must_use]
    pub fn trusts_forwarded_headers(&self) -> bool {
        self.server.forward_headers_strategy == "framework"
            || self.server.forward_headers_strategy == "native"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(vars: &[(&str, &str)]) -> std::result::Result<Config, ConfigError> {
        let mut map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        map.entry("LLM_SERVICE_TOKEN".into())
            .or_insert_with(|| "token".into());
        Config::from_vars(map)
    }

    #[test]
    fn defaults_follow_the_backend() {
        let config = config(&[]).unwrap();
        assert_eq!(config.server.port, DEFAULT_PORT);
        assert!(!config.rate_limit.enabled);
        assert_eq!(config.rate_limit.policy("ollama-user").capacity, 20);
        assert_eq!(
            config.rate_limit.policy("ollama-ip").window,
            Duration::from_secs(300)
        );
        assert_eq!(config.ollama.max_tool_call_iterations, 8);
        assert!(!config.trusts_forwarded_headers());
    }

    #[test]
    fn the_backend_variables_are_read() {
        let config = config(&[
            ("SPRING_PROFILES_ACTIVE", "docker,aitesters"),
            ("SECURITY_RATE_LIMIT_ENABLED", "true"),
            ("SECURITY_RATE_LIMIT_OLLAMA_USER_CAPACITY", "4000"),
            ("SERVER_FORWARD_HEADERS_STRATEGY", "native"),
            ("SERVER_PORT", "4100"),
        ])
        .unwrap();
        assert!(config.rate_limit.enabled);
        assert_eq!(config.rate_limit.policy("ollama-user").capacity, 4000);
        assert!(config.trusts_forwarded_headers());
        assert_eq!(config.server.port, 4100);
        assert!(config.has_profile("aitesters"));
    }

    #[test]
    fn bug_mode_is_off_by_default_and_read_with_the_boolean_parser() {
        assert!(!config(&[]).unwrap().bug_mode);
        assert!(!config(&[("APP_BUG_MODE", "")]).unwrap().bug_mode);
        assert!(!config(&[("APP_BUG_MODE", "off")]).unwrap().bug_mode);
        for on in ["true", "ON", "yes", "1"] {
            assert!(config(&[("APP_BUG_MODE", on)]).unwrap().bug_mode, "{on}");
        }
        assert!(config(&[("APP_BUG_MODE", "maybe")]).is_err());
    }

    #[test]
    fn bug_mode_is_refused_in_production() {
        for vars in [
            &[("APP_BUG_MODE", "true"), ("APP_DEPLOYMENT", "production")][..],
            &[("APP_BUG_MODE", "true"), ("APP_DEPLOYMENT", " Production ")],
            &[
                ("APP_BUG_MODE", "true"),
                ("SPRING_PROFILES_ACTIVE", "server"),
            ],
            &[
                ("APP_BUG_MODE", "true"),
                ("SPRING_PROFILES_ACTIVE", "aitesters"),
            ],
            &[
                ("APP_BUG_MODE", "true"),
                ("SPRING_PROFILES_ACTIVE", "local,server"),
            ],
            &[
                ("APP_BUG_MODE", "on"),
                ("SPRING_PROFILES_ACTIVE", "docker,aitesters"),
            ],
        ] {
            assert_eq!(
                config(vars).unwrap_err().0,
                BUG_MODE_IN_PRODUCTION,
                "{vars:?}"
            );
        }
    }

    #[test]
    fn bug_mode_starts_outside_production() {
        for vars in [
            &[("APP_BUG_MODE", "true")][..],
            &[
                ("APP_BUG_MODE", "true"),
                ("SPRING_PROFILES_ACTIVE", "docker"),
            ],
            &[
                ("APP_BUG_MODE", "true"),
                ("SPRING_PROFILES_ACTIVE", "local"),
            ],
            &[("APP_BUG_MODE", "true"), ("APP_DEPLOYMENT", "staging")],
        ] {
            assert!(config(vars).unwrap().bug_mode, "{vars:?}");
        }
        let off = config(&[
            ("APP_BUG_MODE", "false"),
            ("APP_DEPLOYMENT", "production"),
            ("SPRING_PROFILES_ACTIVE", "server"),
        ])
        .unwrap();
        assert!(!off.bug_mode);
    }

    #[test]
    fn a_service_token_is_required() {
        let error = Config::from_vars(HashMap::new()).unwrap_err();
        assert!(error.0.contains("LLM_SERVICE_TOKEN"));
    }
}
