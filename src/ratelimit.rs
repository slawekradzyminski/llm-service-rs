//! `RateLimitService`, `AuthRateLimitGuard` and `ClientAddressResolver`: fixed windows per key,
//! off unless `security.rate-limit.enabled`. Every check counts the request first and rejects
//! when the count exceeds the policy's capacity, with 429 `ErrorDto` `Too many requests. Please
//! try again later.` and no rate-limit headers. A window starts with its first request and ends
//! when `start + window <= now`. Keys are `endpoint|keyType|lower(trim(key))`; at most
//! `cache.maximum-size` keys are kept, each forgotten `cache.expire-after-access` after its
//! last use.
//!
//! The controllers call the guard after the body was bound and validated, so an invalid body
//! never consumes a request.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;

use crate::config::{RateLimitConfig, RateLimitPolicy};
use crate::domain::DomainError;
use crate::validation::{has_text, java_trim};

pub(crate) const RATE_LIMIT_MESSAGE: &str = "Too many requests. Please try again later.";

pub(crate) const OLLAMA_ENDPOINT: &str = "/api/v1/ollama";

#[derive(Debug, Clone, Copy)]
struct Window {
    started_at: u64,
    count: u64,
    last_access: u64,
}

/// The limiter of one process.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    config: RateLimitConfig,
    windows: Mutex<HashMap<String, Window>>,
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// `AuthRateLimitGuard.normalize`: `None` without text, else trimmed and lower-cased.
fn normalize(value: Option<&str>) -> Option<String> {
    let value = value?;
    if !has_text(value) {
        return None;
    }
    Some(java_trim(value).to_lowercase())
}

impl RateLimiter {
    #[must_use]
    pub(crate) fn new(config: RateLimitConfig) -> Self {
        RateLimiter {
            config,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// `RateLimitService.check` against the named policy.
    pub(crate) fn check(
        &self,
        endpoint: &str,
        key_type: &str,
        key: &str,
        policy: &str,
    ) -> Result<(), DomainError> {
        self.check_at(
            endpoint,
            key_type,
            key,
            self.config.policy(policy),
            now_millis(),
        )
    }

    fn check_at(
        &self,
        endpoint: &str,
        key_type: &str,
        key: &str,
        policy: RateLimitPolicy,
        now: u64,
    ) -> Result<(), DomainError> {
        if !self.config.enabled || !policy.is_active() || !has_text(key) {
            return Ok(());
        }
        let window = millis(policy.window);
        let cache_key = format!("{endpoint}|{key_type}|{}", java_trim(key).to_lowercase());
        let count = {
            let mut windows = self
                .windows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.evict(&mut windows, now);
            let state = windows.entry(cache_key).or_insert(Window {
                started_at: now,
                count: 0,
                last_access: now,
            });
            if state.count > 0 && state.started_at.saturating_add(window) <= now {
                state.started_at = now;
                state.count = 0;
            }
            state.count += 1;
            state.last_access = now;
            state.count
        };
        let capacity = u64::try_from(policy.capacity).unwrap_or(0);
        let labels = [("endpoint", endpoint), ("key_type", key_type)];
        if count > capacity {
            crate::metrics::increment("security_rate_limit_blocked_total", &labels);
            return Err(DomainError::RateLimited(RATE_LIMIT_MESSAGE.to_owned()));
        }
        crate::metrics::increment("security_rate_limit_allowed_total", &labels);
        Ok(())
    }

    /// Caffeine's expiry after access and its size bound (the least recently used keys go
    /// first; Caffeine's own choice is approximate).
    fn evict(&self, windows: &mut HashMap<String, Window>, now: u64) {
        let ttl = millis(self.config.cache_expire_after_access);
        windows.retain(|_, window| window.last_access.saturating_add(ttl) > now);
        let max = usize::try_from(self.config.cache_maximum_size).unwrap_or(usize::MAX);
        if windows.len() >= max && max > 0 {
            let mut by_age: Vec<(u64, String)> = windows
                .iter()
                .map(|(key, window)| (window.last_access, key.clone()))
                .collect();
            by_age.sort();
            for (_, key) in by_age.into_iter().take(windows.len() + 1 - max) {
                windows.remove(&key);
            }
        }
    }

    /// `ClientAddressResolver.resolve`: the first `X-Forwarded-For` entry when forwarded headers
    /// are trusted, else the remote address, else `unknown`.
    #[must_use]
    pub(crate) fn client_address(&self, client: &Client) -> String {
        if self.config.trust_forwarded_headers
            && let Some(first) = client.forwarded_for.as_deref()
        {
            let first = java_trim(first.split(',').next().unwrap_or(""));
            if has_text(first) {
                return first.to_owned();
            }
        }
        match client.remote.as_deref() {
            Some(remote) if has_text(remote) => remote.to_owned(),
            _ => "unknown".into(),
        }
    }

    /// `checkOllama`: separate policies for users and addresses.
    pub(crate) fn check_ollama(
        &self,
        client: &Client,
        username: Option<&str>,
    ) -> Result<(), DomainError> {
        if let Some(username) = normalize(username) {
            return self.check(OLLAMA_ENDPOINT, "username", &username, "ollama-user");
        }
        let ip = self.client_address(client);
        self.check(OLLAMA_ENDPOINT, "ip", &ip, "ollama-ip")
    }
}

/// What the limiter knows about the caller.
#[derive(Debug, Clone, Default)]
pub(crate) struct Client {
    /// `getRemoteAddr()` (already rewritten from forwarded headers when the server trusts them).
    pub remote: Option<String>,
    pub forwarded_for: Option<String>,
}

impl Client {
    /// The caller of a request: the peer address, or with `server.forward-headers-strategy`
    /// `framework`/`native` the first `X-Forwarded-For` entry as Spring's
    /// `ForwardedHeaderFilter` rewrites it.
    #[must_use]
    pub(crate) fn from_request(
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
        trust_forwarded: bool,
    ) -> Self {
        let forwarded_for = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let mut remote = peer.map(|peer| peer.ip().to_string());
        if trust_forwarded
            && let Some(first) = forwarded_for
                .as_deref()
                .and_then(|value| value.split(',').next())
                .map(str::trim)
                .filter(|value| !value.is_empty())
        {
            remote = Some(first.to_owned());
        }
        Client {
            remote,
            forwarded_for,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn limiter(capacity: &str) -> RateLimiter {
        let vars = [
            ("SPRING_PROFILES_ACTIVE", "local"),
            ("SECURITY_RATE_LIMIT_ENABLED", "true"),
            ("SECURITY_RATE_LIMIT_SIGNIN_IP_CAPACITY", capacity),
            ("SECURITY_RATE_LIMIT_SIGNIN_IP_WINDOW", "1s"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        RateLimiter::new(Config::for_test(vars).rate_limit)
    }

    #[test]
    fn forwarded_for_counts_only_when_trusted() {
        let limiter = limiter("2");
        let client = Client {
            remote: Some("10.0.0.1".into()),
            forwarded_for: Some(" 1.1.1.1 , 2.2.2.2".into()),
        };
        assert_eq!(limiter.client_address(&client), "10.0.0.1");
        assert_eq!(
            limiter.client_address(&Client::default()),
            "unknown".to_owned()
        );
    }

    fn uniform(capacity: i64, window: Duration, max_keys: u64, ttl: Duration) -> RateLimiter {
        let policy = RateLimitPolicy { capacity, window };
        RateLimiter::new(RateLimitConfig {
            enabled: true,
            trust_forwarded_headers: false,
            cache_maximum_size: max_keys,
            cache_expire_after_access: ttl,
            policies: crate::config::RATE_LIMIT_POLICIES
                .into_iter()
                .map(|name| (name, policy))
                .collect(),
        })
    }

    fn hourly(capacity: i64) -> RateLimiter {
        uniform(
            capacity,
            Duration::from_secs(3600),
            10_000,
            Duration::from_secs(3600),
        )
    }

    fn limited(result: Result<(), DomainError>) -> bool {
        match result {
            Ok(()) => false,
            Err(DomainError::RateLimited(message)) => {
                assert_eq!(message, RATE_LIMIT_MESSAGE);
                true
            }
        }
    }

    #[test]
    fn keys_are_trimmed_and_case_insensitive() {
        let limiter = hourly(1);
        let policy = limiter.config.policy("ollama-user");
        assert!(!limited(limiter.check_at("e", "u", "Alice", policy, 0)));
        assert!(limited(limiter.check_at("e", "u", " alice\t", policy, 1)));
        // Another endpoint or key type is another budget.
        assert!(!limited(limiter.check_at("f", "u", "alice", policy, 2)));
        assert!(!limited(limiter.check_at("e", "v", "alice", policy, 3)));
    }

    #[test]
    fn a_window_restarts_with_the_first_request_after_it_ends() {
        let limiter = hourly(1);
        let policy = RateLimitPolicy {
            capacity: 1,
            window: Duration::from_millis(100),
        };
        let check = |now| limited(limiter.check_at("e", "ip", "k", policy, now));
        assert!(!check(1_000));
        assert!(check(1_099));
        // Rejected requests still count but do not move the window start.
        assert!(!check(1_100));
        assert!(check(1_150));
        assert!(!check(1_200));
    }

    #[test]
    fn idle_keys_expire_and_the_cache_is_bounded() {
        let limiter = uniform(1, Duration::from_secs(3600), 2, Duration::from_millis(50));
        let policy = limiter.config.policy("ollama-ip");
        let check = |key, now| limited(limiter.check_at("e", "ip", key, policy, now));
        assert!(!check("a", 0));
        assert!(check("a", 10));
        // After the access TTL the key is forgotten, so its budget is fresh.
        assert!(!check("a", 100));
        assert!(!check("b", 101));
        // A third key evicts the least recently used one ("a").
        assert!(!check("c", 102));
        assert!(!check("a", 103));
        assert_eq!(limiter.windows.lock().unwrap().len(), 2);
    }

    #[test]
    fn trusted_forwarded_headers_use_the_first_entry() {
        let mut limiter = hourly(1);
        limiter.config.trust_forwarded_headers = true;
        let with = |forwarded: &str| Client {
            remote: Some("10.0.0.1".into()),
            forwarded_for: Some(forwarded.into()),
        };
        assert_eq!(
            limiter.client_address(&with(" 1.1.1.1 , 2.2.2.2")),
            "1.1.1.1"
        );
        assert_eq!(limiter.client_address(&with(" ,2.2.2.2")), "10.0.0.1");
        assert_eq!(
            limiter.client_address(&Client {
                remote: Some("  ".into()),
                forwarded_for: None
            }),
            "unknown"
        );
    }

    #[test]
    fn clients_are_read_from_the_request() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", " 1.1.1.1, 2.2.2.2".parse().unwrap());
        let peer: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let trusted = Client::from_request(&headers, Some(peer), true);
        assert_eq!(trusted.remote.as_deref(), Some("1.1.1.1"));
        assert_eq!(trusted.forwarded_for.as_deref(), Some(" 1.1.1.1, 2.2.2.2"));
        let untrusted = Client::from_request(&headers, Some(peer), false);
        assert_eq!(untrusted.remote.as_deref(), Some("127.0.0.1"));
        let v6: SocketAddr = "[::1]:80".parse().unwrap();
        assert_eq!(
            Client::from_request(&HeaderMap::new(), Some(v6), true)
                .remote
                .as_deref(),
            Some("::1")
        );
        assert_eq!(
            Client::from_request(&HeaderMap::new(), None, true).remote,
            None
        );
    }
}
