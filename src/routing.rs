//! One declaration per endpoint: its method, its path, the access rule of `WebSecurityConfig`
//! that guards it, and its handler ([`Routes::route`]). The table built from those declarations
//! answers both Spring MVC's questions (which mappings match a path: 404, 405 with `Allow`,
//! `OPTIONS`) and Spring Security's (which URL rule applies: [`RouteTable::access`]), so a route
//! and its rule cannot drift apart.
//!
//! Spring evaluates the URL rules in `WebSecurityConfig`'s order, first match wins. The table
//! reproduces that order from the declarations:
//!
//! 1. [`Access::Public`] rules, any method (`ALLOWED_ENDPOINTS`, the API docs, `/internal/**`
//!    which `ServiceTokenFilter` guards), and [`Access::PublicMethod`] rules for their method only
//!    (`GET /api/v1/graphiql`);
//! 2. rules declared for any method (the `/actuator/**` and `/api/v1/admin/**` prefixes);
//! 3. method rules: patterns without variables before patterns with variables (Java lists
//!    `PUT /api/v1/users/chat-system-prompt` before `PUT /api/v1/users/{username}`), each group
//!    in declaration order;
//! 4. anything else: authenticated.
//!
//! [`Routes::rule`] declares a rule without a handler, for paths whose handlers are conditional
//! (actuator exposure) or belong to slices that are not ported yet: Java guards them all the same.

use axum::Router;
use axum::handler::Handler;
use axum::http::Method;
use axum::routing::{MethodFilter, MethodRouter};

use crate::AppState;
use crate::security::{path_matches, path_variables};

/// The URL rule of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the backend's access model, kept whole so the URL rules decide as they do there"
    )
)]
pub(crate) enum Access {
    /// `permitAll()` for every method on the path (Java's `ALLOWED_ENDPOINTS` are method-less).
    Public,
    /// `permitAll()` for the declared method only.
    PublicMethod,
    /// `authenticated()`.
    Authenticated,
    /// `hasRole('ADMIN')`.
    Admin,
    /// The `{username}` itself or an administrator (`@webSecurity.isSelfOrAdmin`).
    AdminOrSelf,
    /// `/internal/**`: `permitAll()` for Spring Security; `ServiceTokenFilter` checks the token
    /// before the chain runs.
    ServiceToken,
}

/// What an [`Access`] lets through, as `authorize` evaluates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    PermitAll,
    Admin,
    Authenticated,
    AdminOrSelf,
}

impl Access {
    #[must_use]
    pub(crate) fn rule(self) -> Rule {
        match self {
            Access::Public | Access::PublicMethod | Access::ServiceToken => Rule::PermitAll,
            Access::Authenticated => Rule::Authenticated,
            Access::Admin => Rule::Admin,
            Access::AdminOrSelf => Rule::AdminOrSelf,
        }
    }
}

/// One Spring MVC mapping (or, unmounted, a URL rule only): a path pattern in Spring syntax
/// (`{var}`, trailing `/**`), its method (`None`: any), its access rule.
#[derive(Debug, Clone)]
struct Mapping {
    pattern: String,
    method: Option<Method>,
    access: Access,
    mounted: bool,
}

/// Every declaration, in declaration order.
#[derive(Debug, Clone, Default)]
pub(crate) struct RouteTable {
    mappings: Vec<Mapping>,
}

/// An axum path (`{*rest}` is Spring's `/**`) as a Spring pattern.
fn spring_pattern(axum_path: &str) -> String {
    match axum_path.find("/{*") {
        Some(index) => format!("{}/**", &axum_path[..index]),
        None => axum_path.to_owned(),
    }
}

fn has_variables(pattern: &str) -> bool {
    pattern.contains('{') || pattern.ends_with("/**")
}

impl RouteTable {
    /// The methods of every mounted mapping whose pattern matches `path`, without duplicates, in
    /// declaration order; `None` when no mounted pattern matches.
    #[must_use]
    pub(crate) fn allowed(&self, path: &str) -> Option<Vec<Method>> {
        let mut methods: Vec<Method> = Vec::new();
        let mut matched = false;
        for mapping in self.mappings.iter().filter(|m| m.mounted) {
            if path_matches(&mapping.pattern, path) {
                matched = true;
                if let Some(method) = &mapping.method
                    && !methods.contains(method)
                {
                    methods.push(method.clone());
                }
            }
        }
        matched.then_some(methods)
    }

    /// The URL rule for a request (see the module documentation for the order), with the
    /// `{username}` of an [`Access::AdminOrSelf`] rule.
    #[must_use]
    pub(crate) fn access<'a>(&'a self, method: &Method, path: &'a str) -> (Rule, Option<&'a str>) {
        let applies = |mapping: &Mapping| path_matches(&mapping.pattern, path);
        let same_method = |mapping: &Mapping| mapping.method.as_ref() == Some(method);
        if self.mappings.iter().any(|m| {
            applies(m)
                && match m.access {
                    Access::Public | Access::ServiceToken => true,
                    Access::PublicMethod => same_method(m),
                    _ => false,
                }
        }) {
            return (Rule::PermitAll, None);
        }
        if let Some(mapping) = self
            .mappings
            .iter()
            .find(|m| m.method.is_none() && applies(m))
        {
            return (mapping.access.rule(), None);
        }
        let method_rules = || {
            self.mappings
                .iter()
                .filter(|m| same_method(m) && applies(m))
        };
        let chosen = method_rules()
            .find(|m| !has_variables(&m.pattern))
            .or_else(|| method_rules().find(|m| has_variables(&m.pattern)));
        match chosen {
            Some(mapping) => {
                let username = (mapping.access == Access::AdminOrSelf)
                    .then(|| path_variables(&mapping.pattern, path))
                    .flatten()
                    .and_then(|variables| variables.first().map(|(_, value)| *value));
                (mapping.access.rule(), username)
            }
            None => (Rule::Authenticated, None),
        }
    }

    /// Mounted `(method, pattern, access)` declarations, for checks over the whole table.
    #[cfg(test)]
    pub(crate) fn mounted(&self) -> impl Iterator<Item = (Option<&Method>, &str, Access)> {
        self.mappings
            .iter()
            .filter(|m| m.mounted)
            .map(|m| (m.method.as_ref(), m.pattern.as_str(), m.access))
    }
}

/// The declarations of the whole application, collected by each module's `routes` function.
#[derive(Default)]
pub(crate) struct Routes {
    table: RouteTable,
    /// `(axum path, method, handler)` in declaration order.
    handlers: Vec<(String, Method, MethodRouter<AppState>)>,
}

impl Routes {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Declares `method path` with its access rule and handler.
    pub(crate) fn route<H, T>(
        &mut self,
        method: Method,
        path: &str,
        access: Access,
        handler: H,
    ) -> &mut Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        let filter = MethodFilter::try_from(method.clone()).expect("a standard HTTP method");
        // The declared pattern travels with the response, as Spring's best-matching pattern
        // does, for the `uri` label of the HTTP server metrics.
        let template: std::sync::Arc<str> = spring_pattern(path).into();
        self.table.mappings.push(Mapping {
            pattern: spring_pattern(path),
            method: Some(method.clone()),
            access,
            mounted: true,
        });
        let tagged = axum::routing::on(filter, handler).layer(axum::middleware::map_response(
            move |mut response: axum::response::Response| {
                let template = std::sync::Arc::clone(&template);
                async move {
                    response
                        .extensions_mut()
                        .insert(crate::metrics::RouteTemplate(template));
                    response
                }
            },
        ));
        self.handlers.push((path.to_owned(), method, tagged));
        self
    }

    /// The router and the table. A literal path also gets the handlers of the variable patterns
    /// that match it for the methods it does not declare itself (Spring falls back to
    /// `/api/v1/users/{username}` for `GET /api/v1/users/signin`; axum would answer 405).
    pub(crate) fn build(self) -> (Router<AppState>, RouteTable) {
        let mut paths: Vec<String> = Vec::new();
        for (path, _, _) in &self.handlers {
            if !paths.contains(path) {
                paths.push(path.clone());
            }
        }
        let mut router = Router::new();
        for path in &paths {
            let own: Vec<&Method> = self
                .handlers
                .iter()
                .filter(|(p, _, _)| p == path)
                .map(|(_, m, _)| m)
                .collect();
            let mut method_router: MethodRouter<AppState> = MethodRouter::new();
            for (_, _, handler) in self.handlers.iter().filter(|(p, _, _)| p == path) {
                method_router = method_router.merge(handler.clone());
            }
            let pattern = spring_pattern(path);
            if !has_variables(&pattern) {
                let mut added: Vec<&Method> = Vec::new();
                for (other, method, handler) in &self.handlers {
                    let other_pattern = spring_pattern(other);
                    if other != path
                        && has_variables(&other_pattern)
                        && path_matches(&other_pattern, path)
                        && !own.contains(&method)
                        && !added.contains(&method)
                    {
                        method_router = method_router.merge(handler.clone());
                        added.push(method);
                    }
                }
            }
            router = router.route(path, method_router);
        }
        (router, self.table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn ok() -> &'static str {
        "ok"
    }

    #[test]
    fn axum_catch_alls_become_spring_double_stars() {
        assert_eq!(spring_pattern("/actuator/{*rest}"), "/actuator/**");
        assert_eq!(spring_pattern("/a/{id}/b"), "/a/{id}/b");
        assert_eq!(spring_pattern("/"), "/");
        assert!(has_variables("/a/{id}"));
        assert!(has_variables("/a/**"));
        assert!(!has_variables("/a/b"));
    }

    #[test]
    fn accesses_map_to_their_rules() {
        assert_eq!(Access::Public.rule(), Rule::PermitAll);
        assert_eq!(Access::PublicMethod.rule(), Rule::PermitAll);
        assert_eq!(Access::ServiceToken.rule(), Rule::PermitAll);
        assert_eq!(Access::Authenticated.rule(), Rule::Authenticated);
        assert_eq!(Access::Admin.rule(), Rule::Admin);
        assert_eq!(Access::AdminOrSelf.rule(), Rule::AdminOrSelf);
    }

    #[test]
    fn a_public_method_rule_opens_only_its_method() {
        let mut routes = Routes::new();
        routes
            .route(Method::GET, "/api/v1/graphiql", Access::PublicMethod, ok)
            .route(Method::POST, "/api/v1/graphiql", Access::Admin, ok);
        let (_, table) = routes.build();
        assert_eq!(
            table.access(&Method::GET, "/api/v1/graphiql").0,
            Rule::PermitAll
        );
        assert_eq!(
            table.access(&Method::POST, "/api/v1/graphiql").0,
            Rule::Admin
        );
        assert_eq!(
            table.access(&Method::PUT, "/api/v1/graphiql").0,
            Rule::Authenticated
        );
    }

    #[test]
    fn admin_or_self_reports_the_raw_username_segment() {
        let mut routes = Routes::new();
        routes.route(
            Method::PUT,
            "/api/v1/users/{username}",
            Access::AdminOrSelf,
            ok,
        );
        let (_, table) = routes.build();
        assert_eq!(
            table.access(&Method::PUT, "/api/v1/users/j%20d"),
            (Rule::AdminOrSelf, Some("j%20d"))
        );
        assert_eq!(
            table.access(&Method::PUT, "/api/v1/users"),
            (Rule::Authenticated, None)
        );
    }

    #[test]
    fn an_empty_table_matches_nothing() {
        let (_, table) = Routes::new().build();
        assert!(table.allowed("/").is_none());
        assert_eq!(table.access(&Method::GET, "/"), (Rule::Authenticated, None));
        assert_eq!(table.mounted().count(), 0);
    }
}
