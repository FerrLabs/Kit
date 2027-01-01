use std::sync::Arc;

use axum::{
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{Method, StatusCode, header::CONTENT_LENGTH},
    middleware::Next,
    response::{IntoResponse, Response},
};

use super::{
    budget::{MemoryWriteBudget, WriteBudget},
    reset::demo_mode_enabled,
    rules::DenyRule,
};

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;
pub const DEFAULT_WRITE_BUDGET: u32 = 500;

pub type OrgExtractor = Arc<dyn Fn(&Request) -> Option<String> + Send + Sync>;

#[derive(Clone, Debug)]
pub struct DemoConfig {
    pub enabled: bool,
    pub deny: Vec<DenyRule>,
    pub max_body_bytes: usize,
    pub write_budget: u32,
}

impl DemoConfig {
    #[must_use]
    pub fn from_env() -> Self {
        Self::new(demo_mode_enabled())
    }

    #[must_use]
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            deny: Vec::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            write_budget: DEFAULT_WRITE_BUDGET,
        }
    }

    #[must_use]
    pub fn deny(mut self, rule: DenyRule) -> Self {
        self.deny.push(rule);
        self
    }

    #[must_use]
    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    #[must_use]
    pub fn write_budget(mut self, writes: u32) -> Self {
        self.write_budget = writes;
        self
    }
}

#[derive(Clone)]
pub struct DemoGuard {
    config: Arc<DemoConfig>,
    budget: Arc<dyn WriteBudget>,
    org_of: OrgExtractor,
}

impl DemoGuard {
    pub fn new(
        config: DemoConfig,
        org_of: impl Fn(&Request) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        let budget = Arc::new(MemoryWriteBudget::new(config.write_budget));
        Self::with_budget(config, budget, org_of)
    }

    pub fn with_budget(
        config: DemoConfig,
        budget: Arc<dyn WriteBudget>,
        org_of: impl Fn(&Request) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            config: Arc::new(config),
            budget,
            org_of: Arc::new(org_of),
        }
    }
}

fn is_mutating(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn declared_length(request: &Request) -> Option<usize> {
    request
        .headers()
        .get(CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

async fn cap_body(request: Request, limit: usize) -> Result<Request, StatusCode> {
    if declared_length(&request).is_some_and(|len| len > limit) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, limit)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    Ok(Request::from_parts(parts, Body::from(bytes)))
}

pub async fn demo_guard(State(guard): State<DemoGuard>, request: Request, next: Next) -> Response {
    let config = &guard.config;
    if !config.enabled {
        return next.run(request).await;
    }

    let method = request.method().clone();
    let path = request.uri().path().to_owned();

    if config.deny.iter().any(|rule| rule.matches(&method, &path)) {
        return StatusCode::FORBIDDEN.into_response();
    }

    let request = match cap_body(request, config.max_body_bytes).await {
        Ok(request) => request,
        Err(status) => return status.into_response(),
    };

    if is_mutating(&method)
        && let Some(org) = (guard.org_of)(&request)
        && !guard.budget.try_consume(&org)
    {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }

    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, middleware as axum_middleware, routing::any};
    use tower::ServiceExt;

    const ORG_HEADER: &str = "x-org";

    fn app(config: DemoConfig) -> Router {
        let guard = DemoGuard::new(config, |req| {
            req.headers()
                .get(ORG_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        });
        Router::new()
            .route(
                "/{*path}",
                any(|body: String| async move { body.len().to_string() }),
            )
            .layer(axum_middleware::from_fn_with_state(guard, demo_guard))
    }

    async fn send(
        app: &Router,
        method: Method,
        path: &str,
        org: &str,
        body: Vec<u8>,
    ) -> StatusCode {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(ORG_HEADER, org)
            .body(Body::from(body))
            .unwrap();
        app.clone().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn denied_route_returns_403_and_others_pass() {
        let app = app(DemoConfig::new(true).deny(DenyRule::new(Method::DELETE, "/v1/orgs/*")));
        assert_eq!(
            send(&app, Method::DELETE, "/v1/orgs/a", "a", vec![]).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&app, Method::GET, "/v1/orgs/a", "a", vec![]).await,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, Method::POST, "/v1/things", "a", vec![]).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn body_over_limit_is_413_and_at_limit_passes() {
        let app = app(DemoConfig::new(true).max_body_bytes(8));
        assert_eq!(
            send(&app, Method::POST, "/x", "a", vec![b'a'; 8]).await,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, Method::POST, "/x", "a", vec![b'a'; 9]).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[tokio::test]
    async fn declared_content_length_over_limit_is_413() {
        let app = app(DemoConfig::new(true).max_body_bytes(8));
        let req = Request::builder()
            .method(Method::POST)
            .uri("/x")
            .header(CONTENT_LENGTH, "9")
            .body(Body::from("ab"))
            .unwrap();
        assert_eq!(
            app.oneshot(req).await.unwrap().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[tokio::test]
    async fn budget_exhausts_per_org_and_reads_stay_free() {
        let app = app(DemoConfig::new(true).write_budget(2));
        assert_eq!(
            send(&app, Method::POST, "/x", "a", vec![]).await,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, Method::PUT, "/x", "a", vec![]).await,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, Method::PATCH, "/x", "a", vec![]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            send(&app, Method::DELETE, "/x", "a", vec![]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            send(&app, Method::GET, "/x", "a", vec![]).await,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, Method::POST, "/x", "b", vec![]).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn rejected_requests_do_not_consume_budget() {
        let app = app(DemoConfig::new(true)
            .write_budget(1)
            .max_body_bytes(2)
            .deny(DenyRule::new(Method::POST, "/blocked")));
        assert_eq!(
            send(&app, Method::POST, "/blocked", "a", vec![]).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&app, Method::POST, "/x", "a", vec![b'a'; 3]).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            send(&app, Method::POST, "/x", "a", vec![]).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn disabled_guard_is_inert() {
        let app = app(DemoConfig::new(false)
            .write_budget(0)
            .max_body_bytes(0)
            .deny(DenyRule::any_method("/**")));
        assert_eq!(
            send(&app, Method::POST, "/x", "a", vec![b'a'; 1000]).await,
            StatusCode::OK
        );
    }
}
