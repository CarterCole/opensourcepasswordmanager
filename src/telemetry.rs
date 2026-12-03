//! OpenTelemetry plumbing shared by the server: the request span and metrics
//! middleware, W3C `traceparent` propagation, and the service's counters.
//!
//! Everything here is inert until `secretd` installs an OTel tracer, meter and
//! propagator at startup (see `docs/telemetry.md`): with telemetry off, the
//! global meter and propagator are no-ops, so recording a metric or injecting
//! headers does nothing.
//!
//! This is a secrets manager. Nothing recorded here may carry a secret value,
//! token, key, password, request body or header value: span attributes and
//! metric labels are limited to the HTTP method, the matched route pattern
//! (never the raw path, which holds secret names), status codes and fixed
//! enum-like strings.
use axum::{
    extract::{MatchedPath, NestedPath, Request},
    http::{HeaderMap, HeaderName, HeaderValue, Method},
    middleware::Next,
    response::Response,
};
use opentelemetry::{
    global,
    metrics::{Counter, Histogram},
    propagation::{Extractor, Injector},
    KeyValue,
};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Target of every span this crate creates for export. The stdout log layer
/// ignores spans with this target, so turning telemetry on or off does not
/// change what is printed. `#[tracing::instrument]` needs a literal, so the
/// DB instrumentation repeats this string; keep them in step.
pub const SPAN_TARGET: &str = "secretd_otel";

/// The OTLP/HTTP URL for one signal (`traces`, `metrics` or `logs`) under the
/// configured base endpoint. opentelemetry-otlp uses an endpoint passed to
/// `with_endpoint` exactly as given (it only appends `/v1/<signal>` to the
/// `OTEL_EXPORTER_OTLP_ENDPOINT` env var), so without this every signal would
/// be POSTed to the collector's root and dropped.
pub fn otlp_signal_url(base: &str, signal: &str) -> String {
    let base = base.trim_end_matches('/');
    let suffix = format!("/v1/{signal}");
    if base.ends_with(&suffix) {
        base.to_string()
    } else {
        format!("{base}{suffix}")
    }
}

// ── Metrics ───────────────────────────────────────────────────────────────────

struct Instruments {
    http_duration: Histogram<f64>,
    auth_attempts: Counter<u64>,
    secret_ops: Counter<u64>,
}

/// Created on first use from the global meter, so `secretd` must install its
/// meter provider before serving (it does, first thing in `main`).
fn instruments() -> &'static Instruments {
    static I: OnceLock<Instruments> = OnceLock::new();
    I.get_or_init(|| {
        let meter = global::meter("secretd");
        Instruments {
            http_duration: meter
                .f64_histogram("http.server.request.duration")
                .with_unit("s")
                .with_description("Duration of inbound HTTP requests")
                .with_boundaries(vec![
                    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
                ])
                .build(),
            auth_attempts: meter
                .u64_counter("secretd.auth.attempts")
                .with_description("Authentication attempts, by method and result")
                .build(),
            secret_ops: meter
                .u64_counter("secretd.secret.operations")
                .with_description("Secret value reads and writes, by operation and result")
                .build(),
        }
    })
}

/// How an authentication attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    Success,
    /// Bad or unknown credentials (or a refused login).
    Failure,
    /// Refused by the login throttle before the credentials were checked.
    RateLimited,
    /// The server could not decide (database or provider trouble).
    Error,
}

impl AuthResult {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthResult::Success => "success",
            AuthResult::Failure => "failure",
            AuthResult::RateLimited => "rate_limited",
            AuthResult::Error => "error",
        }
    }

    /// Classify a login endpoint's response. A redirect counts as a failure
    /// when it carries an error code (the OIDC callback's `?oidc_error=`).
    pub fn from_response(resp: &Response) -> Self {
        let status = resp.status();
        if status == axum::http::StatusCode::TOO_MANY_REQUESTS {
            AuthResult::RateLimited
        } else if status.is_server_error() {
            AuthResult::Error
        } else if status.is_client_error()
            || resp
                .headers()
                .get(axum::http::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .is_some_and(|l| l.contains("error="))
        {
            AuthResult::Failure
        } else {
            AuthResult::Success
        }
    }
}

/// Count one authentication attempt. `method` is a fixed name for the way in
/// (`login`, `oidc`, `passkey`, `bearer`), never anything from the request.
pub fn record_auth_attempt(method: &'static str, result: AuthResult) {
    instruments().auth_attempts.add(
        1,
        &[
            KeyValue::new("auth.method", method),
            KeyValue::new("auth.result", result.as_str()),
        ],
    );
}

/// Middleware for a login route: counts the attempt by how the response ended.
pub async fn count_auth_attempt(method: &'static str, req: Request, next: Next) -> Response {
    let resp = next.run(req).await;
    record_auth_attempt(method, AuthResult::from_response(&resp));
    resp
}

/// Count one secret value read (`read`) or write (`write`), by result.
pub fn record_secret_op<T>(operation: &'static str, result: &anyhow::Result<T>) {
    let result = match result {
        Ok(_) => "ok",
        Err(e) => match e.downcast_ref::<crate::db::DbError>() {
            Some(e) => db_error_kind(e),
            None => "error",
        },
    };
    count_secret_op(operation, result);
}

/// [`record_secret_op`] for a call made on the database backend directly.
pub fn record_secret_db_op<T>(operation: &'static str, result: &crate::db::Result<T>) {
    count_secret_op(
        operation,
        result.as_ref().map_or_else(db_error_kind, |_| "ok"),
    );
}

fn db_error_kind(e: &crate::db::DbError) -> &'static str {
    match e {
        crate::db::DbError::NotFound => "not_found",
        crate::db::DbError::Conflict(_) => "conflict",
        _ => "error",
    }
}

fn count_secret_op(operation: &'static str, result: &'static str) {
    instruments().secret_ops.add(
        1,
        &[
            KeyValue::new("secret.operation", operation),
            KeyValue::new("secret.result", result),
        ],
    );
}

// ── Request spans ─────────────────────────────────────────────────────────────

/// Where the innermost router writes the route pattern it matched, for routers
/// that sit behind a `fallback_service` (the Vault API), whose pattern the
/// outer router cannot see.
#[derive(Clone, Default)]
pub struct RouteSlot(Arc<OnceLock<String>>);

/// Layer for an inner router: report its matched route pattern to the request
/// span (see [`RouteSlot`]). As a `route_layer` it reports the route; on a
/// nested router that only has a fallback (the web UI) it reports `<nest>/*`.
pub async fn record_route(req: Request, next: Next) -> Response {
    if let Some(slot) = req.extensions().get::<RouteSlot>() {
        let nested = req
            .extensions()
            .get::<NestedPath>()
            .map(|n| n.as_str().trim_end_matches('/'));
        let route = match (req.extensions().get::<MatchedPath>(), nested) {
            // Behind a fallback the matched path is relative to the nest point.
            (Some(p), Some(n)) if !p.as_str().starts_with(n) => Some(format!("{n}{}", p.as_str())),
            (Some(p), _) => Some(p.as_str().to_owned()),
            (None, Some(n)) => Some(format!("{n}/*")),
            (None, None) => None,
        };
        if let Some(route) = route {
            let _ = slot.0.set(route);
        }
    }
    next.run(req).await
}

/// The `http.route` value for a matched path: axum's internal placeholders
/// for a nested service or fallback are not a route anyone wrote.
fn usable_route(path: &str) -> Option<&str> {
    (!path.contains("__private__axum")).then_some(path)
}

/// Methods recorded by name; anything else is `_OTHER` (OTel semantic
/// conventions), so a client cannot mint new metric series.
fn method_label(m: &Method) -> &'static str {
    match *m {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::PATCH => "PATCH",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        _ => match m.as_str() {
            "LIST" => "LIST", // Vault's own verb
            _ => "_OTHER",
        },
    }
}

/// The route pattern a request was recorded under, left on the response by
/// [`http_server_span`] (for tests and outer layers; holds no request data).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRoute(pub String);

/// Middleware: one server span per inbound request, continuing the caller's
/// trace when it sent a W3C `traceparent`, plus the
/// `http.server.request.duration` histogram. Records the method, the matched
/// route pattern and the status code, nothing else of the request.
pub async fn http_server_span(mut req: Request, next: Next) -> Response {
    let method = method_label(req.method());
    let outer_route = req
        .extensions()
        .get::<MatchedPath>()
        .and_then(|p| usable_route(p.as_str()))
        .map(str::to_owned);
    let slot = RouteSlot::default();
    req.extensions_mut().insert(slot.clone());

    let parent = extract_context(req.headers());
    let span = tracing::info_span!(
        target: SPAN_TARGET,
        "http.request",
        otel.name = tracing::field::Empty,
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
        http.request.method = method,
        http.route = tracing::field::Empty,
        http.response.status_code = tracing::field::Empty,
    );
    let _ = span.set_parent(parent);

    let start = Instant::now();
    let mut resp = next.run(req).instrument(span.clone()).await;
    let elapsed = start.elapsed().as_secs_f64();

    let route = slot
        .0
        .get()
        .and_then(|r| usable_route(r))
        .map(str::to_owned)
        .or(outer_route)
        .unwrap_or_else(|| "unmatched".to_string());
    let status = resp.status().as_u16();
    span.record("otel.name", format!("{method} {route}"));
    span.record("http.route", route.as_str());
    span.record("http.response.status_code", status);
    if resp.status().is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    instruments().http_duration.record(
        elapsed,
        &[
            KeyValue::new("http.request.method", method),
            KeyValue::new("http.route", route.clone()),
            KeyValue::new("http.response.status_code", i64::from(status)),
        ],
    );
    resp.extensions_mut().insert(HttpRoute(route));
    resp
}

// ── Propagation ───────────────────────────────────────────────────────────────

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

struct HeaderInjector<'a>(&'a mut HeaderMap);

impl Injector for HeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(key.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            self.0.insert(name, value);
        }
    }
}

/// The trace context a caller sent (`traceparent`/`tracestate`), as read by
/// the global propagator. Empty when telemetry is off or nothing was sent.
pub fn extract_context(headers: &HeaderMap) -> opentelemetry::Context {
    global::get_text_map_propagator(|p| p.extract(&HeaderExtractor(headers)))
}

/// Headers that carry the current span's trace context to a service we call.
/// Empty when telemetry is off. Add with `RequestBuilder::headers`.
pub fn trace_headers() -> HeaderMap {
    let cx = tracing::Span::current().context();
    let mut headers = HeaderMap::new();
    global::get_text_map_propagator(|p| p.inject_context(&cx, &mut HeaderInjector(&mut headers)));
    headers
}

// ── Errors ────────────────────────────────────────────────────────────────────

/// An error and all its sources, `outer: inner: root`, for logging error types
/// that are not `anyhow` (which does this itself with `{:#}`).
pub fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(src) = cur {
        let msg = src.to_string();
        // Some errors repeat their source in their own message.
        if !out.ends_with(&msg) {
            out.push_str(": ");
            out.push_str(&msg);
        }
        cur = src.source();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::StatusCode, routing::get, Router};
    use opentelemetry::trace::TraceContextExt;
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use tower::ServiceExt;

    #[test]
    fn otlp_signal_url_appends_the_signal_path() {
        assert_eq!(
            otlp_signal_url("http://localhost:4318", "metrics"),
            "http://localhost:4318/v1/metrics"
        );
        assert_eq!(
            otlp_signal_url("http://c:4318/", "traces"),
            "http://c:4318/v1/traces"
        );
        assert_eq!(
            otlp_signal_url("http://c:4318/v1/logs", "logs"),
            "http://c:4318/v1/logs"
        );
    }

    #[test]
    fn traceparent_is_extracted() {
        global::set_text_map_propagator(TraceContextPropagator::new());
        let mut h = HeaderMap::new();
        h.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let cx = extract_context(&h);
        let sc = cx.span().span_context().clone();
        assert!(sc.is_valid() && sc.is_remote());
        assert_eq!(
            sc.trace_id().to_string(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(sc.span_id().to_string(), "00f067aa0ba902b7");
        assert!(!extract_context(&HeaderMap::new())
            .span()
            .span_context()
            .is_valid());
    }

    #[test]
    fn error_chain_includes_every_source() {
        let e = anyhow::anyhow!("root cause")
            .context("middle")
            .context("outer");
        let e: &(dyn std::error::Error + 'static) = e.as_ref();
        assert_eq!(error_chain(e), "outer: middle: root cause");
    }

    #[test]
    fn login_responses_are_classified() {
        let resp = |status: StatusCode, location: Option<&'static str>| {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = status;
            if let Some(l) = location {
                r.headers_mut()
                    .insert(axum::http::header::LOCATION, HeaderValue::from_static(l));
            }
            r
        };
        use AuthResult::*;
        assert_eq!(
            AuthResult::from_response(&resp(StatusCode::OK, None)),
            Success
        );
        assert_eq!(
            AuthResult::from_response(&resp(StatusCode::UNAUTHORIZED, None)),
            Failure
        );
        assert_eq!(
            AuthResult::from_response(&resp(StatusCode::TOO_MANY_REQUESTS, None)),
            RateLimited
        );
        assert_eq!(
            AuthResult::from_response(&resp(StatusCode::INTERNAL_SERVER_ERROR, None)),
            Error
        );
        assert_eq!(
            AuthResult::from_response(&resp(StatusCode::SEE_OTHER, Some("/ui/"))),
            Success
        );
        assert_eq!(
            AuthResult::from_response(&resp(
                StatusCode::SEE_OTHER,
                Some("/ui/login?oidc_error=denied")
            )),
            Failure
        );
    }

    #[test]
    fn unknown_methods_are_bucketed() {
        assert_eq!(method_label(&Method::GET), "GET");
        assert_eq!(method_label(&Method::from_bytes(b"LIST").unwrap()), "LIST");
        assert_eq!(
            method_label(&Method::from_bytes(b"BREW").unwrap()),
            "_OTHER"
        );
    }

    /// The route recorded is the pattern, including for routes behind a
    /// nested `fallback_service` like the Vault API's, never the raw path.
    #[tokio::test]
    async fn route_pattern_is_found_behind_a_fallback_service() {
        let inner = Router::new()
            .route("/:mount/data/*path", get(|| async { "ok" }))
            .route_layer(axum::middleware::from_fn(record_route));
        let nested = Router::new()
            .route("/sys/health", get(|| async { "ok" }))
            .fallback_service(inner);
        let ui = Router::new()
            .fallback(|| async { "ui" })
            .layer(axum::middleware::from_fn(record_route));
        let app = Router::new()
            .nest("/v1", nested)
            .nest("/ui", ui)
            .route("/gcp/secrets/:name", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(http_server_span));

        for (uri, want) in [
            ("/v1/secret/data/team/db-password", "/v1/:mount/data/*path"),
            ("/v1/sys/health", "/v1/sys/health"),
            ("/gcp/secrets/api-key", "/gcp/secrets/:name"),
            ("/ui/assets/app.js", "/ui/*"),
            ("/nowhere", "unmatched"),
        ] {
            let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.extensions().get::<HttpRoute>(),
                Some(&HttpRoute(want.to_string())),
                "{uri}"
            );
        }
    }
}
