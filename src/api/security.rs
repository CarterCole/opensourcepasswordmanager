//! Browser-facing hardening applied to every response: security headers, and
//! cross-origin access that is off unless origins are listed.
use axum::{
    extract::Request,
    http::{
        header::{
            HeaderName, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY,
            STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
        },
        HeaderValue, Method,
    },
    middleware::Next,
    response::Response,
};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

/// What a page served by secretd may load: only its own scripts, styles and data.
/// Inline styles are allowed (the UI library sets them), inline scripts are not, so
/// injected markup cannot run code or send a secret to another site.
const HTML_CSP: &str = "default-src 'self'; img-src 'self' data:; \
     style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; \
     form-action 'self'; frame-ancestors 'none'";
/// API responses are data, never documents: nothing in them may load or run.
const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'";

/// Middleware: add the security headers a browser needs to treat responses safely.
///
/// - no MIME sniffing, no framing (clickjacking), no `Referer` leaving the site;
/// - a Content-Security-Policy (strict for pages, deny-all for API responses);
/// - `Cache-Control: no-store` on everything but the UI's hashed static assets, so
///   secrets are not kept in browser or proxy caches;
/// - HSTS when the request arrived over HTTPS (as the TLS proxy reports it).
///
/// A header the handler already set is left alone.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let https = crate::api::vault::auth::request_is_https(req.headers());
    let cacheable = req.uri().path().starts_with("/ui/assets/");
    let mut resp = next.run(req).await;

    let is_html = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    let mut defaults: Vec<(HeaderName, &'static str)> = vec![
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (X_FRAME_OPTIONS, "DENY"),
        (REFERRER_POLICY, "no-referrer"),
        (
            CONTENT_SECURITY_POLICY,
            if is_html { HTML_CSP } else { API_CSP },
        ),
    ];
    if !cacheable {
        defaults.push((CACHE_CONTROL, "no-store"));
    }
    if https {
        defaults.push((STRICT_TRANSPORT_SECURITY, "max-age=31536000"));
    }
    let headers = resp.headers_mut();
    for (name, value) in defaults {
        if !headers.contains_key(&name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    }
    resp
}

/// Cross-origin access for the listed origins only, or `None` when there are none:
/// then no CORS headers are sent at all and browsers keep other sites' scripts away
/// from the API. Credentials (the session cookie) are never allowed cross-origin.
pub fn cors_layer(origins: &[String]) -> Option<CorsLayer> {
    let allowed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    if allowed.is_empty() {
        return None;
    }
    Some(
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(allowed))
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
            ])
            .allow_headers(Any),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::StatusCode, middleware, response::Html, routing::get, Router};
    use tower::ServiceExt;

    fn app(origins: &[&str]) -> Router {
        let origins: Vec<String> = origins.iter().map(|o| o.to_string()).collect();
        let mut app = Router::new()
            .route("/v1/secret/data/x", get(|| async { "{}" }))
            .route("/ui/login", get(|| async { Html("<p>hi</p>") }))
            .route("/ui/assets/app.js", get(|| async { "js" }))
            .layer(middleware::from_fn(security_headers));
        if let Some(cors) = cors_layer(&origins) {
            app = app.layer(cors);
        }
        app
    }

    async fn get_from(app: Router, uri: &str, extra: &[(&str, &str)]) -> Response {
        let mut req = axum::http::Request::builder().uri(uri);
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
    }

    fn header<'a>(r: &'a Response, name: &str) -> Option<&'a str> {
        r.headers().get(name).and_then(|v| v.to_str().ok())
    }

    #[tokio::test]
    async fn responses_carry_security_headers() {
        let api = get_from(app(&[]), "/v1/secret/data/x", &[]).await;
        assert_eq!(api.status(), StatusCode::OK);
        assert_eq!(header(&api, "x-content-type-options"), Some("nosniff"));
        assert_eq!(header(&api, "x-frame-options"), Some("DENY"));
        assert_eq!(header(&api, "referrer-policy"), Some("no-referrer"));
        assert_eq!(header(&api, "cache-control"), Some("no-store"));
        assert_eq!(header(&api, "content-security-policy"), Some(API_CSP));
        assert_eq!(header(&api, "strict-transport-security"), None);

        let page = get_from(app(&[]), "/ui/login", &[("X-Forwarded-Proto", "https")]).await;
        let csp = header(&page, "content-security-policy").unwrap();
        assert!(csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"));
        assert!(
            !csp.contains("script-src") && !csp.contains("https:"),
            "{csp}"
        );
        assert_eq!(
            header(&page, "strict-transport-security"),
            Some("max-age=31536000")
        );

        let asset = get_from(app(&[]), "/ui/assets/app.js", &[]).await;
        assert_eq!(header(&asset, "cache-control"), None);
        assert_eq!(header(&asset, "x-content-type-options"), Some("nosniff"));
    }

    #[tokio::test]
    async fn cross_origin_access_is_off_unless_listed() {
        let from = [("Origin", "https://evil.example")];
        // Nothing configured: no CORS headers, so a browser blocks the other site.
        let r = get_from(app(&[]), "/v1/secret/data/x", &from).await;
        assert_eq!(header(&r, "access-control-allow-origin"), None);

        // Configured: only the listed origin is answered, and never with credentials.
        let allowed = ["https://admin.example"];
        let r = get_from(app(&allowed), "/v1/secret/data/x", &from).await;
        assert_eq!(header(&r, "access-control-allow-origin"), None);
        let r = get_from(
            app(&allowed),
            "/v1/secret/data/x",
            &[("Origin", "https://admin.example")],
        )
        .await;
        assert_eq!(
            header(&r, "access-control-allow-origin"),
            Some("https://admin.example")
        );
        assert_eq!(header(&r, "access-control-allow-credentials"), None);
    }
}
