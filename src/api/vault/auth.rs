//! Vault token authentication middleware.
use crate::db::ApiKey;
use axum::{
    extract::{Request, State},
    http::{header::SET_COOKIE, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

/// Claims extracted from a valid Vault token
#[derive(Clone, Debug)]
pub struct VaultClaims {
    pub token: String,
    pub org_id: Uuid,
    pub user_id: Option<Uuid>,
    pub api_key: Option<ApiKey>,
    /// Namespace the token was issued in ("" = root); limits where it may be used.
    pub token_ns: String,
    /// Namespace this request resolved to ("" = root). Set by `resolve_namespace`.
    pub namespace: String,
    /// Policies this token carries, used for per-path capability checks.
    pub policies: Vec<String>,
    /// When this credential stops working by itself (Unix seconds); `None` = never.
    /// A token created from it may not outlive it.
    pub expires_at: Option<i64>,
    /// What kind of credential this is, for the audit log: `root` (the dev root
    /// token), `api_key`, or `token` (a session or a created token; `user_id` is then
    /// the user or API key behind it).
    pub actor_type: &'static str,
}

/// Shared state available to vault handlers
#[derive(Clone)]
pub struct VaultState {
    pub store: Arc<crate::core::SecretStore>,
    pub db: Arc<dyn crate::db::SecretBackend>,
    /// Root token for dev mode (if set, bypasses DB lookup)
    pub dev_root_token: Option<String>,
    pub default_org_id: Uuid,
    pub default_env_id: Uuid,
    /// Postgres pool for API key lookups (None in SQLite/dev mode)
    pub pg_pool: Option<sqlx::PgPool>,
    /// JWT session service for issuing/validating child tokens
    pub sessions: Arc<crate::auth::SessionService>,
}

impl VaultState {
    /// Record what `claims` did in the audit log.
    ///
    /// Best effort: the action has already happened (or been refused) when this is
    /// called, so a failure to write the entry is logged and does not change the
    /// response.
    pub async fn audit(
        &self,
        claims: &VaultClaims,
        action: &str,
        resource_type: &str,
        resource_id: Option<Uuid>,
        resource_name: &str,
        metadata: serde_json::Value,
    ) {
        if let Err(e) = self
            .db
            .write_audit(
                Some(claims.org_id),
                claims.user_id,
                claims.actor_type,
                None,
                action,
                Some(resource_type),
                resource_id,
                Some(resource_name),
                None,
                metadata,
            )
            .await
        {
            tracing::error!("audit log: could not record {action} on {resource_name}: {e}");
        }
    }
}

/// Name of the httpOnly session cookie set by the web UI login.
pub const SESSION_COOKIE: &str = "secretd_token";

pub fn extract_vault_token(headers: &HeaderMap) -> Option<String> {
    // Header-based clients (SDKs, CLI) first.
    if let Some(v) = headers
        .get("X-Vault-Token")
        .or_else(|| headers.get("Authorization"))
        .and_then(|v| v.to_str().ok())
    {
        let t = v.trim_start_matches("Bearer ").trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    // Browser clients: the httpOnly session cookie.
    cookie_value(headers, SESSION_COOKIE)
}

/// Read a single cookie value out of the `Cookie` request header.
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Validate a raw token and, if accepted, return the claims it grants.
/// Shared by the auth middleware and the cookie-login endpoint.
pub async fn authenticate_token(state: &VaultState, token: &str) -> Option<VaultClaims> {
    if token.is_empty() {
        return None;
    }
    // Dev root token — full access.
    if let Some(ref root) = state.dev_root_token {
        if crate::auth::constant_time_eq(token.as_bytes(), root.as_bytes()) {
            return Some(VaultClaims {
                token: token.to_string(),
                org_id: state.default_org_id,
                user_id: None,
                api_key: None,
                token_ns: String::new(),
                namespace: String::new(),
                policies: vec!["root".to_string()],
                expires_at: None,
                actor_type: "root",
            });
        }
    }
    // JWT child token (issued by /auth/token/create or human login) — the token's
    // roles/policies claim governs what it can do. No roles means no access.
    if let Ok(jwt) = state.sessions.validate(token) {
        // A deactivated user's sessions, tokens made by them or by a revoked API key,
        // and sessions cut off by a folder-grant change stop working at once rather
        // than when they expire.
        if let Some(ref pool) = state.pg_pool {
            if !crate::auth::session::subject_is_live(pool, &jwt.sub, jwt.iat).await {
                return None;
            }
        }
        if let Ok(org_id) = Uuid::parse_str(&jwt.org) {
            return Some(VaultClaims {
                token: token.to_string(),
                org_id,
                user_id: Uuid::parse_str(&jwt.sub).ok(),
                api_key: None,
                token_ns: jwt.ns.clone(),
                namespace: String::new(),
                policies: jwt.roles,
                expires_at: i64::try_from(jwt.exp).ok(),
                actor_type: "token",
            });
        }
    }
    // API key (Postgres only) — the key's role, narrowed by its scopes, becomes its
    // policy; a namespace scope confines it as a token issued there would be.
    if let Some(ref pool) = state.pg_pool {
        if let Ok(resolved) = crate::api::native::keys::resolve_api_key(pool, token).await {
            let policies = resolved.policies();
            return Some(VaultClaims {
                token: token.to_string(),
                org_id: resolved.org_id,
                user_id: Some(resolved.key_id),
                api_key: None,
                token_ns: resolved.scope.namespace().to_string(),
                namespace: String::new(),
                policies,
                expires_at: resolved.expires_at.map(|t| t.timestamp()),
                actor_type: "api_key",
            });
        }
    }
    None
}

/// Middleware: require a valid token (header or session cookie).
pub async fn require_vault_token(
    State(state): State<VaultState>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = match extract_vault_token(req.headers()) {
        Some(t) if !t.is_empty() => t,
        _ => {
            return crate::api::vault::error::VaultError::resp(
                StatusCode::FORBIDDEN,
                "missing client token",
            )
        }
    };

    match authenticate_token(&state, &token).await {
        Some(claims) => {
            req.extensions_mut().insert(claims);
            next.run(req).await
        }
        None => crate::api::vault::error::VaultError::resp(StatusCode::FORBIDDEN, "invalid token"),
    }
}

// ── Cookie session (web UI) ──────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CookieLoginBody {
    pub token: String,
}

/// True when the original request reached us over HTTPS (directly or via a
/// TLS-terminating proxy that sets `X-Forwarded-Proto`).
pub fn request_is_https(headers: &HeaderMap) -> bool {
    headers
        .get("X-Forwarded-Proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

pub fn session_cookie(token: &str, max_age: u32, secure: bool) -> Option<HeaderValue> {
    // HttpOnly: unreadable by JS (defeats XSS token theft).
    // SameSite=Strict: never sent on cross-site requests (CSRF defence).
    let mut c =
        format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}");
    if secure {
        c.push_str("; Secure");
    }
    HeaderValue::from_str(&c).ok()
}

/// POST /v1/auth/cookie/login — exchange a token for an httpOnly session cookie.
/// The browser then authenticates by cookie, so the token never touches JS
/// storage. The token is validated here before any cookie is set.
pub async fn cookie_login(
    State(state): State<VaultState>,
    headers: HeaderMap,
    Json(body): Json<CookieLoginBody>,
) -> Response {
    let token = body.token.trim();
    if authenticate_token(&state, token).await.is_none() {
        return crate::api::vault::error::VaultError::resp(
            StatusCode::UNAUTHORIZED,
            "invalid token",
        );
    }
    let Some(cookie) = session_cookie(token, 604800, request_is_https(&headers)) else {
        return crate::api::vault::error::VaultError::resp(
            StatusCode::BAD_REQUEST,
            "token not storable in a cookie",
        );
    };
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut().insert(SET_COOKIE, cookie);
    resp
}

/// POST /v1/auth/cookie/logout — clear the session cookie.
pub async fn cookie_logout(headers: HeaderMap) -> Response {
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Some(cookie) = session_cookie("", 0, request_is_https(&headers)) {
        resp.headers_mut().insert(SET_COOKIE, cookie);
    }
    resp
}

// ── Policy enforcement ────────────────────────────────────────────────────────

/// Middleware (runs after auth + namespace resolution): enforce the token's
/// policies for the operation implied by the method and path. A token with no
/// policies is refused everywhere. Changing namespaces needs owner/admin, and
/// seeing them needs read access to everything. Other `sys/*` and `auth/*`
/// routes are not gated, and `token/create` separately restricts delegated
/// policies to a subset.
pub async fn enforce_policy(State(state): State<VaultState>, req: Request, next: Next) -> Response {
    use crate::auth::policy::{allows, covers_default, is_root, Capability};

    let Some(claims) = req.extensions().get::<VaultClaims>().cloned() else {
        return crate::api::vault::error::VaultError::resp(StatusCode::FORBIDDEN, "invalid token");
    };
    if claims.policies.is_empty() {
        let (mount, rest) = mount_and_rest(req.uri().path());
        return refuse(
            &state,
            &claims,
            &mount,
            &rest,
            "",
            "no_roles",
            "permission denied: token has no roles",
        )
        .await;
    }

    // The router answers HEAD with the GET handler, so it is gated as one.
    let method = match req.method().as_str() {
        "HEAD" => "GET".to_string(),
        m => m.to_string(),
    };
    let path = req.uri().path().to_string();
    // Read `list` exactly as the handler's query parser does: a substring test took
    // `?xlist=true` for a listing, which the handler then served as a metadata read.
    let is_list = req.uri().query().is_some_and(|q| {
        url::form_urlencoded::parse(q.as_bytes()).any(|(k, v)| k == "list" && v == "true")
    });
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut attempt: Option<SecretAttempt> = None;

    if segs.starts_with(&["sys", "namespaces"]) {
        let allowed = if method == "GET" {
            covers_default(&claims.policies)
        } else {
            is_root(&claims.policies)
        };
        if !allowed {
            return crate::api::vault::error::VaultError::resp(
                StatusCode::FORBIDDEN,
                "permission denied: token policy does not allow this operation",
            );
        }
    } else if segs.len() >= 2 {
        let mount = segs[0];
        let op = segs[1];
        let rest = segs.get(2..).map(|s| s.join("/")).unwrap_or_default();
        let target = format!("{mount}/{rest}");

        let cap = match (op, method.as_str()) {
            ("data", "GET") => Some(Capability::Read),
            ("data", "POST") | ("data", "PUT") => Some(Capability::Update),
            ("data", "DELETE") => Some(Capability::Delete),
            ("delete", "POST") => Some(Capability::Delete),
            ("undelete", "POST") => Some(Capability::Update),
            ("destroy", "PUT") | ("destroy", "POST") => Some(Capability::Destroy),
            ("metadata", "GET") => {
                if is_list || rest.is_empty() {
                    Some(Capability::List)
                } else {
                    Some(Capability::Read)
                }
            }
            ("metadata", "POST") | ("metadata", "PUT") => Some(Capability::Read),
            // Purges every version, so it is a destroy, not a delete.
            ("metadata", "DELETE") => Some(Capability::Destroy),
            _ => None, // sys/*, auth/*, unknown → no path gate
        };

        if let Some(cap) = cap {
            if !personal_scope_ok(&claims, &target) {
                return refuse(
                    &state,
                    &claims,
                    mount,
                    &rest,
                    cap.name(),
                    "personal_scope",
                    "permission denied: personal secrets belong to their owner",
                )
                .await;
            }
            if !allows(&claims.policies, &target, cap) {
                return refuse(
                    &state,
                    &claims,
                    mount,
                    &rest,
                    cap.name(),
                    "policy",
                    "permission denied: token policy does not allow this operation",
                )
                .await;
            }
            attempt = Some(SecretAttempt {
                mount: mount.to_string(),
                rest: rest.clone(),
                operation: format!("{method} {op}"),
            });
        }
    }

    let response = next.run(req).await;
    // The operation ran and failed: a failed read, a bad request, a server error. A
    // refusal never gets here, so each attempt is logged once.
    if let Some(attempt) = attempt {
        let status = response.status();
        if (status.is_client_error() || status.is_server_error())
            && crate::config::audit_settings().failures
        {
            state
                .audit(
                    &claims,
                    "secret.failed",
                    "secret",
                    None,
                    &attempt.rest,
                    json!({
                        "mount": attempt.mount,
                        "operation": attempt.operation,
                        "status": status.as_u16(),
                    }),
                )
                .await;
        }
    }
    response
}

/// A secret operation that passed the policy check and went on to run.
struct SecretAttempt {
    mount: String,
    rest: String,
    operation: String,
}

/// The mount (first path segment) and the path below its operation (`secret/data/a/b`
/// gives `secret`, `a/b`). Empty for a path too short to name either.
fn mount_and_rest(path: &str) -> (String, String) {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mount = segs.first().copied().unwrap_or("").to_string();
    let rest = segs.get(2..).map(|s| s.join("/")).unwrap_or_default();
    (mount, rest)
}

/// Answer a refused secret access with 403 and record it as `secret.denied`, unless
/// the audit settings turn denials off. `capability` is empty when none applies.
async fn refuse(
    state: &VaultState,
    claims: &VaultClaims,
    mount: &str,
    rest: &str,
    capability: &str,
    reason: &str,
    message: &str,
) -> Response {
    if crate::config::audit_settings().denials {
        state
            .audit(
                claims,
                "secret.denied",
                "secret",
                None,
                rest,
                json!({
                    "mount": mount,
                    "capability": capability,
                    "reason": reason,
                }),
            )
            .await;
    }
    crate::api::vault::error::VaultError::resp(StatusCode::FORBIDDEN, message)
}

/// The personal scope belongs to one person. Only that person's own sign-in, or a
/// token they made, reaches `secret/personal/<their id>/…`: owners and admins are
/// not exempt. The dev root token (no user, root policy) is the one exception.
fn personal_scope_ok(claims: &VaultClaims, target: &str) -> bool {
    use crate::auth::grants::PERSONAL_ROOT;

    let tail = if target == PERSONAL_ROOT {
        ""
    } else {
        match target.strip_prefix(&format!("{PERSONAL_ROOT}/")) {
            Some(tail) => tail,
            None => return true,
        }
    };
    if claims.actor_type == "root" {
        return true;
    }
    let owner = tail.split('/').next().unwrap_or("");
    claims.user_id.is_some_and(|uid| uid.to_string() == owner)
}

#[cfg(test)]
mod personal_scope_tests {
    use super::*;

    fn claims(user: Option<Uuid>, policies: &[&str]) -> VaultClaims {
        VaultClaims {
            token: String::new(),
            org_id: Uuid::nil(),
            user_id: user,
            api_key: None,
            token_ns: String::new(),
            namespace: String::new(),
            policies: policies.iter().map(|p| p.to_string()).collect(),
            expires_at: None,
            actor_type: "token",
        }
    }

    fn root() -> VaultClaims {
        VaultClaims {
            actor_type: "root",
            ..claims(None, &["root"])
        }
    }

    #[test]
    fn only_the_owner_reaches_their_personal_scope() {
        let me = Uuid::new_v4();
        let other = Uuid::new_v4();
        let mine = format!("secret/personal/{me}/db");
        let theirs = format!("secret/personal/{other}/db");
        // Even an org owner is refused someone else's personal secrets.
        let owner = claims(Some(me), &["owner"]);
        assert!(personal_scope_ok(&owner, &mine));
        assert!(!personal_scope_ok(&owner, &theirs));
        assert!(!personal_scope_ok(
            &claims(Some(me), &["owner"]),
            "secret/personal"
        ));
        assert!(!personal_scope_ok(
            &claims(Some(other), &["owner"]),
            &format!("secret/personal/{me}")
        ));
    }

    #[test]
    fn api_keys_and_the_root_token_are_handled_apart() {
        let me = Uuid::new_v4();
        let path = format!("secret/personal/{me}/db");
        // An API key has no user, so it never reaches a personal scope, even as owner.
        let key = VaultClaims {
            actor_type: "api_key",
            ..claims(None, &["owner"])
        };
        assert!(!personal_scope_ok(&key, &path));
        // The dev root token is the one exception.
        assert!(personal_scope_ok(&root(), &path));
        // Everything outside the personal scope is not this check's business.
        assert!(personal_scope_ok(
            &claims(None, &["reader"]),
            "secret/finance/db"
        ));
    }
}

// ── Namespaces ───────────────────────────────────────────────────────────────

/// Names that cannot be namespaces because they are Vault system path prefixes.
pub const RESERVED_NS_NAMES: &[&str] = &["sys", "auth", "identity", "cubbyhole"];

/// Normalise a namespace path: trim slashes, collapse empty segments.
pub fn normalize_ns(raw: &str) -> String {
    raw.split('/')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

pub fn join_ns(base: &str, child: &str) -> String {
    if base.is_empty() {
        child.to_string()
    } else {
        format!("{base}/{child}")
    }
}

/// True if `token_ns` is `ns` itself or one of its ancestors.
pub fn ns_allows(token_ns: &str, ns: &str) -> bool {
    token_ns.is_empty() || ns == token_ns || ns.starts_with(&format!("{token_ns}/"))
}

/// Middleware (runs after auth): resolve the request's namespace from the
/// `X-Vault-Namespace` header plus any leading namespace path segments in the URL
/// (`/team-a/secret/data/x`), rewrite the URI to the namespace-relative path, and
/// reject tokens that don't cover the namespace.
pub async fn resolve_namespace(
    State(state): State<VaultState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(mut claims) = req.extensions().get::<VaultClaims>().cloned() else {
        return crate::api::vault::error::VaultError::resp(StatusCode::FORBIDDEN, "invalid token");
    };

    let mut ns = req
        .headers()
        .get("X-Vault-Namespace")
        .and_then(|v| v.to_str().ok())
        .map(normalize_ns)
        .unwrap_or_default();
    if !ns.is_empty() && state.db.get_namespace(claims.org_id, &ns).await.is_err() {
        return crate::api::vault::error::VaultError::resp(
            StatusCode::NOT_FOUND,
            "namespace not found",
        );
    }

    // Descend through leading path segments that name existing child namespaces,
    // always leaving at least one segment (the mount / sys path) behind.
    let path = req.uri().path().to_string();
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut consumed = 0;
    while consumed + 1 < segs.len() && !RESERVED_NS_NAMES.contains(&segs[consumed]) {
        let cand = join_ns(&ns, segs[consumed]);
        if state.db.get_namespace(claims.org_id, &cand).await.is_err() {
            break;
        }
        ns = cand;
        consumed += 1;
    }

    if consumed > 0 {
        let mut new_path = format!("/{}", segs[consumed..].join("/"));
        if path.ends_with('/') {
            new_path.push('/');
        }
        if let Some(q) = req.uri().query() {
            new_path.push('?');
            new_path.push_str(q);
        }
        let mut parts = req.uri().clone().into_parts();
        match new_path.parse() {
            Ok(pq) => parts.path_and_query = Some(pq),
            Err(_) => return crate::api::vault::error::VaultError::bad_request("invalid path"),
        }
        match axum::http::Uri::from_parts(parts) {
            Ok(u) => *req.uri_mut() = u,
            Err(_) => return crate::api::vault::error::VaultError::bad_request("invalid path"),
        }
    }

    if !ns_allows(&claims.token_ns, &ns) {
        return refuse(
            &state,
            &claims,
            "",
            &ns,
            "",
            "namespace",
            "permission denied",
        )
        .await;
    }
    claims.namespace = ns;
    req.extensions_mut().insert(claims);
    next.run(req).await
}
