//! /api/v1/auth/oidc/{id}/… — "Sign in with Kith" (and other OIDC providers).
//!
//! `start` redirects the browser to the provider; `callback` is where the provider
//! sends it back. The browser ends up on the web UI's login page, either signed in
//! (`?oidc=ok`, session cookie set) or with `?oidc_error=<code>`.
//!
//! The provider has already authenticated the user (for Kith: a passkey, with an
//! `acr` saying how strong), so there is no second TOTP prompt here. An account
//! whose TOTP is enabled can still demand it on the password route. How strong the
//! provider's login must be is `acr_values`, and the callback refuses an ID token
//! whose `acr` falls short of it.
use axum::{
    extract::{Path, Query, State},
    http::{
        header::{CACHE_CONTROL, LOCATION, SET_COOKIE},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use super::audit::{self, Actor, Target};
use super::router::NativeState;
use crate::api::vault::auth::{cookie_value, request_is_https, session_cookie};
use crate::auth::grants;
use crate::auth::oidc::{random_token, OidcIdentity, OidcProvider};

/// Binds a login to the browser that started it (defeats login CSRF: an attacker
/// cannot make a victim's browser finish the attacker's flow).
const FLOW_COOKIE: &str = "secretd_oidc";
const FLOW_COOKIE_PATH: &str = "/api/v1/auth/oidc";

/// Session lifetime when roles are managed here (7 days).
const LOCAL_SESSION_SECS: u32 = 7 * 86400;
/// Session lifetime when roles come from the provider and it sets no `session_ttl`:
/// one hour. The org's policy normally sets the length.
const MAPPED_SESSION_SECS: u32 = 3600;

fn flow_cookie(state: &str, max_age: u32, secure: bool) -> HeaderValue {
    // Lax, not Strict: the provider redirects back with a cross-site navigation.
    let mut c = format!(
        "{FLOW_COOKIE}={state}; HttpOnly; SameSite=Lax; Path={FLOW_COOKIE_PATH}; Max-Age={max_age}"
    );
    if secure {
        c.push_str("; Secure");
    }
    HeaderValue::from_str(&c).expect("state is base64url")
}

fn redirect(to: &str) -> Response {
    let mut r = StatusCode::FOUND.into_response();
    r.headers_mut()
        .insert(LOCATION, HeaderValue::from_str(to).expect("static path"));
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn fail(code: &str, secure: bool) -> Response {
    let mut r = redirect(&format!("/ui/login?oidc_error={code}"));
    r.headers_mut()
        .append(SET_COOKIE, flow_cookie("", 0, secure));
    r
}

// ── GET /api/v1/auth/oidc/:id/start ───────────────────────────────────────────

pub async fn start(State(s): State<NativeState>, Path(id): Path<String>) -> Response {
    let Some(p) = s.oidc.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (state, nonce, verifier) = (random_token(), random_token(), random_token());
    let url = match p.authorization_url(&state, &nonce, &verifier).await {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("oidc[{id}]: cannot start login: {e:#}");
            return fail("unavailable", p.secure());
        }
    };
    s.oidc.flows.insert(state.clone(), &id, verifier, nonce);
    let mut r = redirect(&url);
    r.headers_mut()
        .append(SET_COOKIE, flow_cookie(&state, 600, p.secure()));
    r
}

// ── GET /api/v1/auth/oidc/:id/callback ────────────────────────────────────────

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(s): State<NativeState>,
    Path(id): Path<String>,
    Query(q): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(p) = s.oidc.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let secure = p.secure();

    // `state` must be one we issued, for this provider, and the same browser must
    // have started it. Taking it removes it: a callback URL cannot be replayed.
    let Some(state) = q.state.as_deref() else {
        return fail("failed", secure);
    };
    let flow = s.oidc.flows.take(state);
    let bound = cookie_value(&headers, FLOW_COOKIE).is_some_and(|c| c == state);
    let Some(flow) = flow.filter(|f| bound && f.provider == id) else {
        return fail("expired", secure);
    };
    if let Some(e) = &q.error {
        // access_denied, login_required, ...; never echo the provider's text.
        tracing::info!("oidc[{id}]: provider returned error={e}");
        return fail("denied", secure);
    }
    let Some(code) = q.code.as_deref() else {
        return fail("failed", secure);
    };

    let identity = match p.complete(code, &flow.verifier, &flow.nonce).await {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!("oidc[{id}]: login rejected: {e:#}");
            return fail("failed", secure);
        }
    };

    // The provider was asked for a minimum assurance level, but the request went
    // through the browser: only the signed `acr` says what the login really was.
    if !p.acr_ok(&identity) {
        tracing::info!(
            "oidc[{id}]: {} refused: acr {:?} does not meet the required {:?}",
            identity.subject,
            identity.acr,
            p.config().acr_values
        );
        return fail("weak_login", secure);
    }

    // With a role map, membership at the provider is checked on every login.
    let role_map = &p.config().role_map;
    let mapped = identity.mapped_roles(role_map);
    // A member with no mapped role still gets in when one of their groups has folders.
    let group_granted = match grants::any_group_granted(&s.pool, &identity.groups).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("oidc[{id}]: database error: {e}");
            return fail("failed", secure);
        }
    };
    if !role_map.is_empty() && mapped.is_empty() && !group_granted {
        tracing::info!(
            "oidc[{id}]: {} refused: no mapped role (provider roles: {:?})",
            identity.subject,
            identity.roles
        );
        return fail("not_member", secure);
    }

    let (user_id, org_id, email, linked) = match resolve_user(&s.pool, &p, &identity).await {
        Ok(u) => u,
        Err(Resolve::Refused(code)) => {
            tracing::info!("oidc[{id}]: {} refused: {code}", identity.subject);
            return fail(code, secure);
        }
        Err(Resolve::Db(e)) => {
            tracing::error!("oidc[{id}]: database error: {e}");
            return fail("failed", secure);
        }
    };

    // Folder grants: the person's own and their groups'. Without a mapped role and
    // without a grant, a provider member is not let in.
    let folder_rules = match grants::grant_rules(&s.pool, org_id, user_id, &identity.groups).await {
        Ok(rules) => rules,
        Err(e) => {
            tracing::error!("oidc[{id}]: database error: {e}");
            return fail("failed", secure);
        }
    };
    if !role_map.is_empty() && mapped.is_empty() && folder_rules.is_empty() {
        tracing::info!(
            "oidc[{id}]: {} refused: no mapped role or grant",
            identity.subject
        );
        return fail("not_member", secure);
    }
    // The groups this sign-in carries replace the last ones, so a group the provider
    // dropped stops counting for folder changes from now on.
    if let Err(e) = grants::record_groups(&s.pool, user_id, &identity.groups).await {
        tracing::error!("oidc[{id}]: database error: {e}");
        return fail("failed", secure);
    }

    // Mapped roles replace local ones and expire sooner, so removing someone at the
    // provider takes effect within hours.
    let (mut roles, ttl) = if role_map.is_empty() {
        let local = super::auth::fetch_roles(&s.pool, user_id, org_id)
            .await
            .unwrap_or_default();
        (local, LOCAL_SESSION_SECS)
    } else {
        // The org's policy sets the length (the `session_ttl` claim) when it can.
        (mapped, identity.session_secs.unwrap_or(MAPPED_SESSION_SECS))
    };
    roles.extend(folder_rules);
    roles.push(grants::personal_rule(user_id));
    let token = match s
        .sessions
        .issue(user_id, org_id, &email, roles, true, i64::from(ttl))
    {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("oidc[{id}]: cannot issue session: {e}");
            return fail("failed", secure);
        }
    };
    let Some(cookie) = session_cookie(&token, ttl, secure || request_is_https(&headers)) else {
        return fail("failed", secure);
    };
    let target = || Target {
        kind: "user",
        id: Some(user_id),
        name: Some(&email),
    };
    if linked {
        // An account now answers to this external identity: the one step where the
        // provider's word (a verified email, or a mapped role) decides who someone is.
        audit::record(
            &s.pool,
            Some(org_id),
            Actor::user(user_id, &email),
            "auth.identity_linked",
            target(),
            serde_json::json!({
                "provider": id, "issuer": identity.issuer, "subject": identity.subject,
            }),
        )
        .await;
    }
    audit::record(
        &s.pool,
        Some(org_id),
        Actor::user(user_id, &email),
        "auth.login",
        target(),
        serde_json::json!({ "provider": id, "acr": identity.acr }),
    )
    .await;
    let mut r = redirect("/ui/login?oidc=ok");
    r.headers_mut().append(SET_COOKIE, cookie);
    r.headers_mut()
        .append(SET_COOKIE, flow_cookie("", 0, secure));
    r
}

// ── identity → local user ─────────────────────────────────────────────────────

enum Resolve {
    /// The login is fine but not allowed in; the code goes to the login page.
    Refused(&'static str),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for Resolve {
    fn from(e: sqlx::Error) -> Self {
        Resolve::Db(e)
    }
}

/// Find (or, if allowed, create) the local user for a verified identity.
///
/// 1. `(issuer, sub)` already linked: that user. A deactivated user stays out.
/// 2. Otherwise a **verified** email that matches an active user links the
///    identity to them. From then on the provider's `sub` is what counts, so a
///    later email change at the provider cannot move the login to someone else.
/// 3. Otherwise, with `auto_provision`, a verified email creates a user with no
///    roles. Without it, the login is refused: users are invited by an admin.
///
/// With a `role_map`, membership at the provider is the invitation (the caller has
/// already checked it), so no email is needed: an identity without a verified one
/// gets its own account under a placeholder address and never links by email.
async fn resolve_user(
    pool: &sqlx::PgPool,
    p: &OidcProvider,
    id: &OidcIdentity,
) -> Result<(Uuid, Uuid, String, bool), Resolve> {
    let linked = sqlx::query(
        "SELECT u.id, u.org_id, u.email, u.is_active
         FROM external_identities e JOIN users u ON u.id = e.user_id
         WHERE e.issuer = $1 AND e.subject = $2",
    )
    .bind(&id.issuer)
    .bind(&id.subject)
    .fetch_optional(pool)
    .await?;
    if let Some(r) = linked {
        if !r.get::<bool, _>("is_active") {
            return Err(Resolve::Refused("denied"));
        }
        return finish(
            pool,
            r.get("id"),
            r.get("org_id"),
            r.get("email"),
            id,
            false,
        )
        .await;
    }

    let gated = !p.config().role_map.is_empty();
    let email = match id.email.as_deref() {
        Some(e) if id.email_verified => e.to_string(),
        _ if gated => placeholder_email(id),
        Some(_) => return Err(Resolve::Refused("unverified_email")),
        None => return Err(Resolve::Refused("no_account")),
    };

    // Addresses are compared without regard to case on both sides. Two accounts whose
    // addresses differ only in case cannot be told apart this way, so neither is
    // picked: linking one of them at random could hand over the wrong account.
    let mut matches = sqlx::query(
        "SELECT id, org_id, email, is_active FROM users WHERE lower(email) = lower($1) LIMIT 2",
    )
    .bind(&email)
    .fetch_all(pool)
    .await?;
    if matches.len() > 1 {
        tracing::warn!("OpenID Connect login refused: more than one account matches {email:?}");
        return Err(Resolve::Refused("ambiguous_account"));
    }
    if let Some(r) = matches.pop() {
        if !r.get::<bool, _>("is_active") {
            return Err(Resolve::Refused("denied"));
        }
        return finish(pool, r.get("id"), r.get("org_id"), r.get("email"), id, true).await;
    }

    if !p.config().auto_provision && !gated {
        return Err(Resolve::Refused("no_account"));
    }
    let org_id: Uuid = match p.config().org.as_deref() {
        Some(slug) => {
            match sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
                .bind(slug)
                .fetch_optional(pool)
                .await?
            {
                Some(id) => id,
                None => {
                    tracing::error!("SECRETD_KITH_ORG {slug:?} matches no organization");
                    return Err(Resolve::Refused("no_account"));
                }
            }
        }
        None => {
            sqlx::query_scalar("SELECT id FROM organizations ORDER BY created_at LIMIT 1")
                .fetch_one(pool)
                .await?
        }
    };
    let row = sqlx::query(
        "INSERT INTO users (org_id, email, display_name) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(org_id)
    .bind(&email)
    .bind(&id.name)
    .fetch_one(pool)
    .await?;
    finish(pool, row.get("id"), org_id, email, id, true).await
}

/// A stable, undeliverable address for an identity that has no verified email
/// (`users.email` is required and unique). `.invalid` is reserved by RFC 2606.
fn placeholder_email(id: &OidcIdentity) -> String {
    let digest = Sha256::digest(format!("{}\n{}", id.issuer, id.subject).as_bytes());
    let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("{hex}@oidc.invalid")
}

/// Record the link (when new) and the login time.
async fn finish(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    org_id: Uuid,
    email: String,
    id: &OidcIdentity,
    link: bool,
) -> Result<(Uuid, Uuid, String, bool), Resolve> {
    if link {
        // A concurrent first login for the same identity is harmless.
        sqlx::query(
            "INSERT INTO external_identities (user_id, issuer, subject) VALUES ($1, $2, $3)
             ON CONFLICT (issuer, subject) DO NOTHING",
        )
        .bind(user_id)
        .bind(&id.issuer)
        .bind(&id.subject)
        .execute(pool)
        .await?;
    }
    sqlx::query(
        "UPDATE external_identities SET last_login_at = NOW() WHERE issuer = $1 AND subject = $2",
    )
    .bind(&id.issuer)
    .bind(&id.subject)
    .execute(pool)
    .await?;
    sqlx::query("UPDATE users SET last_login_at = NOW() WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok((user_id, org_id, email, link))
}
