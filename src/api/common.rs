//! Shared AppState used by all API compatibility layers.
use axum::http::{HeaderMap, StatusCode};
use std::sync::Arc;

use crate::api::vault::auth::{authenticate_token, ns_allows, VaultState};
use crate::auth::policy::{self, Capability};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<crate::core::SecretStore>,
    pub db: Arc<dyn crate::db::SecretBackend>,
    /// Root token for dev mode — bypasses real auth
    pub dev_root_token: Option<String>,
    pub default_org_id: uuid::Uuid,
    pub default_env_id: uuid::Uuid,
    /// Postgres pool for API key lookups (None in SQLite/dev mode)
    pub pg_pool: Option<sqlx::PgPool>,
    /// JWT session service — used to validate child tokens
    pub sessions: Arc<crate::auth::SessionService>,
}

impl AppState {
    /// The same backend seen by the Vault API, so both authenticate alike.
    fn vault_state(&self) -> VaultState {
        VaultState {
            store: self.store.clone(),
            db: self.db.clone(),
            dev_root_token: self.dev_root_token.clone(),
            default_org_id: self.default_org_id,
            default_env_id: self.default_env_id,
            pg_pool: self.pg_pool.clone(),
            sessions: self.sessions.clone(),
        }
    }
}

impl AppState {
    /// Record a shim operation on a secret in the audit log, the same way the Vault
    /// API does: `action` is `secret.read`, `secret.write`, `secret.delete`, ...;
    /// `resource_name` is the secret's stored folder and name (`/app/db`), or the
    /// folder for a listing; `metadata` says which API it came through. Best effort
    /// (see [`VaultState::audit`]).
    pub async fn audit(
        &self,
        who: &Principal,
        action: &str,
        resource_name: &str,
        metadata: serde_json::Value,
    ) {
        self.vault_state()
            .audit(&who.claims, action, "secret", None, resource_name, metadata)
            .await;
    }
}

/// A verified caller of a cloud-compat shim, and what its policies let it do.
pub struct Principal {
    policies: Vec<String>,
    /// For the audit log: who this is (see [`AppState::audit`]).
    claims: crate::api::vault::auth::VaultClaims,
    /// Writes the audit entry for a refusal.
    vault: crate::api::vault::auth::VaultState,
}

impl Principal {
    /// True if the caller's policies grant `cap` on `target` (see [`secret_target`]).
    /// A refusal is recorded as `secret.denied` unless the audit settings turn denials
    /// off. Every policy check a handler makes goes through here, so each refusal is
    /// logged once, where it happens.
    pub async fn allow(&self, cap: Capability, target: &str) -> bool {
        if policy::allows(&self.policies, target, cap) {
            return true;
        }
        if crate::config::audit_settings().denials {
            let resource = format!("/{}", target.strip_prefix("secret/").unwrap_or(target));
            self.vault
                .audit(
                    &self.claims,
                    "secret.denied",
                    "secret",
                    None,
                    &resource,
                    serde_json::json!({
                        "mount": "secret",
                        "capability": cap.name(),
                        "reason": "policy",
                    }),
                )
                .await;
        }
        false
    }

    /// The same check as [`Principal::allow`] without recording a refusal. For a check
    /// that another allowed check may still satisfy: the caller records the outcome.
    pub fn can(&self, cap: Capability, target: &str) -> bool {
        policy::allows(&self.policies, target, cap)
    }

    /// True for the dev root token and the owner/admin roles.
    pub fn is_admin(&self) -> bool {
        policy::is_root(&self.policies)
    }
}

/// The shim a failure middleware watches, with what it needs to record.
#[derive(Clone)]
pub struct ShimAudit {
    pub api: &'static str,
    pub state: AppState,
}

/// `router`, with its refusals and failures recorded (see [`audit_failures`]).
pub fn audited(api: &'static str, router: axum::Router, state: &AppState) -> axum::Router {
    router.layer(axum::middleware::from_fn_with_state(
        ShimAudit {
            api,
            state: state.clone(),
        },
        audit_failures,
    ))
}

/// Records what a cloud-compat shim refused or failed to do: `secret.denied` for a
/// refused caller, `secret.failed` for an operation that errored. Successes are
/// recorded by the handlers themselves, and a policy refusal by [`Principal::allow`],
/// so a 403 from an authenticated caller is not recorded again here. The secret's
/// name is not in the path for AWS (it is in the body), so those entries name the
/// operation only. Unless the audit settings turn them off.
pub async fn audit_failures(
    axum::extract::State(shim): axum::extract::State<ShimAudit>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let headers = req.headers().clone();
    let operation = headers
        .get("x-amz-target")
        .and_then(|v| v.to_str().ok())
        .map(|t| t.rsplit('.').next().unwrap_or(t).to_string())
        // Outside AWS the path is in the resource; the operation is the method.
        .unwrap_or_else(|| req.method().to_string());
    let resource = format!("/{}", req.uri().path().trim_matches('/'));
    let response = next.run(req).await;
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    let settings = crate::config::audit_settings();
    let metadata = serde_json::json!({
        "api": shim.api,
        "op": operation,
        "status": status.as_u16(),
    });
    match require_auth(&shim.state, &headers).await {
        Ok(who) => {
            if status != StatusCode::FORBIDDEN && settings.failures {
                who.vault
                    .audit(
                        &who.claims,
                        "secret.failed",
                        "secret",
                        None,
                        &resource,
                        metadata,
                    )
                    .await;
            }
        }
        Err(_) => {
            if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
                && settings.denials
            {
                // No credential we can verify: there is no caller to name.
                if let Err(e) = shim
                    .state
                    .db
                    .write_audit(
                        Some(shim.state.default_org_id),
                        None,
                        "anonymous",
                        None,
                        "secret.denied",
                        Some("secret"),
                        None,
                        Some(&resource),
                        None,
                        metadata,
                    )
                    .await
                {
                    tracing::error!("audit log: could not record a refused caller: {e}");
                }
            }
        }
    }
    response
}

/// The policy target of the secret `name` in the stored folder `path`: the same
/// `secret/<path>` the Vault KV API checks. An empty `name` in `/` is the root
/// listing target, `secret/`.
///
/// Only the one leading slash is dropped, so that secrets stored apart (`/x` and
/// `x`) never share a target.
pub fn secret_target(path: &str, name: &str) -> String {
    let folder = path.strip_prefix('/').unwrap_or(path);
    let sep = if folder.is_empty() || folder.ends_with('/') {
        ""
    } else {
        "/"
    };
    format!("secret/{folder}{sep}{name}")
}

/// Authenticate a shim request. Returns the caller only when it presents a
/// credential we can actually verify; Err(FORBIDDEN) otherwise. Fails closed —
/// there are no "header is present" shortcuts. Authentication grants nothing by
/// itself: each handler must check [`Principal::can`] for what it touches.
///
/// A candidate credential is collected from any of:
///  - `Authorization: Bearer <token>` / `X-Vault-Token` (JWT or `sk_live_` key)
///  - `X-Auth-Key` (Cloudflare-style clients send the API key here)
///  - the `Credential=<access-key-id>/...` field of an AWS SigV4 `Authorization`
///    header — since the SigV4 signature itself cannot be verified without the
///    shared secret, the access-key-id must itself be a valid API key / dev token
///
/// The first candidate that verifies supplies the policies, exactly as it would
/// on the Vault API.
pub async fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<Principal, StatusCode> {
    let mut candidates: Vec<String> = Vec::new();

    if let Some(v) = headers.get("Authorization").and_then(|v| v.to_str().ok()) {
        if let Some(akid) = sigv4_access_key_id(v) {
            // AWS SigV4: the signature can't be checked here, so the access-key-id
            // must itself be a credential we recognise.
            candidates.push(akid);
        } else {
            candidates.push(v.trim_start_matches("Bearer ").trim().to_string());
        }
    }
    if let Some(v) = headers.get("X-Vault-Token").and_then(|v| v.to_str().ok()) {
        candidates.push(v.trim_start_matches("Bearer ").trim().to_string());
    }
    if let Some(v) = headers.get("X-Auth-Key").and_then(|v| v.to_str().ok()) {
        candidates.push(v.trim().to_string());
    }
    // Browser clients authenticate via the httpOnly session cookie.
    if let Some(c) =
        crate::api::vault::auth::cookie_value(headers, crate::api::vault::auth::SESSION_COOKIE)
    {
        candidates.push(c);
    }

    let vault = state.vault_state();
    for token in &candidates {
        let Some(claims) = authenticate_token(&vault, token).await else {
            continue;
        };
        // The cloud-compat shims all operate on the default organization's default
        // environment in the root namespace, so a credential is only accepted when
        // it belongs to that org and is not confined to a child namespace.
        if claims.org_id == state.default_org_id && ns_allows(&claims.token_ns, "") {
            return Ok(Principal {
                policies: claims.policies.clone(),
                claims,
                vault,
            });
        }
    }

    Err(StatusCode::FORBIDDEN)
}

/// Extract the access-key-id from an AWS SigV4 `Authorization` header value,
/// i.e. the `<id>` in `AWS4-HMAC-SHA256 Credential=<id>/<date>/<region>/...`.
/// Returns None if this is not a SigV4 header.
fn sigv4_access_key_id(auth: &str) -> Option<String> {
    if !auth.starts_with("AWS4-HMAC-SHA256") {
        return None;
    }
    let cred = auth.split("Credential=").nth(1)?;
    let akid = cred.split('/').next()?.trim();
    if akid.is_empty() {
        None
    } else {
        Some(akid.to_string())
    }
}
