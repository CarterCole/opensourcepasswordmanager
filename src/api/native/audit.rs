//! Audit entries for the native API: sign-ins and organization administration.
//!
//! The secrets APIs record through the storage backend; the native API only has the
//! PostgreSQL pool, so it writes the same `audit_logs` rows directly.
use serde_json::Value;
use uuid::Uuid;

use crate::auth::Claims;

/// Who did it. `kind` is `user`, `api_key`, `token` or `system`.
pub struct Actor<'a> {
    pub id: Option<Uuid>,
    pub kind: &'static str,
    pub email: Option<&'a str>,
}

impl<'a> Actor<'a> {
    /// The caller of an authenticated native route.
    pub fn of(claims: &'a Claims) -> Self {
        // `require_auth` gives API keys a never-expiring claim set; a JWT always
        // carries a real expiry. A JWT without an email is a created token.
        let kind = if claims.exp == usize::MAX {
            "api_key"
        } else if claims.email.is_empty() {
            "token"
        } else {
            "user"
        };
        Self {
            id: Uuid::parse_str(&claims.sub).ok(),
            kind,
            email: Some(claims.email.as_str()).filter(|e| !e.is_empty()),
        }
    }

    /// A person who has just proved who they are (no session yet).
    pub fn user(id: Uuid, email: &'a str) -> Self {
        Self {
            id: Some(id),
            kind: "user",
            email: Some(email),
        }
    }
}

/// What it was done to.
pub struct Target<'a> {
    pub kind: &'static str,
    pub id: Option<Uuid>,
    pub name: Option<&'a str>,
}

/// Record `action`. Best effort: the action has already happened, so a failure to
/// write the entry is logged and does not change the response.
#[tracing::instrument(target = "secretd_otel", skip_all, fields(db.system = "postgresql", db.operation = "write_audit"))]
pub async fn record(
    pool: &sqlx::PgPool,
    org_id: Option<Uuid>,
    actor: Actor<'_>,
    action: &str,
    target: Target<'_>,
    metadata: Value,
) {
    let written = sqlx::query(
        "INSERT INTO audit_logs
            (org_id, actor_id, actor_type, actor_email, action,
             resource_type, resource_id, resource_name, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(org_id)
    .bind(actor.id)
    .bind(actor.kind)
    .bind(actor.email)
    .bind(action)
    .bind(target.kind)
    .bind(target.id)
    .bind(target.name)
    .bind(metadata)
    .execute(pool)
    .await;
    if let Err(e) = written {
        tracing::error!(
            "audit log: could not record {action}: {}",
            crate::telemetry::error_chain(&e)
        );
    }
}
