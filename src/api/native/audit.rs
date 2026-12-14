//! The audit log on the native API: entries for sign-ins and organization
//! administration, and `GET /api/v1/audit` to read the whole log.
//!
//! The secrets APIs record through the storage backend; the native API only has the
//! PostgreSQL pool, so it writes the same `audit_logs` rows directly.
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::FromRow;
use uuid::Uuid;

use crate::api::native::router::NativeState;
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
        tracing::error!("audit log: could not record {action}: {e}");
    }
}

// ── GET /api/v1/audit ─────────────────────────────────────────────────────

const DEFAULT_PAGE: i64 = 100;
const MAX_PAGE: i64 = 500;

#[derive(Deserialize)]
pub struct ListParams {
    /// Only entries older than this id: pass the previous page's `next_before`.
    pub before: Option<i64>,
    /// Page size, 100 by default and at most 500.
    pub limit: Option<i64>,
    /// Case-insensitive text to find in the actor, action or resource.
    pub q: Option<String>,
    /// Only entries at or after this time (RFC 3339).
    pub from: Option<DateTime<Utc>>,
    /// Only entries before this time (RFC 3339, exclusive).
    pub to: Option<DateTime<Utc>>,
}

#[derive(Serialize, FromRow)]
pub struct Entry {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub action: String,
    /// Email or API key name where one is known, otherwise the kind of actor.
    pub actor: Option<String>,
    pub actor_id: Option<Uuid>,
    pub actor_type: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<Uuid>,
    /// The secret's path, or the name of the account or key acted on.
    pub resource: Option<String>,
    pub metadata: Value,
}

/// The caller's organization's entries, newest first. Admin only (see the router).
/// Reading the log is not itself recorded.
pub async fn list(
    State(s): State<NativeState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Query(params): Query<ListParams>,
) -> impl IntoResponse {
    let Ok(org_id) = Uuid::parse_str(&claims.org) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "no organization"})),
        )
            .into_response();
    };
    let limit = params.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let search = params.q.as_deref().map(str::trim).filter(|q| !q.is_empty());

    // Vault entries hold the path below the mount, with the mount in the metadata;
    // the other APIs hold the whole path. `strpos` keeps `%` and `_` literal.
    // One row more than the page tells us whether there is another page.
    let rows = sqlx::query_as::<_, Entry>(
        "SELECT * FROM (
            SELECT a.id, a.ts AS timestamp, a.action,
                   COALESCE(a.actor_email, u.email, k.name, a.actor_type) AS actor,
                   a.actor_id, a.actor_type, a.resource_type, a.resource_id,
                   CASE
                       WHEN a.resource_type = 'secret' AND a.metadata->>'mount' IS NOT NULL
                           THEN (a.metadata->>'mount') || '/' || ltrim(COALESCE(a.resource_name, ''), '/')
                       ELSE COALESCE(NULLIF(a.resource_name, ''), tu.email, tk.name)
                   END AS resource,
                   a.metadata
              FROM audit_logs a
              LEFT JOIN users u ON u.id = a.actor_id
              LEFT JOIN api_keys k ON k.id = a.actor_id
              LEFT JOIN users tu ON a.resource_type = 'user' AND tu.id = a.resource_id
              LEFT JOIN api_keys tk ON a.resource_type = 'api_key' AND tk.id = a.resource_id
             WHERE a.org_id = $1
               AND ($2::bigint IS NULL OR a.id < $2)
               AND ($3::timestamptz IS NULL OR a.ts >= $3)
               AND ($4::timestamptz IS NULL OR a.ts < $4)
         ) e
         WHERE $5::text IS NULL
            OR strpos(lower(concat_ws(' ', e.action, e.actor, e.resource)), lower($5)) > 0
         ORDER BY e.id DESC
         LIMIT $6",
    )
    .bind(org_id)
    .bind(params.before)
    .bind(params.from)
    .bind(params.to)
    .bind(search)
    .bind(limit + 1)
    .fetch_all(&s.pool)
    .await;

    match rows {
        Ok(mut events) => {
            let more = events.len() as i64 > limit;
            events.truncate(limit as usize);
            let next_before = events.last().filter(|_| more).map(|e| e.id);
            Json(json!({ "events": events, "next_before": next_before })).into_response()
        }
        Err(e) => {
            tracing::error!("audit log: could not read: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "could not read the audit log"})),
            )
                .into_response()
        }
    }
}
