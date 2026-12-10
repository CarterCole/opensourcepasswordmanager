//! /api/v1/keys — API key (bearer token) management.
//! This is the primary auth mechanism. Keys are always enabled.
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::api::native::audit::{self, Actor, Target};
use crate::api::native::router::NativeState;
use crate::auth::{ApiKeyService, Claims, KeyScope};

#[derive(Deserialize)]
pub struct CreateKeyRequest {
    pub name: String,
    /// Built-in role name: owner | admin | developer | reader
    pub role: Option<String>,
    /// Limits beneath the role (see [`crate::auth::keyscope`]): path rules such as
    /// `"read,list secret/app/*"`, `"namespace:<path>"`, `"wallet:<id>"`.
    /// None or empty: the role alone, as before scopes existed.
    pub scopes: Option<Vec<String>>,
    /// ISO 8601 expiry. None = never expires.
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct CreatedKey {
    pub id: Uuid,
    pub name: String,
    pub key: String, // shown ONCE
    pub prefix: String,
    pub role: Option<String>,
    pub scopes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct KeyMeta {
    pub id: Uuid,
    pub name: String,
    pub prefix: String,
    pub role: Option<String>,
    pub scopes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Resolve a role name to its UUID from the seed data.
fn builtin_role_id(role: &str) -> Option<Uuid> {
    match role {
        "owner" => Some(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap()),
        "admin" => Some(Uuid::parse_str("00000000-0000-0000-0000-000000000002").unwrap()),
        "developer" => Some(Uuid::parse_str("00000000-0000-0000-0000-000000000003").unwrap()),
        "reader" => Some(Uuid::parse_str("00000000-0000-0000-0000-000000000004").unwrap()),
        _ => None,
    }
}

// ── POST /api/v1/keys ─────────────────────────────────────────────────────

pub async fn create_key(
    State(s): State<NativeState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Json(body): Json<CreateKeyRequest>,
) -> impl IntoResponse {
    // A misspelt role must not quietly produce a key with no access (or, before
    // that was closed, the default one), and an admin must not mint an owner key.
    let role_id = match body.role.as_deref() {
        None => None,
        Some(role) => match builtin_role_id(role) {
            Some(id) => Some(id),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "unknown role: use owner, admin, developer or reader"})),
                )
                    .into_response()
            }
        },
    };
    if body.role.as_deref() == Some("owner") && !super::users::is_owner(&claims) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "only an owner can create an owner key"})),
        )
            .into_response();
    }

    // Scopes only narrow a key. Refuse any the role does not permit, so a key is
    // never made promising access it will not have.
    let scope = match KeyScope::parse(body.scopes.as_deref().unwrap_or_default())
        .and_then(|sc| sc.check_against_role(body.role.as_deref()).map(|_| sc))
    {
        Ok(sc) => sc,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
    };

    let (raw, prefix, hash) = match ApiKeyService::generate() {
        Ok(t) => t,
        Err(e) => return crate::api::internal_error(e),
    };

    // The caller's organization: wallet scopes are checked against it, and the key
    // acts in it. A caller with none (a dev root token) gets the first one.
    let org_row = sqlx::query(
        "SELECT id FROM organizations
         ORDER BY (id::text = $1) DESC, created_at
         LIMIT 1",
    )
    .bind(&claims.org)
    .fetch_optional(&s.pool)
    .await;
    let org_id: Uuid = match org_row {
        Ok(Some(r)) => r.get("id"),
        _ => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "no org"})),
            )
                .into_response()
        }
    };

    // A wallet scope must name a wallet of this organization (archived ones too:
    // their keys can still be exported).
    if let KeyScope::Restricted { wallets, .. } = &scope {
        if !wallets.is_empty() {
            let found = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM wallets WHERE org_id = $1 AND id = ANY($2)",
            )
            .bind(org_id)
            .bind(wallets)
            .fetch_one(&s.pool)
            .await;
            match found {
                Ok(n) if n == wallets.len() as i64 => {}
                Ok(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(
                            json!({"error": "a wallet scope names no wallet of this organization"}),
                        ),
                    )
                        .into_response()
                }
                Err(e) => return crate::api::internal_error(e),
            }
        }
    }

    let scopes: Vec<String> = scope.to_strings();
    let scopes_json = serde_json::to_value(&scopes).unwrap();

    let row = sqlx::query(
        "INSERT INTO api_keys (org_id, owner_id, owner_type, name, key_prefix, key_hash, scopes, role_id, expires_at, scoped)
         VALUES ($1, $1, 'system', $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, created_at",
    )
    .bind(org_id)
    .bind(&body.name)
    .bind(&prefix)
    .bind(&hash)
    .bind(&scopes_json)
    .bind(role_id)
    .bind(body.expires_at)
    .bind(scope.is_restricted())
    .fetch_one(&s.pool)
    .await;

    match row {
        Ok(r) => {
            let id: Uuid = r.get("id");
            let created_at: DateTime<Utc> = r.get("created_at");
            audit::record(
                &s.pool,
                Some(org_id),
                Actor::of(&claims),
                "apikey.create",
                Target {
                    kind: "api_key",
                    id: Some(id),
                    name: Some(&body.name),
                },
                json!({ "role": body.role, "scopes": scopes, "expires_at": body.expires_at }),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(json!({
                    "id": id,
                    "name": body.name,
                    "key": raw,
                    "prefix": prefix,
                    "role": body.role,
                    "scopes": scopes,
                    "scoped": scope.is_restricted(),
                    "expires_at": body.expires_at,
                    "created_at": created_at,
                })),
            )
                .into_response()
        }
        Err(e) => crate::api::internal_error(e),
    }
}

// ── GET /api/v1/keys ──────────────────────────────────────────────────────

pub async fn list_keys(State(s): State<NativeState>) -> impl IntoResponse {
    let rows = sqlx::query(
        "SELECT ak.id, ak.name, ak.key_prefix, ak.scopes, ak.scoped, ak.expires_at, ak.last_used_at,
                ak.created_at, r.name as role_name
         FROM api_keys ak
         LEFT JOIN roles r ON r.id = ak.role_id
         WHERE ak.revoked_at IS NULL
         ORDER BY ak.created_at DESC",
    )
    .fetch_all(&s.pool)
    .await;

    match rows {
        Ok(rows) => {
            let keys: Vec<_> = rows.iter().map(|r| {
                let scopes: Vec<String> = r.get::<serde_json::Value, _>("scopes")
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                    .unwrap_or_default();
                json!({
                    "id": r.get::<Uuid, _>("id"),
                    "name": r.get::<String, _>("name"),
                    "prefix": r.get::<String, _>("key_prefix"),
                    "role": r.try_get::<String, _>("role_name").ok(),
                    "scopes": scopes,
                    // False for keys made before scopes were enforced: their
                    // `scopes` are labels only, and the role alone governs.
                    "scoped": r.get::<bool, _>("scoped"),
                    "expires_at": r.try_get::<Option<DateTime<Utc>>, _>("expires_at").ok().flatten(),
                    "last_used_at": r.try_get::<Option<DateTime<Utc>>, _>("last_used_at").ok().flatten(),
                    "created_at": r.get::<DateTime<Utc>, _>("created_at"),
                })
            }).collect();
            Json(json!({ "keys": keys })).into_response()
        }
        Err(e) => crate::api::internal_error(e),
    }
}

// ── DELETE /api/v1/keys/:id ───────────────────────────────────────────────

pub async fn revoke_key(
    State(s): State<NativeState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    // As with creating one: an admin must not take an owner key away. A key's role
    // never changes, so checking before the update cannot be raced.
    if !super::users::is_owner(&claims) {
        let owner_key = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM api_keys ak JOIN roles r ON r.id = ak.role_id
                            WHERE ak.id = $1 AND ak.revoked_at IS NULL AND r.name = 'owner')",
        )
        .bind(id)
        .fetch_one(&s.pool)
        .await;
        match owner_key {
            Ok(false) => {}
            Ok(true) => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": "only an owner can revoke an owner key"})),
                )
                    .into_response()
            }
            Err(e) => return crate::api::internal_error(e),
        }
    }

    let result =
        sqlx::query("UPDATE api_keys SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL")
            .bind(id)
            .execute(&s.pool)
            .await;

    match result {
        Ok(r) if r.rows_affected() == 1 => {
            audit::record(
                &s.pool,
                Uuid::parse_str(&claims.org).ok(),
                Actor::of(&claims),
                "apikey.revoke",
                Target {
                    kind: "api_key",
                    id: Some(id),
                    name: None,
                },
                json!({}),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "key not found"})),
        )
            .into_response(),
        Err(e) => crate::api::internal_error(e),
    }
}

// ── API key middleware ─────────────────────────────────────────────────────

/// Resolve a raw `sk_live_...` bearer token against the DB.
/// Returns the role name if valid.
pub async fn resolve_api_key(pool: &sqlx::PgPool, raw_key: &str) -> anyhow::Result<ResolvedKey> {
    // Fetch candidates by prefix for efficient lookup
    // By characters, not bytes: slicing at byte 12 would panic on a token whose
    // 12th byte falls inside a multi-byte character (a JSON or form field can hold one).
    let prefix: String = raw_key.chars().take(12).collect();

    let rows = sqlx::query(
        "SELECT ak.id, ak.key_hash, ak.scopes, ak.scoped, ak.org_id, ak.expires_at,
                r.name as role_name
         FROM api_keys ak
         LEFT JOIN roles r ON r.id = ak.role_id
         WHERE ak.key_prefix = $1 AND ak.revoked_at IS NULL
           AND (ak.expires_at IS NULL OR ak.expires_at > NOW())",
    )
    .bind(prefix)
    .fetch_all(pool)
    .await?;

    for row in &rows {
        let hash: String = row.get("key_hash");
        if ApiKeyService::verify(raw_key, &hash) {
            // Update last_used_at asynchronously (fire and forget)
            let id: Uuid = row.get("id");
            let pool2 = pool.clone();
            tokio::spawn(async move {
                let _ = sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1")
                    .bind(id)
                    .execute(&pool2)
                    .await;
            });

            let scopes: Vec<String> = row
                .get::<serde_json::Value, _>("scopes")
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();

            // Keys made before scopes were enforced keep their role alone.
            let scope = if row.get::<bool, _>("scoped") {
                KeyScope::from_stored(&scopes)
            } else {
                KeyScope::Unrestricted
            };
            return Ok(ResolvedKey {
                key_id: id,
                org_id: row.get("org_id"),
                role: row.try_get("role_name").ok().flatten(),
                scope,
                expires_at: row.try_get("expires_at").ok().flatten(),
            });
        }
    }

    Err(anyhow::anyhow!("invalid API key"))
}

#[derive(Debug, Clone)]
pub struct ResolvedKey {
    pub key_id: Uuid,
    pub org_id: Uuid,
    pub role: Option<String>,
    /// What the key's scopes leave it ([`KeyScope::Unrestricted`]: its role).
    pub scope: KeyScope,
    /// When the key stops working by itself; `None` = never.
    pub expires_at: Option<DateTime<Utc>>,
}

impl ResolvedKey {
    /// The key's policies on the secrets APIs: its role, narrowed by its scopes.
    pub fn policies(&self) -> Vec<String> {
        self.scope.policies(self.role.as_deref())
    }
}
