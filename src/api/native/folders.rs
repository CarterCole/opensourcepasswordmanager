//! /api/v1/folders — who may use which folder in the org.
//!
//! The routes sit behind `require_admin`, so only owners and admins reach them.
//! Every change ends the sessions of the people it applies to, so they sign in
//! again and pick up the grants as they now stand.
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::native::audit::{self, Actor, Target};
use crate::api::native::router::NativeState;
use crate::auth::{grants, Claims};

#[derive(Debug, Deserialize)]
pub struct GrantBody {
    /// "user" or "group".
    pub principal_kind: String,
    /// A user id, or a group name as the identity provider sends it.
    pub principal: String,
    /// A folder, e.g. `secret/finance/*`.
    pub path: String,
    /// Any of read, list, create, update, delete, destroy.
    pub capabilities: Vec<String>,
}

fn bad_request(msg: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": msg.into() })),
    )
        .into_response()
}

fn internal(e: impl ToString) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": e.to_string() })),
    )
        .into_response()
}

fn org_of(claims: &Claims) -> Option<Uuid> {
    Uuid::parse_str(&claims.org).ok()
}

/// GET /api/v1/folders — every grant in the org.
pub async fn list(State(s): State<NativeState>, Extension(claims): Extension<Claims>) -> Response {
    let Some(org) = org_of(&claims) else {
        return bad_request("no organization on this token");
    };
    let rows = sqlx::query(
        "SELECT id, principal_kind, principal, path, capabilities, created_at
         FROM folder_grants WHERE org_id = $1
         ORDER BY path, principal_kind, principal",
    )
    .bind(org)
    .fetch_all(&s.pool)
    .await;
    match rows {
        Ok(rows) => {
            let grants: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "id": r.get::<Uuid, _>("id"),
                        "principal_kind": r.get::<String, _>("principal_kind"),
                        "principal": r.get::<String, _>("principal"),
                        "path": r.get::<String, _>("path"),
                        "capabilities": r.get::<String, _>("capabilities"),
                        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(json!({ "grants": grants })).into_response()
        }
        Err(e) => internal(e),
    }
}

/// PUT /api/v1/folders — give a user or group capabilities on a folder. Granting the
/// same principal and folder again replaces the capabilities.
pub async fn put(
    State(s): State<NativeState>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<GrantBody>,
) -> Response {
    let Some(org) = org_of(&claims) else {
        return bad_request("no organization on this token");
    };
    let (kind, principal) = match grants::validate_principal(&body.principal_kind, &body.principal)
    {
        Ok(v) => v,
        Err(e) => return bad_request(e),
    };
    let path = match grants::validate_path(&body.path) {
        Ok(p) => p,
        Err(e) => return bad_request(e),
    };
    let capabilities = match grants::validate_capabilities(&body.capabilities) {
        Ok(c) => c,
        Err(e) => return bad_request(e),
    };
    if kind == "user" {
        let member =
            sqlx::query_scalar::<_, i32>("SELECT 1 FROM users WHERE id::text = $1 AND org_id = $2")
                .bind(&principal)
                .bind(org)
                .fetch_optional(&s.pool)
                .await;
        match member {
            Ok(Some(_)) => {}
            Ok(None) => return bad_request("no such user in this org"),
            Err(e) => return internal(e),
        }
    }

    let saved = sqlx::query(
        "INSERT INTO folder_grants (org_id, principal_kind, principal, path, capabilities, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (org_id, principal_kind, principal, path)
         DO UPDATE SET capabilities = EXCLUDED.capabilities, created_by = EXCLUDED.created_by
         RETURNING id",
    )
    .bind(org)
    .bind(&kind)
    .bind(&principal)
    .bind(&path)
    .bind(&capabilities)
    .bind(Uuid::parse_str(&claims.sub).ok())
    .fetch_one(&s.pool)
    .await;
    let id: Uuid = match saved {
        Ok(r) => r.get("id"),
        Err(e) => return internal(e),
    };
    if let Err(e) = end_holders_sessions(&s.pool, org, &kind, &principal).await {
        return internal(e);
    }

    audit::record(
        &s.pool,
        Some(org),
        Actor::of(&claims),
        "folder.grant",
        Target {
            kind: "folder_grant",
            id: Some(id),
            name: Some(&path),
        },
        json!({ "principal_kind": kind, "principal": principal, "capabilities": capabilities }),
    )
    .await;

    Json(json!({
        "id": id,
        "principal_kind": kind,
        "principal": principal,
        "path": path,
        "capabilities": capabilities,
    }))
    .into_response()
}

/// Ends the sessions of everyone a changed grant applies to. They sign in again and
/// get the grant as it now stands.
async fn end_holders_sessions(
    pool: &sqlx::PgPool,
    org: Uuid,
    kind: &str,
    principal: &str,
) -> anyhow::Result<()> {
    let people = grants::holders(pool, org, kind, principal).await?;
    grants::cut_off(pool, &people).await
}

/// DELETE /api/v1/folders/:id — take a grant away. The people it applied to are
/// signed out at once, and sign in again to get what they still hold.
pub async fn revoke(
    State(s): State<NativeState>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(org) = org_of(&claims) else {
        return bad_request("no organization on this token");
    };
    let removed = sqlx::query(
        "DELETE FROM folder_grants WHERE id = $1 AND org_id = $2
         RETURNING principal_kind, principal, path",
    )
    .bind(id)
    .bind(org)
    .fetch_optional(&s.pool)
    .await;
    match removed {
        Ok(Some(r)) => {
            let path: String = r.get("path");
            let kind: String = r.get("principal_kind");
            let principal: String = r.get("principal");
            if let Err(e) = end_holders_sessions(&s.pool, org, &kind, &principal).await {
                return internal(e);
            }
            audit::record(
                &s.pool,
                Some(org),
                Actor::of(&claims),
                "folder.revoke",
                Target {
                    kind: "folder_grant",
                    id: Some(id),
                    name: Some(&path),
                },
                json!({ "principal_kind": kind, "principal": principal }),
            )
            .await;
            Json(json!({ "revoked": id })).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "no such grant" })),
        )
            .into_response(),
        Err(e) => internal(e),
    }
}
