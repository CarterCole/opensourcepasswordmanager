//! /api/v1/users — list, invite, remove users.
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::api::native::audit::{self, Actor, Target};
use crate::api::native::router::NativeState;
use crate::auth::Claims;

fn forbidden(msg: &str) -> axum::response::Response {
    (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response()
}

fn internal(e: impl std::fmt::Display) -> axum::response::Response {
    crate::api::internal_error(e)
}

/// True if the caller is an owner. Only an owner may hand out, take away or switch
/// off the owner role: otherwise an `admin` could simply promote themselves.
pub(crate) fn is_owner(claims: &Claims) -> bool {
    claims.roles.iter().any(|r| r == "owner")
}

async fn holds_owner(pool: &sqlx::PgPool, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM role_assignments ra JOIN roles r ON r.id = ra.role_id
                        WHERE ra.user_id = $1 AND r.name = 'owner')",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
}

/// The caller's organization. Every action here is confined to it.
fn caller_org(claims: &Claims) -> Option<Uuid> {
    Uuid::parse_str(&claims.org).ok()
}

/// True if the user belongs to the organization.
async fn in_org(pool: &sqlx::PgPool, user_id: Uuid, org_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND org_id = $2)")
        .bind(user_id)
        .bind(org_id)
        .fetch_one(pool)
        .await
}

fn not_found() -> axum::response::Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"error": "user not found"})),
    )
        .into_response()
}

pub async fn list_users(
    State(s): State<NativeState>,
    axum::Extension(claims): axum::Extension<Claims>,
) -> impl IntoResponse {
    let Some(org_id) = caller_org(&claims) else {
        return internal("no org");
    };
    let rows = sqlx::query(
        "SELECT u.id, u.email, u.display_name, u.is_active, u.last_login_at, u.created_at,
                array_agg(r.name) FILTER (WHERE r.name IS NOT NULL) as roles
         FROM users u
         LEFT JOIN role_assignments ra ON ra.user_id = u.id AND ra.scope_type = 'org'
                                      AND ra.scope_id = u.org_id
         LEFT JOIN roles r ON r.id = ra.role_id
         WHERE u.org_id = $1
         GROUP BY u.id ORDER BY u.created_at",
    )
    .bind(org_id)
    .fetch_all(&s.pool)
    .await;

    match rows {
        Ok(rows) => {
            let users: Vec<_> = rows.iter().map(|r| json!({
                "id": r.get::<Uuid, _>("id"),
                "email": r.get::<String, _>("email"),
                "display_name": r.try_get::<Option<String>, _>("display_name").ok().flatten(),
                "is_active": r.get::<bool, _>("is_active"),
                "last_login_at": r.try_get::<Option<DateTime<Utc>>, _>("last_login_at").ok().flatten(),
                "created_at": r.get::<DateTime<Utc>, _>("created_at"),
                "roles": r.try_get::<Vec<String>, _>("roles").unwrap_or_default(),
            })).collect();
            Json(json!({ "users": users })).into_response()
        }
        Err(e) => crate::api::internal_error(e),
    }
}

pub async fn deactivate_user(
    State(s): State<NativeState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let Some(org_id) = caller_org(&claims) else {
        return internal("no org");
    };
    match in_org(&s.pool, id, org_id).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => return internal(e),
    }
    match holds_owner(&s.pool, id).await {
        Ok(true) if !is_owner(&claims) => {
            return forbidden("only an owner can deactivate an owner")
        }
        Ok(_) => {}
        Err(e) => return internal(e),
    }
    let result = sqlx::query("UPDATE users SET is_active = FALSE WHERE id = $1 AND org_id = $2")
        .bind(id)
        .bind(org_id)
        .execute(&s.pool)
        .await;

    match result {
        Ok(r) if r.rows_affected() == 1 => {
            audit::record(
                &s.pool,
                Some(org_id),
                Actor::of(&claims),
                "user.deactivate",
                Target {
                    kind: "user",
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
            Json(json!({"error": "user not found"})),
        )
            .into_response(),
        Err(e) => crate::api::internal_error(e),
    }
}

pub async fn assign_role(
    State(s): State<NativeState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path((user_id, role_name)): Path<(Uuid, String)>,
) -> impl IntoResponse {
    if role_name == "owner" && !is_owner(&claims) {
        return forbidden("only an owner can grant the owner role");
    }
    let role_row = sqlx::query("SELECT id FROM roles WHERE name = $1 AND is_builtin = TRUE")
        .bind(&role_name)
        .fetch_optional(&s.pool)
        .await;

    let role_id: Uuid = match role_row {
        Ok(Some(r)) => r.get("id"),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "unknown role"})),
            )
                .into_response()
        }
        Err(e) => return crate::api::internal_error(e),
    };

    let Some(org_id) = caller_org(&claims) else {
        return internal("no org");
    };
    match in_org(&s.pool, user_id, org_id).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => return internal(e),
    }

    let result = sqlx::query(
        "INSERT INTO role_assignments (user_id, role_id, scope_type, scope_id)
         VALUES ($1, $2, 'org', $3)
         ON CONFLICT (user_id, role_id, scope_type, scope_id) DO NOTHING",
    )
    .bind(user_id)
    .bind(role_id)
    .bind(org_id)
    .execute(&s.pool)
    .await;

    match result {
        Ok(_) => {
            audit::record(
                &s.pool,
                Some(org_id),
                Actor::of(&claims),
                "role.assign",
                Target {
                    kind: "user",
                    id: Some(user_id),
                    name: None,
                },
                json!({ "role": role_name }),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => internal(e),
    }
}

/// DELETE /api/v1/users/:id/roles/:role — take a role away again. Like a grant, it
/// reaches the user's sessions when they next sign in; deactivate the user to cut
/// them off at once.
pub async fn remove_role(
    State(s): State<NativeState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path((user_id, role_name)): Path<(Uuid, String)>,
) -> impl IntoResponse {
    if role_name == "owner" && !is_owner(&claims) {
        return forbidden("only an owner can remove the owner role");
    }
    let Some(org_id) = caller_org(&claims) else {
        return internal("no org");
    };
    match in_org(&s.pool, user_id, org_id).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => return internal(e),
    }
    let result = sqlx::query(
        "DELETE FROM role_assignments ra USING roles r
         WHERE r.id = ra.role_id AND r.name = $2 AND r.is_builtin = TRUE
           AND ra.user_id = $1 AND ra.scope_type = 'org' AND ra.scope_id = $3",
    )
    .bind(user_id)
    .bind(&role_name)
    .bind(org_id)
    .execute(&s.pool)
    .await;

    match result {
        Ok(r) if r.rows_affected() == 0 => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "the user does not hold that role"})),
        )
            .into_response(),
        Ok(_) => {
            audit::record(
                &s.pool,
                Some(org_id),
                Actor::of(&claims),
                "role.remove",
                Target {
                    kind: "user",
                    id: Some(user_id),
                    name: None,
                },
                json!({ "role": role_name }),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => internal(e),
    }
}
