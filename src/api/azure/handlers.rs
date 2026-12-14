//! Azure Key Vault wire-compat handlers.
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use crate::api::common::{require_auth, secret_target, AppState};
use crate::auth::policy::Capability;

// ── helpers ──────────────────────────────────────────────────────────────────

fn azure_error(code: &str, message: &str) -> Response {
    let status = match code {
        "SecretNotFound" | "Unauthorized" => StatusCode::NOT_FOUND,
        "BadParameter" => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let message = crate::api::client_message(status, message);
    (
        status,
        Json(json!({ "error": { "code": code, "message": message } })),
    )
        .into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": { "code": "Unauthorized", "message": "Not authorized" } })),
    )
        .into_response()
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": { "code": "Forbidden", "message": "Not authorized" } })),
    )
        .into_response()
}

fn not_found(name: &str) -> Response {
    azure_error(
        "SecretNotFound",
        &format!("A secret with (name/id) {name} was not found in this key vault."),
    )
}

/// What the audit log calls a secret: its stored folder and name, as the Vault
/// API records it. Key Vault secrets all live in the root folder, so `/<name>`.
fn resource(name: &str) -> String {
    format!("/{name}")
}

/// Audit metadata for the operation `op`. Never holds a secret value.
fn audit_meta(op: &str) -> Value {
    json!({ "api": "azure", "op": op })
}

/// Audit metadata for an operation that returned or stored version `version`.
fn audit_meta_version(op: &str, version: i32) -> Value {
    json!({ "api": "azure", "op": op, "version": version })
}

fn ts_now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn secret_id_url(vault: &str, name: &str, version: &str) -> String {
    format!("http://localhost/azure/{vault}/secrets/{name}/{version}")
}

fn build_bundle(vault: &str, name: &str, value: &str, version_id: &str, ts: i64) -> Value {
    json!({
        "id": secret_id_url(vault, name, version_id),
        "value": value,
        "attributes": {
            "enabled": true,
            "created": ts,
            "updated": ts,
            "recoveryLevel": "Purgeable",
        },
    })
}

// ── set secret (PUT) ──────────────────────────────────────────────────────────

pub async fn set_secret(
    State(state): State<AppState>,
    Path((vault, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who
        .allow(Capability::Update, &secret_target("/", &name))
        .await
    {
        return forbidden();
    }

    let value = body.get("value").and_then(|v| v.as_str()).unwrap_or("");

    match state
        .store
        .put(
            state.default_env_id,
            "/",
            &name,
            value.as_bytes(),
            "string",
            None,
        )
        .await
    {
        Ok(sv) => {
            let ts = sv.secret.updated_at.timestamp();
            let vid = sv.version.id.to_string();
            state
                .audit(
                    &who,
                    "secret.write",
                    &resource(&name),
                    audit_meta_version("SetSecret", sv.version.version_num),
                )
                .await;
            (
                StatusCode::OK,
                Json(build_bundle(&vault, &name, value, &vid, ts)),
            )
                .into_response()
        }
        Err(e) => azure_error("InternalError", &e.to_string()),
    }
}

// ── get secret (GET latest) ───────────────────────────────────────────────────

pub async fn get_secret(
    State(state): State<AppState>,
    Path((vault, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who
        .allow(Capability::Read, &secret_target("/", &name))
        .await
    {
        return forbidden();
    }

    match state
        .store
        .get(state.default_env_id, "/", &name, None)
        .await
    {
        Ok(sv) => {
            let value = String::from_utf8_lossy(&sv.plaintext).to_string();
            let ts = sv.secret.updated_at.timestamp();
            let vid = sv.version.id.to_string();
            state
                .audit(
                    &who,
                    "secret.read",
                    &resource(&name),
                    audit_meta_version("GetSecret", sv.version.version_num),
                )
                .await;
            (
                StatusCode::OK,
                Json(build_bundle(&vault, &name, &value, &vid, ts)),
            )
                .into_response()
        }
        Err(_) => not_found(&name),
    }
}

// ── get specific version ──────────────────────────────────────────────────────

pub async fn get_secret_version(
    State(state): State<AppState>,
    Path((vault, name, version)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who
        .allow(Capability::Read, &secret_target("/", &name))
        .await
    {
        return forbidden();
    }

    match state
        .store
        .get(state.default_env_id, "/", &name, None)
        .await
    {
        Ok(sv) => {
            let value = String::from_utf8_lossy(&sv.plaintext).to_string();
            let ts = sv.secret.updated_at.timestamp();
            // The version recorded is the one whose value was returned.
            state
                .audit(
                    &who,
                    "secret.read",
                    &resource(&name),
                    audit_meta_version("GetSecretVersion", sv.version.version_num),
                )
                .await;
            (
                StatusCode::OK,
                Json(build_bundle(&vault, &name, &value, &version, ts)),
            )
                .into_response()
        }
        Err(_) => not_found(&name),
    }
}

// ── delete secret ─────────────────────────────────────────────────────────────

pub async fn delete_secret(
    State(state): State<AppState>,
    Path((vault, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who
        .allow(Capability::Delete, &secret_target("/", &name))
        .await
    {
        return forbidden();
    }

    match state
        .store
        .get(state.default_env_id, "/", &name, None)
        .await
    {
        Ok(sv) => {
            let ts = sv.secret.updated_at.timestamp();
            let vid = sv.version.id.to_string();
            if state.store.delete(sv.secret.id).await.is_ok() {
                state
                    .audit(
                        &who,
                        "secret.delete",
                        &resource(&name),
                        audit_meta("DeleteSecret"),
                    )
                    .await;
            }
            let bundle = json!({
                "id": secret_id_url(&vault, &name, &vid),
                "attributes": {
                    "enabled": false,
                    "created": ts,
                    "updated": ts_now(),
                    "recoveryLevel": "Purgeable",
                },
                "deletedDate": ts_now(),
                "scheduledPurgeDate": ts_now() + 30 * 86400,
            });
            (StatusCode::OK, Json(bundle)).into_response()
        }
        Err(_) => not_found(&name),
    }
}

// ── list secrets ──────────────────────────────────────────────────────────────

pub async fn list_secrets(
    State(state): State<AppState>,
    Path(vault): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who.allow(Capability::List, &secret_target("/", "")).await {
        return forbidden();
    }

    match state.store.list(state.default_env_id, "/").await {
        Ok(secrets) => {
            let items: Vec<Value> = secrets
                .iter()
                .map(|s| {
                    json!({
                        "id": format!("http://localhost/azure/{}/secrets/{}", vault, s.name),
                        "attributes": {
                            "enabled": s.deleted_at.is_none(),
                            "created": s.created_at.timestamp(),
                            "updated": s.updated_at.timestamp(),
                            "recoveryLevel": "Purgeable",
                        },
                    })
                })
                .collect();
            state
                .audit(&who, "secret.list", "/", audit_meta("GetSecrets"))
                .await;
            (
                StatusCode::OK,
                Json(json!({ "value": items, "nextLink": null })),
            )
                .into_response()
        }
        Err(e) => azure_error("InternalError", &e.to_string()),
    }
}

// ── list versions ─────────────────────────────────────────────────────────────

pub async fn list_versions(
    State(state): State<AppState>,
    Path((vault, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who
        .allow(Capability::Read, &secret_target("/", &name))
        .await
    {
        return forbidden();
    }

    match state
        .store
        .get(state.default_env_id, "/", &name, None)
        .await
    {
        Ok(sv) => {
            let vid = sv.version.id.to_string();
            let ts = sv.secret.updated_at.timestamp();
            let items = vec![json!({
                "id": secret_id_url(&vault, &name, &vid),
                "attributes": {
                    "enabled": true, "created": ts, "updated": ts, "recoveryLevel": "Purgeable",
                },
            })];
            state
                .audit(
                    &who,
                    "secret.describe",
                    &resource(&name),
                    audit_meta_version("GetSecretVersions", sv.version.version_num),
                )
                .await;
            (
                StatusCode::OK,
                Json(json!({ "value": items, "nextLink": null })),
            )
                .into_response()
        }
        Err(_) => not_found(&name),
    }
}

// ── deleted secret endpoints ──────────────────────────────────────────────────

pub async fn get_deleted(
    State(state): State<AppState>,
    Path((_vault, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who
        .allow(Capability::Read, &secret_target("/", &name))
        .await
    {
        return forbidden();
    }
    azure_error(
        "SecretNotFound",
        &format!("Deleted secret {name} was not found."),
    )
}

pub async fn recover_secret(
    State(state): State<AppState>,
    Path((_vault, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who
        .allow(Capability::Update, &secret_target("/", &name))
        .await
    {
        return forbidden();
    }
    azure_error(
        "SecretNotFound",
        &format!("Deleted secret {name} was not found."),
    )
}

pub async fn purge_secret(
    State(state): State<AppState>,
    Path((_vault, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return unauthorized();
    };
    if !who
        .allow(Capability::Destroy, &secret_target("/", &name))
        .await
    {
        return forbidden();
    }
    StatusCode::NO_CONTENT.into_response()
}
