//! GCP Secret Manager wire-compat handlers.
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::common::{require_auth, secret_target, AppState, Principal};
use crate::auth::policy::Capability;

// ── helpers ──────────────────────────────────────────────────────────────────

fn gcp_error(code: u16, message: &str, status: &str) -> Response {
    let http_status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let message = crate::api::client_message(http_status, message);
    (
        http_status,
        Json(json!({ "error": { "code": code, "message": message, "status": status } })),
    )
        .into_response()
}

fn permission_denied() -> Response {
    gcp_error(403, "Not authorized", "PERMISSION_DENIED")
}

fn not_found(name: &str) -> Response {
    gcp_error(404, &format!("Secret [{name}] not found."), "NOT_FOUND")
}

/// What the audit log calls a secret: its stored folder and name, as the Vault
/// API records it. GCP secrets all live in the root folder, so `/<name>`.
fn resource(name: &str) -> String {
    format!("/{name}")
}

/// Audit metadata for the operation `op`. Never holds a secret value.
fn audit_meta(op: &str) -> Value {
    json!({ "api": "gcp", "op": op })
}

/// Audit metadata for an operation that returned or stored version `version`.
fn audit_meta_version(op: &str, version: i32) -> Value {
    json!({ "api": "gcp", "op": op, "version": version })
}

fn rfc3339_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn secret_resource(project: &str, name: &str) -> String {
    format!("projects/{project}/secrets/{name}")
}

fn version_resource(project: &str, secret: &str, n: i32) -> String {
    format!("projects/{project}/secrets/{secret}/versions/{n}")
}

// ── list secrets ──────────────────────────────────────────────────────────────

pub async fn list_secrets(
    State(state): State<AppState>,
    Path(project): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return permission_denied();
    };
    if !who.allow(Capability::List, &secret_target("/", "")).await {
        return permission_denied();
    }

    match state.store.list(state.default_env_id, "/").await {
        Ok(secrets) => {
            let list: Vec<Value> = secrets.iter().map(|s| json!({
                "name": secret_resource(&project, &s.name),
                "replication": {"automatic": {}},
                "createTime": s.created_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            })).collect();
            state
                .audit(&who, "secret.list", "/", audit_meta("ListSecrets"))
                .await;
            (
                StatusCode::OK,
                Json(json!({ "secrets": list, "nextPageToken": "" })),
            )
                .into_response()
        }
        Err(e) => gcp_error(500, &e.to_string(), "INTERNAL"),
    }
}

// ── create secret (container, no value yet) ───────────────────────────────────

#[derive(Deserialize)]
pub struct CreateSecretQuery {
    #[serde(rename = "secretId")]
    pub secret_id: Option<String>,
}

pub async fn create_secret(
    State(state): State<AppState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CreateSecretQuery>,
    Json(_body): Json<Value>,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return permission_denied();
    };

    let name = match q.secret_id {
        Some(s) => s,
        None => return gcp_error(400, "secretId query parameter required", "INVALID_ARGUMENT"),
    };
    if !who
        .allow(Capability::Update, &secret_target("/", &name))
        .await
    {
        return permission_denied();
    }

    // Store a sentinel placeholder — the real value arrives via addVersion.
    // value_type="gcp-placeholder" guards against serving this version via :access.
    match state
        .store
        .put(
            state.default_env_id,
            "/",
            &name,
            b"",
            "gcp-placeholder",
            None,
        )
        .await
    {
        Ok(sv) => {
            state
                .audit(
                    &who,
                    "secret.write",
                    &resource(&name),
                    audit_meta_version("CreateSecret", sv.version.version_num),
                )
                .await;
            (
                StatusCode::OK,
                Json(json!({
                    "name": secret_resource(&project, &name),
                    "replication": {"automatic": {}},
                    "createTime": rfc3339_now(),
                })),
            )
                .into_response()
        }
        Err(e) => gcp_error(500, &e.to_string(), "INTERNAL"),
    }
}

// ── POST /v1/projects/:project/secrets/*action ────────────────────────────────

pub async fn post_action(
    State(state): State<AppState>,
    Path((project, action)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return permission_denied();
    };

    if action.ends_with(":addVersion") {
        let secret = action.trim_end_matches(":addVersion").to_string();
        if !who
            .allow(Capability::Update, &secret_target("/", &secret))
            .await
        {
            return permission_denied();
        }
        add_version(state, &who, project, secret, body).await
    } else {
        gcp_error(400, "Unknown action", "INVALID_ARGUMENT")
    }
}

async fn add_version(
    state: AppState,
    who: &Principal,
    project: String,
    secret: String,
    body: Value,
) -> Response {
    let data_b64 = body
        .get("payload")
        .and_then(|p| p.get("data"))
        .and_then(|d| d.as_str())
        .unwrap_or("");

    let plaintext = match B64.decode(data_b64) {
        Ok(bytes) => bytes,
        Err(_) => return gcp_error(400, "Invalid base64 in payload.data", "INVALID_ARGUMENT"),
    };

    match state
        .store
        .put(
            state.default_env_id,
            "/",
            &secret,
            &plaintext,
            "bytes",
            None,
        )
        .await
    {
        Ok(sv) => {
            state
                .audit(
                    who,
                    "secret.write",
                    &resource(&secret),
                    audit_meta_version("AddSecretVersion", sv.version.version_num),
                )
                .await;
            (
                StatusCode::OK,
                Json(json!({
                    "name": version_resource(&project, &secret, sv.version.version_num),
                    "state": "ENABLED",
                    "createTime": rfc3339_now(),
                })),
            )
                .into_response()
        }
        Err(e) => gcp_error(500, &e.to_string(), "INTERNAL"),
    }
}

// ── GET /v1/projects/:project/secrets/*action ─────────────────────────────────

pub async fn get_action(
    State(state): State<AppState>,
    Path((project, action)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return permission_denied();
    };

    if let Some((secret, version_part)) = action.split_once("/versions/") {
        if !who
            .allow(Capability::Read, &secret_target("/", secret))
            .await
        {
            return permission_denied();
        }
        let version_str = version_part.trim_end_matches(":access");
        let version: Option<i32> = if version_str == "latest" {
            None
        } else {
            version_str.parse().ok()
        };

        return match state
            .store
            .get(state.default_env_id, "/", secret, version)
            .await
        {
            Ok(sv) => {
                // Guard: placeholder versions (created by create_secret) are not accessible
                if sv.version.value_type == "gcp-placeholder" {
                    return gcp_error(
                        404,
                        &format!(
                            "Secret [{secret}] version [{}] is not accessible.",
                            sv.version.version_num
                        ),
                        "NOT_FOUND",
                    );
                }
                let encoded = B64.encode(&sv.plaintext);
                let ver_num = sv.version.version_num;
                // Either form of the path returns the value, so either is a read.
                let op = if version_part.ends_with(":access") {
                    "AccessSecretVersion"
                } else {
                    "GetSecretVersion"
                };
                state
                    .audit(
                        &who,
                        "secret.read",
                        &resource(secret),
                        audit_meta_version(op, ver_num),
                    )
                    .await;
                (
                    StatusCode::OK,
                    Json(json!({
                        "name": version_resource(&project, secret, ver_num),
                        "payload": { "data": encoded, "dataCrc32c": "0" },
                    })),
                )
                    .into_response()
            }
            Err(_) => not_found(secret),
        };
    }

    // Metadata request
    let secret = &action;
    if !who
        .allow(Capability::Read, &secret_target("/", secret))
        .await
    {
        return permission_denied();
    }
    match state
        .store
        .get(state.default_env_id, "/", secret, None)
        .await
    {
        Ok(sv) => {
            state
                .audit(
                    &who,
                    "secret.describe",
                    &resource(secret),
                    audit_meta("GetSecret"),
                )
                .await;
            (StatusCode::OK, Json(json!({
                "name": secret_resource(&project, secret),
                "replication": {"automatic": {}},
                "createTime": sv.secret.created_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            }))).into_response()
        }
        Err(_) => not_found(secret),
    }
}

// ── DELETE /v1/projects/:project/secrets/*action ──────────────────────────────

pub async fn delete_action(
    State(state): State<AppState>,
    Path((_project, action)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return permission_denied();
    };

    let secret = &action;
    if !who
        .allow(Capability::Delete, &secret_target("/", secret))
        .await
    {
        return permission_denied();
    }
    match state
        .store
        .get(state.default_env_id, "/", secret, None)
        .await
    {
        Ok(sv) => {
            if state.store.delete(sv.secret.id).await.is_ok() {
                state
                    .audit(
                        &who,
                        "secret.delete",
                        &resource(secret),
                        audit_meta("DeleteSecret"),
                    )
                    .await;
            }
            (StatusCode::OK, Json(json!({}))).into_response()
        }
        Err(_) => not_found(secret),
    }
}
