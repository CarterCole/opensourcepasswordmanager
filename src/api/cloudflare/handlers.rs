//! Cloudflare Secrets Store wire-compat handlers.
//! Values are write-only — never returned after creation.
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::common::{require_auth, secret_target, AppState};
use crate::auth::policy::Capability;

// ── response wrapper ──────────────────────────────────────────────────────────

fn cf_ok(result: Value) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "success": true, "errors": [], "messages": [], "result": result,
        })),
    )
        .into_response()
}

fn cf_ok_with_info(result: Value, count: usize) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "success": true, "errors": [], "messages": [], "result": result,
            "result_info": { "count": count, "page": 1, "per_page": 25, "total_count": count },
        })),
    )
        .into_response()
}

fn cf_error(status: StatusCode, code: u32, message: &str) -> Response {
    let message = crate::api::client_message(status, message);
    (
        status,
        Json(json!({
            "success": false,
            "errors": [{"code": code, "message": message}],
            "messages": [], "result": null,
        })),
    )
        .into_response()
}

fn cf_forbidden() -> Response {
    cf_error(StatusCode::FORBIDDEN, 9109, "Not authorized")
}

fn rfc3339_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn store_object(store_id: &str, name: &str) -> Value {
    json!({ "id": store_id, "name": name, "created_on": rfc3339_now(), "modified_on": rfc3339_now() })
}

fn secret_meta_object(secret_id: &str, name: &str, store_id: &str) -> Value {
    json!({
        "id": secret_id, "name": name, "store_id": store_id,
        "status": "active", "created_on": rfc3339_now(), "modified_on": rfc3339_now(),
    })
}

fn cf_path(store: &str) -> String {
    format!("/cf/{store}")
}

/// Policy target of a store: `secret/cf/<store>`.
fn store_target(store: &str) -> String {
    secret_target("/cf", store)
}

/// Policy target of a secret in a store: `secret/cf/<store>/<name>`.
fn entry_target(store: &str, name: &str) -> String {
    secret_target(&cf_path(store), name)
}

/// The most secrets one batch create may carry.
const MAX_BATCH_SECRETS: usize = 100;

/// What the audit log calls a secret in a store: its stored folder and name. The
/// store folder (`/cf/<store>`) has no trailing slash, so one is added between.
fn resource(store: &str, name: &str) -> String {
    format!("{}/{name}", cf_path(store))
}

/// Audit metadata for the operation `op`. Never holds a secret value.
fn audit_meta(op: &str) -> Value {
    json!({ "api": "cloudflare", "op": op })
}

/// Audit metadata for an operation that stored version `version`.
fn audit_meta_version(op: &str, version: i32) -> Value {
    json!({ "api": "cloudflare", "op": op, "version": version })
}

// ── quota ─────────────────────────────────────────────────────────────────────

pub async fn get_quota(
    State(state): State<AppState>,
    Path((_account,)): Path<(String,)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    if !who.allow(Capability::List, &secret_target("/", "")).await {
        return cf_forbidden();
    }
    let count = state
        .store
        .list(state.default_env_id, "/")
        .await
        .map(|l| l.len())
        .unwrap_or(0);
    cf_ok(json!({ "count": count, "limit": 10000 }))
}

// ── stores ────────────────────────────────────────────────────────────────────

pub async fn list_stores(
    State(state): State<AppState>,
    Path((_account,)): Path<(String,)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    if !who.allow(Capability::List, &secret_target("/", "cf")).await {
        return cf_forbidden();
    }
    let store_id = Uuid::new_v4().to_string();
    cf_ok(json!([store_object(&store_id, "default")]))
}

pub async fn create_store(
    State(state): State<AppState>,
    Path((_account,)): Path<(String,)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("default");
    if !who.allow(Capability::Update, &store_target(name)).await {
        return cf_forbidden();
    }
    let store_id = Uuid::new_v4().to_string();
    cf_ok(store_object(&store_id, name))
}

pub async fn get_store(
    State(state): State<AppState>,
    Path((_account, store)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    if !who.allow(Capability::Read, &store_target(&store)).await {
        return cf_forbidden();
    }
    cf_ok(store_object(&store, "default"))
}

pub async fn delete_store(
    State(state): State<AppState>,
    Path((_account, store)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    if !who.allow(Capability::Delete, &store_target(&store)).await {
        return cf_forbidden();
    }
    cf_ok(Value::Null)
}

// ── secrets ───────────────────────────────────────────────────────────────────

pub async fn list_store_secrets(
    State(state): State<AppState>,
    Path((_account, store)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    if !who.allow(Capability::List, &store_target(&store)).await {
        return cf_forbidden();
    }
    let path = cf_path(&store);
    match state.store.list(state.default_env_id, &path).await {
        Ok(secrets) => {
            // The backend matches by prefix; keep neighbouring stores out.
            let items: Vec<Value> = secrets
                .iter()
                .filter(|s| s.path == path)
                .map(|s| secret_meta_object(&s.id.to_string(), &s.name, &store))
                .collect();
            let n = items.len();
            state
                .audit(&who, "secret.list", &path, audit_meta("ListSecrets"))
                .await;
            cf_ok_with_info(json!(items), n)
        }
        Err(e) => cf_error(StatusCode::INTERNAL_SERVER_ERROR, 7000, &e.to_string()),
    }
}

pub async fn batch_create_secrets(
    State(state): State<AppState>,
    Path((_account, store)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    let path = cf_path(&store);

    let items = match body.as_array() {
        Some(a) => a.clone(),
        None => return cf_error(StatusCode::BAD_REQUEST, 7001, "body must be an array"),
    };
    // Refuse an oversized batch before writing any of it.
    if items.len() > MAX_BATCH_SECRETS {
        return cf_error(
            StatusCode::BAD_REQUEST,
            7001,
            &format!("a batch can have at most {MAX_BATCH_SECRETS} secrets"),
        );
    }

    // All or nothing: refuse the batch before writing any of it.
    let mut allowed = true;
    for name in items
        .iter()
        .filter_map(|item| item.get("name").and_then(|v| v.as_str()))
    {
        if !who
            .allow(Capability::Update, &entry_target(&store, name))
            .await
        {
            allowed = false;
            break;
        }
    }
    if !allowed {
        return cf_forbidden();
    }

    let mut results = Vec::new();
    for item in &items {
        let name = match item.get("name").and_then(|v| v.as_str()) {
            Some(n) => n,
            None => continue,
        };
        let value = item.get("text").and_then(|v| v.as_str()).unwrap_or("");
        if let Ok(sv) = state
            .store
            .put(
                state.default_env_id,
                &path,
                name,
                value.as_bytes(),
                "string",
                None,
            )
            .await
        {
            results.push(secret_meta_object(&sv.secret.id.to_string(), name, &store));
            state
                .audit(
                    &who,
                    "secret.write",
                    &resource(&store, name),
                    audit_meta_version("CreateSecrets", sv.version.version_num),
                )
                .await;
        }
    }

    cf_ok(json!(results))
}

pub async fn get_store_secret(
    State(state): State<AppState>,
    Path((_account, store, secret)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    if !who
        .allow(Capability::Read, &entry_target(&store, &secret))
        .await
    {
        return cf_forbidden();
    }
    let path = cf_path(&store);
    match state
        .store
        .get(state.default_env_id, &path, &secret, None)
        .await
    {
        Ok(sv) => {
            // Values are write-only here: this returns the metadata, never the value.
            state
                .audit(
                    &who,
                    "secret.describe",
                    &resource(&store, &secret),
                    audit_meta("GetSecret"),
                )
                .await;
            cf_ok(secret_meta_object(
                &sv.secret.id.to_string(),
                &secret,
                &store,
            ))
        }
        Err(_) => cf_error(StatusCode::NOT_FOUND, 7003, "Secret not found"),
    }
}

pub async fn update_store_secret(
    State(state): State<AppState>,
    Path((_account, store, secret)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    let path = cf_path(&store);
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&secret)
        .to_string();
    // The body may name a different secret than the URL; both must be allowed.
    let mut allowed = true;
    for n in [&secret, &name] {
        if !who
            .allow(Capability::Update, &entry_target(&store, n))
            .await
        {
            allowed = false;
            break;
        }
    }
    if !allowed {
        return cf_forbidden();
    }
    let value = body.get("text").and_then(|v| v.as_str()).unwrap_or("");

    match state
        .store
        .put(
            state.default_env_id,
            &path,
            &name,
            value.as_bytes(),
            "string",
            None,
        )
        .await
    {
        Ok(sv) => {
            state
                .audit(
                    &who,
                    "secret.write",
                    &resource(&store, &name),
                    audit_meta_version("UpdateSecret", sv.version.version_num),
                )
                .await;
            cf_ok(secret_meta_object(&sv.secret.id.to_string(), &name, &store))
        }
        Err(e) => cf_error(StatusCode::INTERNAL_SERVER_ERROR, 7000, &e.to_string()),
    }
}

pub async fn delete_store_secret(
    State(state): State<AppState>,
    Path((_account, store, secret)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(who) = require_auth(&state, &headers).await else {
        return cf_forbidden();
    };
    if !who
        .allow(Capability::Delete, &entry_target(&store, &secret))
        .await
    {
        return cf_forbidden();
    }
    let path = cf_path(&store);
    match state
        .store
        .get(state.default_env_id, &path, &secret, None)
        .await
    {
        Ok(sv) => {
            if state.store.delete(sv.secret.id).await.is_ok() {
                state
                    .audit(
                        &who,
                        "secret.delete",
                        &resource(&store, &secret),
                        audit_meta("DeleteSecret"),
                    )
                    .await;
            }
            cf_ok(json!({ "id": sv.secret.id.to_string() }))
        }
        Err(_) => cf_error(StatusCode::NOT_FOUND, 7003, "Secret not found"),
    }
}
