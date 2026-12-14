//! /api/v1/passwords — bring website logins in from other password managers.
//!
//! - `POST /passwords/import` reads an export file (Google Password Manager,
//!   Apple Passwords, Bitwarden/Vaultwarden, CXF) and writes its logins, or with
//!   `dry_run` only says what it would do. Importing the same file again changes
//!   only what changed.
//! - `/passwords/sources` are Vaultwarden accounts kept in step on a schedule
//!   (and on demand with `POST /passwords/sources/:id/sync`).
//!
//! All of it sits behind `require_admin`: an import writes anywhere under its
//! folder, and a source holds a master password.
// Handlers here return `Result<_, Response>` so `?`-style early refusals read plainly.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::native::audit::{self, Actor, Target};
use crate::api::native::router::{require_admin, require_auth, NativeState};
use crate::auth::Claims;
use crate::core::SecretStore;
use crate::db::SecretBackend;
use crate::passwords::{
    self, bitwarden,
    store::{self as pwstore, Destination, OnExisting, Report, Skipped},
};

#[derive(Clone)]
pub struct PasswordsState {
    pub native: NativeState,
    pub store: Arc<SecretStore>,
    pub db: Arc<dyn SecretBackend>,
    pub default_org_id: Uuid,
    pub default_env_id: Uuid,
    pub http: reqwest::Client,
}

impl PasswordsState {
    pub fn new(
        native: NativeState,
        store: Arc<SecretStore>,
        db: Arc<dyn SecretBackend>,
        default_org_id: Uuid,
        default_env_id: Uuid,
    ) -> Self {
        Self {
            native,
            store,
            db,
            default_org_id,
            default_env_id,
            http: http_client(),
        }
    }
}

/// The client used to reach Vaultwarden. It follows no redirects: a sign-in
/// carries a password hash or API key secret, which must go only where the
/// source says.
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("secretd/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client")
}

/// Largest export file accepted, as the JSON request that carries it.
const MAX_IMPORT_BYTES: usize = 32 * 1024 * 1024;
/// At most this many per-login lines in a response; the counts cover them all.
const MAX_ENTRIES: usize = 5000;

pub fn passwords_router(state: PasswordsState) -> Router {
    Router::new()
        .route("/api/v1/passwords/import", post(import))
        .route(
            "/api/v1/passwords/sources",
            get(list_sources).post(create_source),
        )
        .route(
            "/api/v1/passwords/sources/:id",
            get(get_source).patch(update_source).delete(delete_source),
        )
        .route("/api/v1/passwords/sources/:id/sync", post(sync_now))
        .layer(DefaultBodyLimit::max(MAX_IMPORT_BYTES))
        .layer(middleware::from_fn(require_admin))
        .layer(middleware::from_fn_with_state(
            state.native.clone(),
            require_auth,
        ))
        .with_state(state)
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    let msg = msg.into();
    let msg = crate::api::client_message(status, &msg);
    (status, Json(json!({ "error": msg }))).into_response()
}

fn db_err(e: impl std::fmt::Display) -> Response {
    tracing::error!("passwords: database error: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "database error")
}

fn org_of(claims: &Claims) -> Result<Uuid, Response> {
    Uuid::parse_str(&claims.org).map_err(|_| err(StatusCode::FORBIDDEN, "no organization"))
}

/// The environment behind the org's root `secret` mount, where the web UI's
/// Secrets page reads.
async fn env_for(s: &PasswordsState, org: Uuid) -> Result<Uuid, Response> {
    match s.db.get_vault_mount(org, "", "secret").await {
        Ok(m) => {
            if let Some(env) = m.environment_id {
                return Ok(env);
            }
        }
        Err(crate::db::DbError::NotFound) => {}
        Err(e) => return Err(db_err(e)),
    }
    if org == s.default_org_id {
        Ok(s.default_env_id)
    } else {
        Err(err(
            StatusCode::CONFLICT,
            "this organization has no `secret` mount to put logins in",
        ))
    }
}

fn folder_or_default(f: Option<&str>) -> Result<String, Response> {
    passwords::check_folder(f.unwrap_or(passwords::DEFAULT_FOLDER))
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))
}

fn report_json(mut r: Report, extra: Value) -> Value {
    let truncated = r.entries.len() > MAX_ENTRIES;
    r.entries.truncate(MAX_ENTRIES);
    let mut v = serde_json::to_value(&r).unwrap_or(Value::Null);
    if let (Some(o), Value::Object(e)) = (v.as_object_mut(), extra) {
        o.insert("entries_truncated".into(), Value::Bool(truncated));
        o.extend(e);
    }
    v
}

// ── import ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ImportBody {
    /// The export file's text.
    pub content: String,
    /// Where the file came from: `google`, `apple`, `bitwarden`, `vaultwarden`
    /// or anything else (recorded on each login as its `source`).
    pub source: Option<String>,
    /// Folder in the `secret` mount; `logins` by default.
    pub folder: Option<String>,
    #[serde(default)]
    pub on_existing: OnExisting,
    /// Only report what would happen.
    #[serde(default)]
    pub dry_run: bool,
}

/// POST /api/v1/passwords/import
pub async fn import(
    State(s): State<PasswordsState>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<ImportBody>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let folder = match folder_or_default(body.folder.as_deref()) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let source = passwords::segment(
        body.source
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("import"),
    )
    .to_lowercase();
    let content = Zeroizing::new(body.content);
    let (format, parsed) = match passwords::formats::parse(&content) {
        Ok(p) => p,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let env = match env_for(&s, org).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let dest = Destination {
        store: &s.store,
        env,
        folder: &folder,
        source: &source,
        actor: Uuid::parse_str(&claims.sub).ok(),
        on_existing: body.on_existing,
        dry_run: body.dry_run,
    };
    let mut report = pwstore::write_all(&dest, parsed.logins).await;
    report.skipped = parsed
        .skipped
        .into_iter()
        .map(|(row, reason)| Skipped { row, reason })
        .collect();

    if !body.dry_run {
        audit::record(
            &s.native.pool,
            Some(org),
            Actor::of(&claims),
            "passwords.import",
            Target {
                kind: "folder",
                id: None,
                name: Some(&format!("secret/{folder}")),
            },
            json!({ "source": source, "format": format, "result": report.summary() }),
        )
        .await;
    }
    Json(report_json(
        report,
        json!({ "format": format, "folder": folder, "source": source }),
    ))
    .into_response()
}

// ── sources ──────────────────────────────────────────────────────────────────

const SOURCE_COLS: &str = "id, kind, name, server_url, email, client_id, folder, \
    interval_minutes, remove_missing, enabled, created_at, updated_at, next_run_at, \
    last_run_at, last_success_at, last_error, last_report";

fn source_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": r.get::<Uuid, _>("id"),
        "kind": r.get::<String, _>("kind"),
        "name": r.get::<String, _>("name"),
        "server_url": r.get::<String, _>("server_url"),
        "email": r.get::<String, _>("email"),
        "client_id": r.get::<Option<String>, _>("client_id"),
        "folder": r.get::<String, _>("folder"),
        "interval_minutes": r.get::<i32, _>("interval_minutes"),
        "remove_missing": r.get::<bool, _>("remove_missing"),
        "enabled": r.get::<bool, _>("enabled"),
        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
        "updated_at": r.get::<DateTime<Utc>, _>("updated_at"),
        "next_run_at": r.get::<DateTime<Utc>, _>("next_run_at"),
        "last_run_at": r.get::<Option<DateTime<Utc>>, _>("last_run_at"),
        "last_success_at": r.get::<Option<DateTime<Utc>>, _>("last_success_at"),
        "last_error": r.get::<Option<String>, _>("last_error"),
        "last_report": r.get::<Option<Value>, _>("last_report"),
    })
}

/// The sealed part of a source.
#[derive(serde::Serialize, Deserialize)]
struct SourceSecrets {
    master_password: String,
    client_secret: Option<String>,
}

impl Drop for SourceSecrets {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.master_password.zeroize();
        if let Some(c) = self.client_secret.as_mut() {
            c.zeroize();
        }
    }
}

fn seal_context(id: Uuid) -> Vec<u8> {
    crate::core::crypto::seal_context("password_sources.secrets", id)
}

fn seal(s: &PasswordsState, id: Uuid, secrets: &SourceSecrets) -> anyhow::Result<Vec<u8>> {
    let bytes = Zeroizing::new(serde_json::to_vec(secrets)?);
    s.native.crypto.seal_bound(&bytes, &seal_context(id))
}

fn open(s: &PasswordsState, id: Uuid, blob: &[u8]) -> anyhow::Result<SourceSecrets> {
    let bytes = Zeroizing::new(s.native.crypto.open_bound(blob, &seal_context(id))?);
    Ok(serde_json::from_slice(&bytes)?)
}

const MIN_INTERVAL: i32 = 5;
const MAX_INTERVAL: i32 = 10080;
const DEFAULT_INTERVAL: i32 = 60;

fn check_url(u: &str) -> Result<String, Response> {
    let u = u.trim().trim_end_matches('/');
    match url::Url::parse(u) {
        Ok(p) if matches!(p.scheme(), "https" | "http") && p.host_str().is_some() => {
            Ok(u.to_string())
        }
        _ => Err(err(
            StatusCode::BAD_REQUEST,
            "server_url must be an http(s) URL, e.g. https://vault.example.com",
        )),
    }
}

fn check_interval(i: Option<i32>) -> Result<i32, Response> {
    let i = i.unwrap_or(DEFAULT_INTERVAL);
    if (MIN_INTERVAL..=MAX_INTERVAL).contains(&i) {
        Ok(i)
    } else {
        Err(err(
            StatusCode::BAD_REQUEST,
            format!("interval_minutes must be {MIN_INTERVAL} to {MAX_INTERVAL}"),
        ))
    }
}

fn blank_to_none(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// GET /api/v1/passwords/sources
pub async fn list_sources(
    State(s): State<PasswordsState>,
    Extension(claims): Extension<Claims>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    match sqlx::query(&format!(
        "SELECT {SOURCE_COLS} FROM password_sources WHERE org_id = $1 ORDER BY name"
    ))
    .bind(org)
    .fetch_all(&s.native.pool)
    .await
    {
        Ok(rows) => Json(json!({ "sources": rows.iter().map(source_json).collect::<Vec<_>>() }))
            .into_response(),
        Err(e) => db_err(e),
    }
}

async fn load(s: &PasswordsState, org: Uuid, id: Uuid) -> Result<sqlx::postgres::PgRow, Response> {
    sqlx::query(&format!(
        "SELECT {SOURCE_COLS}, org_id, secrets_sealed FROM password_sources \
         WHERE id = $1 AND org_id = $2"
    ))
    .bind(id)
    .bind(org)
    .fetch_optional(&s.native.pool)
    .await
    .map_err(db_err)?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such source"))
}

/// GET /api/v1/passwords/sources/:id
pub async fn get_source(
    State(s): State<PasswordsState>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    match load(&s, org, id).await {
        Ok(r) => Json(source_json(&r)).into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct CreateSource {
    pub name: String,
    /// Only `vaultwarden` (which covers Bitwarden servers too).
    pub kind: Option<String>,
    pub server_url: String,
    pub email: String,
    pub master_password: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub folder: Option<String>,
    pub interval_minutes: Option<i32>,
    pub remove_missing: Option<bool>,
}

/// POST /api/v1/passwords/sources — check the account can be read, save it, and
/// run the first sync. Answers with the source and that sync's report.
pub async fn create_source(
    State(s): State<PasswordsState>,
    Extension(claims): Extension<Claims>,
    Json(b): Json<CreateSource>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if b.kind
        .as_deref()
        .is_some_and(|k| k != "vaultwarden" && k != "bitwarden")
    {
        return err(
            StatusCode::BAD_REQUEST,
            "kind must be vaultwarden; Google and Apple have no sync API, so import their export file instead",
        );
    }
    let name = b.name.trim().to_string();
    if name.is_empty() || name.len() > 100 {
        return err(StatusCode::BAD_REQUEST, "name must be 1 to 100 characters");
    }
    let email = b.email.trim().to_string();
    if !email.contains('@') {
        return err(
            StatusCode::BAD_REQUEST,
            "email must be the account's email address",
        );
    }
    if b.master_password.is_empty() {
        return err(StatusCode::BAD_REQUEST, "master_password is required");
    }
    let client_id = blank_to_none(b.client_id);
    let client_secret = blank_to_none(b.client_secret);
    if client_id.is_some() != client_secret.is_some() {
        return err(
            StatusCode::BAD_REQUEST,
            "give both client_id and client_secret (the account's API key), or neither",
        );
    }
    if client_id
        .as_deref()
        .is_some_and(|c| !c.starts_with("user."))
    {
        return err(
            StatusCode::BAD_REQUEST,
            "client_id must be the account's personal API key id (user.…), not an organization key",
        );
    }
    let (server_url, folder, interval) = match (
        check_url(&b.server_url),
        folder_or_default(b.folder.as_deref()),
        check_interval(b.interval_minutes),
    ) {
        (Ok(u), Ok(f), Ok(i)) => (u, f, i),
        (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => return r,
    };
    if let Err(r) = env_for(&s, org).await {
        return r;
    }

    let id = Uuid::new_v4();
    let secrets = SourceSecrets {
        master_password: b.master_password,
        client_secret,
    };
    // Prove the account opens before keeping its password.
    let device = id.to_string();
    let acct = bitwarden::Account {
        server_url: &server_url,
        email: &email,
        master_password: &secrets.master_password,
        api_key: client_id.as_deref().zip(secrets.client_secret.as_deref()),
        device_id: &device,
    };
    if let Err(e) = bitwarden::fetch(&s.http, &acct).await {
        return err(
            StatusCode::BAD_REQUEST,
            format!("could not read the Vaultwarden account: {e:#}"),
        );
    }
    let sealed = match seal(&s, id, &secrets) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("passwords: sealing a source: {e}");
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not seal the credentials",
            );
        }
    };
    let inserted = sqlx::query(
        "INSERT INTO password_sources
            (id, org_id, kind, name, server_url, email, client_id, secrets_sealed,
             folder, interval_minutes, remove_missing, created_by, next_run_at)
         VALUES ($1, $2, 'vaultwarden', $3, $4, $5, $6, $7, $8, $9, $10, $11,
                 -- The first sync runs right away, below.
                 NOW() + make_interval(mins => $9))",
    )
    .bind(id)
    .bind(org)
    .bind(&name)
    .bind(&server_url)
    .bind(&email)
    .bind(&client_id)
    .bind(&sealed)
    .bind(&folder)
    .bind(interval)
    .bind(b.remove_missing.unwrap_or(true))
    .bind(Uuid::parse_str(&claims.sub).ok())
    .execute(&s.native.pool)
    .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(d)) if d.is_unique_violation() => {
            return err(
                StatusCode::CONFLICT,
                format!("a source named {name:?} exists"),
            )
        }
        Err(e) => return db_err(e),
    }
    audit::record(
        &s.native.pool,
        Some(org),
        Actor::of(&claims),
        "passwords.source.create",
        Target {
            kind: "password_source",
            id: Some(id),
            name: Some(&name),
        },
        json!({ "server_url": server_url, "email": email, "folder": folder, "api_key": client_id.is_some() }),
    )
    .await;

    let report = run_and_record(&s, id).await;
    let row = match load(&s, org, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    (
        StatusCode::CREATED,
        Json(json!({ "source": source_json(&row), "report": report })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct UpdateSource {
    pub enabled: Option<bool>,
    pub interval_minutes: Option<i32>,
    pub remove_missing: Option<bool>,
    /// New credentials; checked against the server before they are kept.
    pub master_password: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

/// PATCH /api/v1/passwords/sources/:id
pub async fn update_source(
    State(s): State<PasswordsState>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
    Json(b): Json<UpdateSource>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let row = match load(&s, org, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let interval = match b
        .interval_minutes
        .map(|i| check_interval(Some(i)))
        .transpose()
    {
        Ok(i) => i,
        Err(r) => return r,
    };

    let new_creds =
        b.master_password.is_some() || b.client_id.is_some() || b.client_secret.is_some();
    let mut sealed: Option<Vec<u8>> = None;
    let mut client_id: Option<String> = row.get("client_id");
    if new_creds {
        let mut secrets = match open(&s, id, &row.get::<Vec<u8>, _>("secrets_sealed")) {
            Ok(x) => x,
            Err(e) => {
                tracing::error!("passwords: opening source {id}: {e}");
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not open the stored credentials",
                );
            }
        };
        if let Some(p) = b.master_password.filter(|p| !p.is_empty()) {
            secrets.master_password = p;
        }
        // An empty client_id clears the API key.
        if let Some(c) = b.client_id {
            client_id = blank_to_none(Some(c));
            if client_id.is_none() {
                secrets.client_secret = None;
            }
        }
        if let Some(c) = blank_to_none(b.client_secret) {
            secrets.client_secret = Some(c);
        }
        if client_id.is_some() != secrets.client_secret.is_some() {
            return err(
                StatusCode::BAD_REQUEST,
                "give both client_id and client_secret (the account's API key), or neither",
            );
        }
        let (url, email): (String, String) = (row.get("server_url"), row.get("email"));
        let device = id.to_string();
        let acct = bitwarden::Account {
            server_url: &url,
            email: &email,
            master_password: &secrets.master_password,
            api_key: client_id.as_deref().zip(secrets.client_secret.as_deref()),
            device_id: &device,
        };
        if let Err(e) = bitwarden::fetch(&s.http, &acct).await {
            return err(
                StatusCode::BAD_REQUEST,
                format!("could not read the Vaultwarden account: {e:#}"),
            );
        }
        sealed = match seal(&s, id, &secrets) {
            Ok(b) => Some(b),
            Err(e) => {
                tracing::error!("passwords: sealing a source: {e}");
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not seal the credentials",
                );
            }
        };
    }

    let updated = sqlx::query(&format!(
        "UPDATE password_sources SET
            enabled = COALESCE($3, enabled),
            interval_minutes = COALESCE($4, interval_minutes),
            remove_missing = COALESCE($5, remove_missing),
            secrets_sealed = COALESCE($6, secrets_sealed),
            client_id = CASE WHEN $6::bytea IS NULL THEN client_id ELSE $7 END,
            -- Re-enabling or new credentials: run at the next tick.
            next_run_at = CASE WHEN $6::bytea IS NOT NULL OR ($3 AND NOT enabled)
                               THEN NOW() ELSE next_run_at END,
            updated_at = NOW()
         WHERE id = $1 AND org_id = $2
         RETURNING {SOURCE_COLS}"
    ))
    .bind(id)
    .bind(org)
    .bind(b.enabled)
    .bind(interval)
    .bind(b.remove_missing)
    .bind(sealed.as_deref())
    .bind(&client_id)
    .fetch_one(&s.native.pool)
    .await;
    match updated {
        Ok(r) => {
            audit::record(
                &s.native.pool,
                Some(org),
                Actor::of(&claims),
                "passwords.source.update",
                Target {
                    kind: "password_source",
                    id: Some(id),
                    name: Some(&r.get::<String, _>("name")),
                },
                json!({ "enabled": b.enabled, "interval_minutes": interval,
                        "remove_missing": b.remove_missing, "credentials": new_creds }),
            )
            .await;
            Json(source_json(&r)).into_response()
        }
        Err(e) => db_err(e),
    }
}

/// DELETE /api/v1/passwords/sources/:id — stop syncing. The logins it brought
/// in stay.
pub async fn delete_source(
    State(s): State<PasswordsState>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    match sqlx::query("DELETE FROM password_sources WHERE id = $1 AND org_id = $2 RETURNING name")
        .bind(id)
        .bind(org)
        .fetch_optional(&s.native.pool)
        .await
    {
        Ok(Some(r)) => {
            audit::record(
                &s.native.pool,
                Some(org),
                Actor::of(&claims),
                "passwords.source.delete",
                Target {
                    kind: "password_source",
                    id: Some(id),
                    name: Some(&r.get::<String, _>("name")),
                },
                json!({}),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "no such source"),
        Err(e) => db_err(e),
    }
}

/// POST /api/v1/passwords/sources/:id/sync — sync now; answers with the report.
pub async fn sync_now(
    State(s): State<PasswordsState>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = load(&s, org, id).await {
        return r;
    }
    // Push the next scheduled run out so the scheduler does not start the same
    // sync alongside this one.
    let _ = sqlx::query(
        "UPDATE password_sources
            SET next_run_at = NOW() + make_interval(mins => interval_minutes)
          WHERE id = $1",
    )
    .bind(id)
    .execute(&s.native.pool)
    .await;
    let report = run_and_record(&s, id).await;
    let status = if report.get("error").is_some() {
        StatusCode::BAD_GATEWAY
    } else {
        StatusCode::OK
    };
    (status, Json(report)).into_response()
}

// ── running a sync ───────────────────────────────────────────────────────────

/// Sync one source and record the outcome on its row (and in the audit log).
/// Returns the report, or `{"error": ...}`.
pub async fn run_and_record(s: &PasswordsState, id: Uuid) -> Value {
    let started = Utc::now();
    let outcome = run(s, id).await;
    let (org, name) = match sqlx::query("SELECT org_id, name FROM password_sources WHERE id = $1")
        .bind(id)
        .fetch_optional(&s.native.pool)
        .await
    {
        Ok(Some(r)) => (r.get::<Uuid, _>("org_id"), r.get::<String, _>("name")),
        // Deleted while it ran.
        _ => return json!({ "error": "the source was deleted" }),
    };
    let (value, summary, error) = match outcome {
        Ok(report) => {
            let summary = report.summary();
            (report_json(report, json!({})), summary, None)
        }
        Err(e) => {
            let msg = format!("{e:#}");
            tracing::warn!("passwords: sync of source {id} failed: {msg}");
            (json!({ "error": msg }), Value::Null, Some(msg))
        }
    };
    let _ = sqlx::query(
        "UPDATE password_sources SET
            last_run_at = $2,
            last_success_at = CASE WHEN $3::text IS NULL THEN NOW() ELSE last_success_at END,
            last_error = $3,
            last_report = CASE WHEN $3::text IS NULL THEN $4 ELSE last_report END
         WHERE id = $1",
    )
    .bind(id)
    .bind(started)
    .bind(&error)
    .bind(&summary)
    .execute(&s.native.pool)
    .await
    .map_err(|e| tracing::error!("passwords: recording sync of {id}: {e}"));
    audit::record(
        &s.native.pool,
        Some(org),
        Actor {
            id: None,
            kind: "system",
            email: None,
        },
        "passwords.sync",
        Target {
            kind: "password_source",
            id: Some(id),
            name: Some(&name),
        },
        match &error {
            None => json!({ "result": summary }),
            Some(e) => json!({ "error": e }),
        },
    )
    .await;
    value
}

async fn run(s: &PasswordsState, id: Uuid) -> anyhow::Result<Report> {
    let row = sqlx::query(
        "SELECT org_id, name, server_url, email, client_id, secrets_sealed, folder, remove_missing
           FROM password_sources WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&s.native.pool)
    .await?;
    let org: Uuid = row.get("org_id");
    let name: String = row.get("name");
    let folder: String = row.get("folder");
    let (url, email): (String, String) = (row.get("server_url"), row.get("email"));
    let client_id: Option<String> = row.get("client_id");
    let secrets = open(s, id, &row.get::<Vec<u8>, _>("secrets_sealed"))?;
    let env = env_for(s, org)
        .await
        .map_err(|_| anyhow::anyhow!("no `secret` mount to write logins into"))?;

    let device = id.to_string();
    let vault = bitwarden::fetch(
        &s.http,
        &bitwarden::Account {
            server_url: &url,
            email: &email,
            master_password: &secrets.master_password,
            api_key: client_id.as_deref().zip(secrets.client_secret.as_deref()),
            device_id: &device,
        },
    )
    .await?;

    let source = format!("vaultwarden:{}", passwords::segment(&name).to_lowercase());
    let dest = Destination {
        store: &s.store,
        env,
        folder: &folder,
        source: &source,
        actor: None,
        on_existing: OnExisting::Update,
        dry_run: false,
    };
    let mut report = Report {
        total: vault.logins.len(),
        ..Default::default()
    };
    report.skipped = vault
        .failed
        .iter()
        .enumerate()
        .map(|(i, (rid, why))| Skipped {
            row: i + 1,
            reason: format!("item {rid}: {why}"),
        })
        .collect();

    let ids: Vec<String> = vault.logins.iter().map(|r| r.id.clone()).collect();
    // Items that could not be decrypted are still there: never treat them as gone.
    let present: Vec<String> = ids
        .iter()
        .cloned()
        .chain(vault.failed.iter().map(|(rid, _)| rid.clone()))
        .collect();
    let revisions: Vec<String> = vault.logins.iter().map(|r| r.revision.clone()).collect();
    let (merged, duplicates) = pwstore::dedupe(vault.logins.into_iter().map(|r| r.login).collect());
    report.duplicates = duplicates;
    let mut seen_secrets = std::collections::HashSet::new();
    for (login, idxs) in merged {
        let entry = pwstore::write(&dest, &login).await;
        if let (Some(secret_id), Some(version)) = (entry.secret_id, entry.version) {
            seen_secrets.insert(secret_id);
            let (path, name) = dest.location(&login);
            for i in idxs {
                sqlx::query(
                    "INSERT INTO password_source_items
                        (source_id, remote_id, secret_id, path, name, version, revision)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT (source_id, remote_id) DO UPDATE SET
                        secret_id = EXCLUDED.secret_id, path = EXCLUDED.path,
                        name = EXCLUDED.name, version = EXCLUDED.version,
                        revision = EXCLUDED.revision",
                )
                .bind(id)
                .bind(&ids[i])
                .bind(secret_id)
                .bind(&path)
                .bind(&name)
                .bind(version)
                .bind(&revisions[i])
                .execute(&s.native.pool)
                .await?;
            }
        }
        report.count(entry);
    }

    // Items gone from the account. Its logins go too, but only where nobody has
    // written since this source did (same version, still marked as this source's)
    // and no other item of the account still maps there. A login only one sync
    // ever failed to write is left alone.
    let gone = sqlx::query(
        "SELECT remote_id, secret_id, path, name, version FROM password_source_items
          WHERE source_id = $1 AND NOT (remote_id = ANY($2))",
    )
    .bind(id)
    .bind(&present)
    .fetch_all(&s.native.pool)
    .await?;
    let remove = row.get::<bool, _>("remove_missing") && report.failed == 0;
    for g in &gone {
        let secret_id: Uuid = g.get("secret_id");
        let (path, name): (String, String) = (g.get("path"), g.get("name"));
        let version: i32 = g.get("version");
        if remove && !seen_secrets.contains(&secret_id) {
            if let Ok(v) = s.store.get(env, &path, &name, None).await {
                let ours = serde_json::from_slice::<Value>(&v.plaintext)
                    .ok()
                    .and_then(|m| m.get("source").and_then(Value::as_str).map(String::from))
                    .is_some_and(|src| src == source);
                if v.secret.id == secret_id
                    && v.version.version_num == version
                    && v.version.deleted_at.is_none()
                    && ours
                {
                    s.store
                        .backend()
                        .soft_delete_versions(secret_id, &[version])
                        .await?;
                    report.count(pwstore::Entry {
                        path: format!("{}{}", path.trim_start_matches('/'), name),
                        action: pwstore::Action::Removed,
                        error: None,
                        secret_id: None,
                        version: None,
                    });
                }
            }
        }
        sqlx::query("DELETE FROM password_source_items WHERE source_id = $1 AND remote_id = $2")
            .bind(id)
            .bind(g.get::<String, _>("remote_id"))
            .execute(&s.native.pool)
            .await?;
    }
    Ok(report)
}

/// Run due syncs, forever: each minute, claim due sources one at a time (so
/// several instances share the work without running one twice) and sync them.
pub fn spawn_scheduler(s: PasswordsState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            loop {
                let claimed = sqlx::query(
                    "UPDATE password_sources
                        SET next_run_at = NOW() + make_interval(mins => interval_minutes)
                      WHERE id = (SELECT id FROM password_sources
                                   WHERE enabled AND next_run_at <= NOW()
                                   ORDER BY next_run_at
                                   LIMIT 1 FOR UPDATE SKIP LOCKED)
                      RETURNING id",
                )
                .fetch_optional(&s.native.pool)
                .await;
                match claimed {
                    Ok(Some(r)) => {
                        run_and_record(&s, r.get("id")).await;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::error!("passwords: scheduler: {e}");
                        break;
                    }
                }
            }
        }
    });
}
