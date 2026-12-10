//! The Vault KV lifecycle against the real storage backends, not the in-memory mock.
//!
//! SQLite always runs. PostgreSQL runs when `SECRETD_TEST_DATABASE_URL` points at a
//! database the test may write to (CI provides one).
mod common;

use std::sync::Arc;

use axum::{http::StatusCode, Router};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use opensourcepasswordmanager::{
    api::{
        aws::aws_router,
        common::AppState,
        vault::{auth::VaultState, vault_router},
    },
    auth::SessionService,
    core::{CryptoEngine, SecretStore},
    db::{
        postgres::PostgresBackend, sqlite::SqliteBackend, SecretBackend, SecretBinding, StoredValue,
    },
};

fn crypto() -> Arc<CryptoEngine> {
    common::test_kek_env();
    Arc::new(CryptoEngine::from_env().unwrap())
}

/// A secret written through the Vault API is the same secret through the AWS API.
async fn shared_with_aws(vault: &Router, aws: Router) {
    let data = json!({ "data": { "v": "shared" } });
    expect(vault, "POST", "/secret/data/a/b/c", data, StatusCode::OK).await;

    let call = |target: &str, body: Value| {
        let mut req = common::authed_req("POST", "/", body);
        let target = format!("secretsmanager.{target}").parse().unwrap();
        req.headers_mut().insert("X-Amz-Target", target);
        common::call(aws.clone(), req)
    };
    let (status, got) = call("GetSecretValue", json!({ "SecretId": "a/b/c" })).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["SecretString"], r#"{"v":"shared"}"#);

    let (status, listed) = call("ListSecrets", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let secrets = listed["SecretList"].as_array().unwrap();
    assert!(secrets.iter().any(|s| s["Name"] == "a/b/c"), "{listed}");

    let meta = "/secret/metadata/a/b/c";
    expect(vault, "DELETE", meta, Value::Null, StatusCode::NO_CONTENT).await;
}

fn apps(db: Arc<dyn SecretBackend>, org_id: Uuid, env_id: Uuid) -> (Router, Router) {
    let aws = aws_router(AppState {
        store: Arc::new(SecretStore::new(db.clone(), crypto())),
        db: db.clone(),
        dev_root_token: Some("test-token".into()),
        default_org_id: org_id,
        default_env_id: env_id,
        pg_pool: None,
        sessions: Arc::new(SessionService::from_secret("test-jwt-secret")),
    });
    (app(db, org_id, env_id), aws)
}

fn app(db: Arc<dyn SecretBackend>, org_id: Uuid, env_id: Uuid) -> Router {
    vault_router(VaultState {
        store: Arc::new(SecretStore::new(db.clone(), crypto())),
        db,
        dev_root_token: Some("test-token".into()),
        default_org_id: org_id,
        default_env_id: env_id,
        pg_pool: None,
        sessions: Arc::new(SessionService::from_secret("test-jwt-secret")),
    })
}

async fn send(app: &Router, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    common::call(app.clone(), common::json_req(method, uri, body)).await
}

async fn expect(app: &Router, method: &str, uri: &str, body: Value, status: StatusCode) -> Value {
    let (got, resp) = send(app, method, uri, body).await;
    assert_eq!(got, status, "{method} {uri}: {resp}");
    resp
}

async fn value(app: &Router, uri: &str) -> Value {
    expect(app, "GET", uri, Value::Null, StatusCode::OK).await["data"]["data"]["v"].clone()
}

async fn lifecycle(app: Router) {
    use StatusCode as S;
    let data = "/secret/data/team/db";
    let meta = "/secret/metadata/team/db";
    let write = |v: &str| json!({ "data": { "v": v } });

    expect(&app, "POST", data, write("one"), S::OK).await;
    expect(&app, "POST", data, write("two"), S::OK).await;
    expect(&app, "POST", "/secret/data/top", write("x"), S::OK).await;
    assert_eq!(value(&app, data).await, "two");
    assert_eq!(value(&app, &format!("{data}?version=1")).await, "one");

    // Listings show immediate children, with folders marked by a trailing slash.
    let root = expect(&app, "GET", "/secret/metadata", Value::Null, S::OK).await;
    assert_eq!(root["data"]["keys"], json!(["team/", "top"]));
    let team = "/secret/metadata/team?list=true";
    let listed = expect(&app, "GET", team, Value::Null, S::OK).await;
    assert_eq!(listed["data"]["keys"], json!(["db"]));

    // Deleting the latest version hides the secret without exposing the older one.
    expect(&app, "DELETE", data, Value::Null, S::NO_CONTENT).await;
    expect(&app, "GET", data, Value::Null, S::NOT_FOUND).await;
    expect(&app, "GET", meta, Value::Null, S::OK).await;
    let two = json!({ "versions": [2] });
    let undelete = "/secret/undelete/team/db";
    expect(&app, "POST", undelete, two.clone(), S::NO_CONTENT).await;
    assert_eq!(value(&app, data).await, "two");

    // A new version can be written on top of a deleted one.
    let delete = "/secret/delete/team/db";
    expect(&app, "POST", delete, two, S::NO_CONTENT).await;
    expect(&app, "POST", data, write("three"), S::OK).await;
    assert_eq!(value(&app, data).await, "three");

    // Destroying the latest version does not fall back to an older one either.
    let destroy = "/secret/destroy/team/db";
    let three = json!({ "versions": [3] });
    expect(&app, "PUT", destroy, three, S::NO_CONTENT).await;
    expect(&app, "GET", data, Value::Null, S::NOT_FOUND).await;
    expect(&app, "POST", data, write("four"), S::OK).await;
    assert_eq!(value(&app, data).await, "four");

    // Deleting the metadata removes everything, and the name can be used again.
    expect(&app, "DELETE", meta, Value::Null, S::NO_CONTENT).await;
    expect(&app, "GET", meta, Value::Null, S::NOT_FOUND).await;
    expect(&app, "POST", data, write("fresh"), S::OK).await;
    let recreated = expect(&app, "GET", data, Value::Null, S::OK).await;
    assert_eq!(recreated["data"]["metadata"]["version"], 1);
    expect(&app, "DELETE", meta, Value::Null, S::NO_CONTENT).await;
}

#[tokio::test]
async fn sqlite() {
    let dir = std::env::temp_dir().join(format!("secretd-test-{}.db", Uuid::new_v4()));
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&dir)
        .create_if_missing(true);
    let pool = sqlx::SqlitePool::connect_with(opts).await.unwrap();
    sqlx::migrate!("./migrations/sqlite")
        .run(&pool)
        .await
        .unwrap();

    let (org, project, env) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    for (sql, ids) in [
        (
            "INSERT INTO organizations (id, name, slug) VALUES (?, 't', 't')",
            vec![org],
        ),
        (
            "INSERT INTO projects (id, org_id, name, slug) VALUES (?, ?, 't', 't')",
            vec![project, org],
        ),
        (
            "INSERT INTO environments (id, project_id, name, slug) VALUES (?, ?, 't', 't')",
            vec![env, project],
        ),
    ] {
        let mut q = sqlx::query(sql);
        for id in ids {
            q = q.bind(id.to_string());
        }
        q.execute(&pool).await.unwrap();
    }

    let (enc, dec) = (crypto(), crypto());
    let db = SqliteBackend::new(
        pool.clone(),
        move |pt: &[u8], b: &SecretBinding| enc.encrypt(pt, b),
        move |v: &StoredValue<'_>, b: &SecretBinding| dec.decrypt(v, b),
    );
    let (vault, aws) = apps(Arc::new(db), org, env);
    lifecycle(vault.clone()).await;
    shared_with_aws(&vault, aws).await;

    pool.close().await;
    let _ = std::fs::remove_file(dir);
}

#[tokio::test]
async fn postgres() {
    let Ok(url) = std::env::var("SECRETD_TEST_DATABASE_URL") else {
        eprintln!("skipped: SECRETD_TEST_DATABASE_URL is not set");
        return;
    };
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();

    // A fresh organization per run, so reruns against one database do not collide.
    let slug = format!("test-{}", Uuid::new_v4());
    let org: Uuid =
        sqlx::query("INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id")
            .bind(&slug)
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("id");
    let env: Uuid = sqlx::query(
        "WITH p AS (INSERT INTO projects (org_id, name, slug) VALUES ($1, 't', 't') RETURNING id)
         INSERT INTO environments (project_id, name, slug) SELECT id, 't', 't' FROM p RETURNING id",
    )
    .bind(org)
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("id");

    let (enc, dec) = (crypto(), crypto());
    let db = PostgresBackend::new(
        pool.clone(),
        move |pt: &[u8], b: &SecretBinding| enc.encrypt(pt, b),
        move |v: &StoredValue<'_>, b: &SecretBinding| dec.decrypt(v, b),
    );
    let (vault, aws) = apps(Arc::new(db), org, env);
    lifecycle(vault.clone()).await;
    shared_with_aws(&vault, aws).await;

    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
}
