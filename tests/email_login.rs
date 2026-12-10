//! Email addresses sign in without regard to case, and accounts whose addresses
//! differ only in case are handled without guessing.
//!
//! Needs a scratch Postgres: set `TEST_DATABASE_URL` (the tests skip without it).
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use opensourcepasswordmanager::{
    api::native::{native_router, router::NativeState},
    auth::{
        email::{enforce_unique_emails, find_login_account},
        manager::AuthManager,
        ApiKeyService, OidcService, PasskeyService, SessionService,
    },
    config::{AuthConfig, Config},
    core::CryptoEngine,
};
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

const JWT_SECRET: &str = "test-jwt-secret-test-jwt-secret-0123";

fn database() -> Option<String> {
    let db = std::env::var("TEST_DATABASE_URL").ok();
    if db.is_none() {
        eprintln!("TEST_DATABASE_URL not set; skipping the email login test");
    }
    db
}

async fn default_org(pool: &sqlx::PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO organizations (name, slug) VALUES ('default', 'default')
         ON CONFLICT (slug) DO UPDATE SET name = 'default' RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn add_user(pool: &sqlx::PgPool, org: Uuid, email: &str, password: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO users (org_id, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(org)
    .bind(email)
    .bind(ApiKeyService::hash(password).unwrap())
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn login(email: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({"provider": "email", "email": email, "password": password}))
                .unwrap(),
        ))
        .unwrap()
}

#[tokio::test]
async fn login_ignores_case_and_so_does_its_throttle() {
    let Some(db) = database() else { return };
    std::env::set_var("SECRETD_KEK_ID", Uuid::new_v4().to_string());
    std::env::set_var(
        "SECRETD_KEK",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 32]),
    );
    let pool = sqlx::PgPool::connect(&db).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let org = default_org(&pool).await;

    let mut auth = AuthManager::new();
    auth.register(opensourcepasswordmanager::auth::email::EmailPasswordProvider);
    let app = native_router(NativeState {
        pool: pool.clone(),
        sessions: Arc::new(SessionService::from_secret(JWT_SECRET)),
        auth_manager: Arc::new(auth),
        config: Arc::new(Config {
            listen_addr: "127.0.0.1:0".into(),
            database_url: db.clone(),
            dev_root_token: None,
            jwt_secret: JWT_SECRET.into(),
            cors_origins: vec![],
            auth: AuthConfig {
                email: true,
                ..Default::default()
            },
        }),
        crypto: Arc::new(CryptoEngine::from_env().unwrap()),
        passkey: Arc::new(PasskeyService::from_config(None, None)),
        oidc: Arc::new(OidcService::default()),
    });

    // 1. Any spelling of the address signs in, and the session carries the address
    //    as stored.
    let tag = Uuid::new_v4().simple().to_string();
    let stored = format!("Mixed.Case-{tag}@Example.com");
    add_user(&pool, org, &stored, "correct horse").await;
    for typed in [stored.clone(), stored.to_lowercase(), stored.to_uppercase()] {
        let (status, body) = call(&app, login(&typed, "correct horse")).await;
        assert_eq!(status, StatusCode::OK, "{typed}: {body}");
        let token = body["token"].as_str().unwrap();
        let claims = SessionService::from_secret(JWT_SECRET)
            .validate(token)
            .unwrap();
        assert_eq!(claims.email, stored);
    }

    // 2. A second account that differs only in case cannot be created.
    let dup = sqlx::query("INSERT INTO users (org_id, email) VALUES ($1, $2)")
        .bind(org)
        .bind(stored.to_lowercase())
        .execute(&pool)
        .await;
    assert!(dup.is_err(), "a case-only duplicate was accepted");

    // 3. Changing the case does not buy more password guesses: every spelling
    //    counts against one budget.
    let victim = format!("Throttle-{tag}@example.com");
    add_user(&pool, org, &victim, "correct horse").await;
    let spellings = [
        victim.clone(),
        victim.to_lowercase(),
        victim.to_uppercase(),
        format!(" {victim} "),
    ];
    for n in 0..5 {
        let (status, body) = call(&app, login(&spellings[n % spellings.len()], "wrong")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {n}: {body}");
    }
    let (status, body) = call(&app, login(&victim.to_uppercase(), "correct horse")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
}

/// A database from before migration 0011 can hold two accounts whose addresses
/// differ only in case. Built in a schema of its own, so the shared one keeps its
/// unique index.
#[tokio::test]
async fn existing_case_only_duplicates_are_never_guessed_between() {
    let Some(db) = database() else { return };
    let schema = format!("email_dups_{}", Uuid::new_v4().simple());
    let admin = sqlx::PgPool::connect(&db).await.unwrap();
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await
        .unwrap();
    let search_path = format!("SET search_path TO {schema}, public");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _| {
            let sql = search_path.clone();
            Box::pin(async move {
                sqlx::Executor::execute(conn, sql.as_str()).await?;
                Ok(())
            })
        })
        .connect(&db)
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let org = default_org(&pool).await;

    // Put the database back the way an older one could be: a plain index, and a
    // pair of addresses that differ only in case.
    sqlx::query("DROP INDEX idx_users_email_lower")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE INDEX idx_users_email_lower ON users (lower(email))")
        .execute(&pool)
        .await
        .unwrap();
    let upper = add_user(&pool, org, "Dup@Example.com", "upper's password").await;
    let lower = add_user(&pool, org, "dup@example.com", "lower's password").await;
    let unique_only = add_user(&pool, org, "Solo@Example.com", "solo").await;

    let found = |email: &'static str| {
        let pool = pool.clone();
        async move {
            find_login_account(&pool, email)
                .await
                .unwrap()
                .map(|r| r.get::<Uuid, _>("id"))
        }
    };
    // An exact match still reaches its own account, as it did before.
    assert_eq!(found("Dup@Example.com").await, Some(upper));
    assert_eq!(found("dup@example.com").await, Some(lower));
    // Any other spelling matches both, so neither is picked.
    assert_eq!(found("DUP@EXAMPLE.COM").await, None);
    // An address with no duplicate matches in any case.
    assert_eq!(found("SOLO@example.com").await, Some(unique_only));

    let is_unique = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT i.indisunique FROM pg_index i
                 JOIN pg_class c ON c.oid = i.indexrelid
                 WHERE c.relname = 'idx_users_email_lower'
                   AND c.relnamespace = to_regnamespace(current_schema())",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // While the pair exists the startup check only warns.
    enforce_unique_emails(&pool).await.unwrap();
    assert!(!is_unique().await);

    // Once an administrator renames one of them, the next start makes the index
    // unique, and a new case-only duplicate is refused.
    sqlx::query("UPDATE users SET email = 'dup-old@example.com' WHERE id = $1")
        .bind(lower)
        .execute(&pool)
        .await
        .unwrap();
    enforce_unique_emails(&pool).await.unwrap();
    assert!(is_unique().await);
    assert_eq!(found("DUP@EXAMPLE.COM").await, Some(upper));
    let dup = sqlx::query("INSERT INTO users (org_id, email) VALUES ($1, 'DUP@example.com')")
        .bind(org)
        .execute(&pool)
        .await;
    assert!(dup.is_err(), "a case-only duplicate was accepted");

    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await
        .unwrap();
}
