//! Second-factor guessing is throttled, at login and on the signed-in endpoints.
//!
//! Needs a scratch Postgres: set `TEST_DATABASE_URL` (the test skips without it).
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use opensourcepasswordmanager::{
    api::native::{native_router, router::NativeState},
    auth::{
        manager::AuthManager, ApiKeyService, OidcService, PasskeyService, SessionService,
        TotpService,
    },
    config::{AuthConfig, Config},
    core::CryptoEngine,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

const JWT_SECRET: &str = "test-jwt-secret-test-jwt-secret-0123";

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

fn json_req(method: &str, uri: &str, bearer: Option<&str>, body: Value) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json");
    if let Some(t) = bearer {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    req.body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn second_factor_guessing_is_throttled() {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the TOTP throttle test");
        return;
    };
    std::env::set_var("SECRETD_KEK_ID", Uuid::new_v4().to_string());
    std::env::set_var(
        "SECRETD_KEK",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 32]),
    );
    let pool = sqlx::PgPool::connect(&db).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let org: Uuid = sqlx::query_scalar(
        "INSERT INTO organizations (name, slug) VALUES ('default', 'default')
         ON CONFLICT (slug) DO UPDATE SET name = 'default' RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let crypto = Arc::new(CryptoEngine::from_env().unwrap());
    let sessions = Arc::new(SessionService::from_secret(JWT_SECRET));
    let mut auth = AuthManager::new();
    auth.register(opensourcepasswordmanager::auth::email::EmailPasswordProvider);
    let app = native_router(NativeState {
        pool: pool.clone(),
        sessions: sessions.clone(),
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
        crypto: crypto.clone(),
        passkey: Arc::new(PasskeyService::from_config(None, None)),
        oidc: Arc::new(OidcService::default()),
    });

    // A user with a password and TOTP switched on.
    let enrolled_user = |email: String| {
        let (pool, crypto) = (pool.clone(), crypto.clone());
        async move {
            let secret = TotpService::generate_secret();
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO users (org_id, email, password_hash, totp_secret_encrypted, totp_enrolled_at)
                 VALUES ($1, $2, $3, $4, NOW()) RETURNING id",
            )
            .bind(org)
            .bind(&email)
            .bind(ApiKeyService::hash("correct horse").unwrap())
            .bind(crypto.seal(secret.as_bytes()).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
            // A code that is wrong right now (and for the neighbouring time steps).
            let wrong = ["000000", "111111", "222222", "333333"]
                .into_iter()
                .find(|c| !TotpService::verify(&secret, c, &email))
                .unwrap();
            (id, wrong, secret)
        }
    };

    // 1. Login: the right password does not buy unlimited tries at the code.
    let email = format!("totp-{}@example.com", Uuid::new_v4().simple());
    let (_id, wrong, _) = enrolled_user(email.clone()).await;
    let attempt = |code: &'static str| {
        json_req(
            "POST",
            "/api/v1/auth/login",
            None,
            json!({"provider": "email", "email": email, "password": "correct horse", "totp": code}),
        )
    };
    for n in 1..=5 {
        let (status, body) = call(&app, attempt(wrong)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {n}: {body}");
        assert_eq!(body["error"], "invalid_totp", "attempt {n}");
    }
    let (status, body) = call(&app, attempt(wrong)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

    // 2. Signed in: a session cannot guess its way to switching 2FA off.
    let email = format!("totp-{}@example.com", Uuid::new_v4().simple());
    let (id, wrong, _) = enrolled_user(email.clone()).await;
    let session = sessions.issue(id, org, &email, vec![], true, 600).unwrap();
    let disable = || {
        json_req(
            "DELETE",
            "/api/v1/auth/totp",
            Some(&session),
            json!({ "code": wrong }),
        )
    };
    for n in 1..=5 {
        let (status, body) = call(&app, disable()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "attempt {n}: {body}");
    }
    let (status, body) = call(&app, disable()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let still_on: bool =
        sqlx::query_scalar("SELECT totp_enrolled_at IS NOT NULL FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(still_on, "2FA must still be enabled");

    // 3. A code that signed someone in cannot sign anyone in again.
    let email = format!("totp-{}@example.com", Uuid::new_v4().simple());
    let (_id, _, secret) = enrolled_user(email.clone()).await;
    let bytes = totp_rs::Secret::Encoded(secret).to_bytes().unwrap();
    let code = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA1,
        6,
        1,
        30,
        bytes,
        None,
        email.clone(),
    )
    .unwrap()
    .generate_current()
    .unwrap();
    let login = || {
        json_req(
            "POST",
            "/api/v1/auth/login",
            None,
            json!({"provider": "email", "email": email, "password": "correct horse", "totp": code}),
        )
    };
    let (status, body) = call(&app, login()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(&app, login()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_totp");

    sqlx::query("DELETE FROM users WHERE email LIKE 'totp-%@example.com'")
        .execute(&pool)
        .await
        .unwrap();
}
