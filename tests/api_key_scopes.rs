//! API key scopes: a key's scopes only ever narrow what its role allows, on every
//! API, and keys made before scopes were enforced keep working as before.
//!
//! Needs a scratch Postgres: `SECRETD_TEST_DATABASE_URL` for the secrets APIs and
//! `TEST_DATABASE_URL` for the native and wallet APIs (each test skips without it).
mod common;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use opensourcepasswordmanager::{
    api::{
        aws::aws_router,
        bitwarden::router::bitwarden_router,
        common::AppState,
        native::{
            native_router,
            router::NativeState,
            wallets::{wallet_router, WalletState},
        },
        vault::{auth::VaultState, vault_router},
    },
    auth::{manager::AuthManager, ApiKeyService, OidcService, PasskeyService, SessionService},
    config::{AuthConfig, Config},
    core::{CryptoEngine, SecretStore},
    db::{postgres::PostgresBackend, SecretBackend, SecretBinding, StoredValue},
};

const JWT_SECRET: &str = "test-jwt-secret-test-jwt-secret-0123";

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    auth: Option<(&str, String)>,
    body: Value,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json");
    if let Some((name, value)) = auth {
        b = b.header(name, value);
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(serde_json::to_vec(&body).unwrap())
    };
    common::call(app.clone(), b.body(body).unwrap()).await
}

fn bearer(t: &str) -> Option<(&'static str, String)> {
    Some(("Authorization", format!("Bearer {t}")))
}

/// AWS Secrets Manager call, authenticated by the API key as access-key-id.
async fn aws(app: &Router, key: &str, op: &str, body: Value) -> StatusCode {
    let req = Request::builder()
        .method("POST")
        .uri("/")
        .header("Content-Type", "application/x-amz-json-1.1")
        .header("X-Amz-Target", format!("secretsmanager.{op}"))
        .header(
            "Authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={key}/20240101/us-east-1/secretsmanager/aws4_request"
            ),
        )
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    common::call(app.clone(), req).await.0
}

/// An API key stored as the native API stores one. `scoped`: whether its scopes are
/// enforced (false for keys made before they were).
async fn api_key(
    pool: &sqlx::PgPool,
    org: Uuid,
    role: Option<&str>,
    scopes: &[&str],
    scoped: bool,
) -> String {
    let (raw, prefix, hash) = ApiKeyService::generate().unwrap();
    sqlx::query(
        "INSERT INTO api_keys (org_id, owner_id, owner_type, name, key_prefix, key_hash, role_id,
                               scopes, scoped)
         VALUES ($1, $1, 'system', 'test', $2, $3,
                 (SELECT id FROM roles WHERE name = $4 AND is_builtin), $5, $6)",
    )
    .bind(org)
    .bind(prefix)
    .bind(hash)
    .bind(role)
    .bind(json!(scopes))
    .bind(scoped)
    .execute(pool)
    .await
    .unwrap();
    raw
}

#[tokio::test]
async fn scopes_narrow_a_key_on_the_secrets_apis() {
    let Ok(url) = std::env::var("SECRETD_TEST_DATABASE_URL") else {
        eprintln!("skipped: SECRETD_TEST_DATABASE_URL is not set");
        return;
    };
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();

    let slug = format!("scopes-{}", Uuid::new_v4());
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

    common::test_kek_env();
    let crypto = Arc::new(CryptoEngine::from_env().unwrap());
    let (enc, dec) = (crypto.clone(), crypto.clone());
    let db: Arc<dyn SecretBackend> = Arc::new(PostgresBackend::new(
        pool.clone(),
        move |pt: &[u8], b: &SecretBinding| enc.encrypt(pt, b),
        move |v: &StoredValue<'_>, b: &SecretBinding| dec.decrypt(v, b),
    ));
    let state = AppState {
        store: Arc::new(SecretStore::new(db.clone(), crypto)),
        db,
        dev_root_token: None,
        default_org_id: org,
        default_env_id: env,
        pg_pool: Some(pool.clone()),
        sessions: Arc::new(SessionService::from_secret("test-jwt-secret")),
    };
    let vault = VaultState {
        store: state.store.clone(),
        db: state.db.clone(),
        dev_root_token: None,
        default_org_id: org,
        default_env_id: env,
        pg_pool: state.pg_pool.clone(),
        sessions: state.sessions.clone(),
    };
    let app = Router::new()
        .nest("/v1", vault_router(vault))
        .nest("/", aws_router(state.clone()))
        .nest("/bitwarden", bitwarden_router(state));

    let owner = api_key(&pool, org, Some("owner"), &[], false).await;
    for name in ["app/db", "other"] {
        let st = aws(
            &app,
            &owner,
            "CreateSecret",
            json!({ "Name": name, "SecretString": "v" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "seeding {name}");
    }

    let app_reader = api_key(
        &pool,
        org,
        Some("developer"),
        &["read,list secret/app/*"],
        true,
    )
    .await;
    let get = |id: &str| json!({ "SecretId": id });
    let put = |id: &str| json!({ "SecretId": id, "SecretString": "changed" });

    // Inside its path, only what the rule grants.
    assert_eq!(
        aws(&app, &app_reader, "GetSecretValue", get("app/db")).await,
        StatusCode::OK
    );
    assert_ne!(
        aws(&app, &app_reader, "PutSecretValue", put("app/db")).await,
        StatusCode::OK
    );
    // Outside it, nothing, though its developer role would allow it.
    assert_ne!(
        aws(&app, &app_reader, "GetSecretValue", get("other")).await,
        StatusCode::OK
    );
    let (st, _) = send(
        &app,
        "GET",
        "/v1/secret/data/app/db",
        bearer(&app_reader),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send(
        &app,
        "GET",
        "/v1/secret/data/other",
        bearer(&app_reader),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Tokens it creates are held to its scope, not its role.
    let (st, body) = send(
        &app,
        "POST",
        "/v1/auth/token/create",
        bearer(&app_reader),
        json!({ "policies": ["read secret/app/db"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    for wider in ["developer", "reader", "read secret/other"] {
        let (st, _) = send(
            &app,
            "POST",
            "/v1/auth/token/create",
            bearer(&app_reader),
            json!({ "policies": [wider] }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{wider}");
    }

    // So is the Bitwarden session it is exchanged for: `secret/` is outside its scope.
    let form = format!("grant_type=client_credentials&client_id=c&client_secret={app_reader}");
    let req = Request::builder()
        .method("POST")
        .uri("/bitwarden/identity/connect/token")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let (st, body) = common::call(app.clone(), req).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let session = body["access_token"].as_str().unwrap().to_string();
    let (st, _) = send(
        &app,
        "GET",
        "/bitwarden/public/collections",
        bearer(&session),
        Value::Null,
    )
    .await;
    assert_ne!(st, StatusCode::OK);
    let (st, _) = send(
        &app,
        "GET",
        "/v1/secret/data/app/db",
        bearer(&session),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // A key confined to a namespace cannot reach the root, where the shims live.
    let ns_owner = api_key(&pool, org, Some("owner"), &["namespace:team"], true).await;
    assert_ne!(
        aws(&app, &ns_owner, "GetSecretValue", get("app/db")).await,
        StatusCode::OK
    );
    let (st, _) = send(
        &app,
        "GET",
        "/v1/secret/data/app/db",
        bearer(&ns_owner),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // A key scoped only to wallets reaches no secrets, admin or not.
    let wallet_admin = api_key(
        &pool,
        org,
        Some("admin"),
        &[&format!("wallet:{}", Uuid::new_v4())],
        true,
    )
    .await;
    assert_ne!(
        aws(&app, &wallet_admin, "GetSecretValue", get("app/db")).await,
        StatusCode::OK
    );

    // Stored scopes that do not parse leave the key with nothing.
    let garbled = api_key(&pool, org, Some("owner"), &["secrets:read"], true).await;
    assert_ne!(
        aws(&app, &garbled, "GetSecretValue", get("app/db")).await,
        StatusCode::OK
    );

    // A key made before scopes were enforced keeps its role, whatever its scopes say.
    let legacy = api_key(&pool, org, Some("developer"), &["secrets:read"], false).await;
    assert_eq!(
        aws(&app, &legacy, "PutSecretValue", put("other")).await,
        StatusCode::OK
    );
    assert_eq!(
        aws(&app, &legacy, "GetSecretValue", get("app/db")).await,
        StatusCode::OK
    );

    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn scopes_are_checked_when_made_and_confine_wallet_administration() {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the API key scope test");
        return;
    };
    std::env::set_var("SECRETD_KEK_ID", Uuid::new_v4().to_string());
    std::env::set_var(
        "SECRETD_KEK",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [5u8; 32]),
    );
    let pool = sqlx::PgPool::connect(&db).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO organizations (name, slug) VALUES ('default', 'default')
         ON CONFLICT (slug) DO NOTHING",
    )
    .execute(&pool)
    .await
    .unwrap();
    // By slug: the other test here makes (and deletes) its own organization at the
    // same time, which on a fresh database can be the oldest.
    let org: Uuid = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = 'default'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let sessions = Arc::new(SessionService::from_secret(JWT_SECRET));
    let native = NativeState {
        pool: pool.clone(),
        sessions: sessions.clone(),
        auth_manager: Arc::new(AuthManager::new()),
        config: Arc::new(Config {
            listen_addr: "127.0.0.1:0".into(),
            database_url: db.clone(),
            dev_root_token: None,
            jwt_secret: JWT_SECRET.into(),
            auth: AuthConfig::default(),
            cors_origins: vec![],
        }),
        crypto: Arc::new(CryptoEngine::from_env().unwrap()),
        passkey: Arc::new(PasskeyService::from_config(None, None)),
        oidc: Arc::new(OidcService::default()),
    };
    let app = wallet_router(WalletState {
        native: native.clone(),
        agents: None,
    })
    .merge(native_router(native));

    // An owner session, made by a user that exists, to create keys with.
    let tag = Uuid::new_v4().simple().to_string();
    let email = format!("scopes-owner-{tag}@example.com");
    let uid: Uuid =
        sqlx::query_scalar("INSERT INTO users (org_id, email) VALUES ($1, $2) RETURNING id")
            .bind(org)
            .bind(&email)
            .fetch_one(&pool)
            .await
            .unwrap();
    let owner = sessions
        .issue(uid, org, &email, vec!["owner".into()], true, 600)
        .unwrap();

    let mut wallets = vec![];
    for n in ["a", "b"] {
        let (st, w) = send(
            &app,
            "POST",
            "/api/v1/wallets",
            bearer(&owner),
            json!({ "name": format!("scoped-{n}-{tag}") }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{w}");
        wallets.push(w["id"].as_str().unwrap().to_string());
    }
    let (wa, wb) = (&wallets[0], &wallets[1]);

    let create = |role: &str, scopes: Value| json!({ "name": format!("k-{tag}"), "role": role, "scopes": scopes });
    // Refused: wider than the role, not a scope, a wallet elsewhere, a wallet scope
    // without an admin role.
    for (role, scopes) in [
        ("reader", json!(["read,update secret/x"])),
        ("developer", json!(["destroy secret/*"])),
        ("owner", json!(["secrets:read"])),
        ("owner", json!(["reader"])),
        ("admin", json!([format!("wallet:{}", Uuid::new_v4())])),
        ("developer", json!([format!("wallet:{wa}")])),
        ("owner", json!(["namespace:a", "namespace:b"])),
    ] {
        let (st, body) = send(
            &app,
            "POST",
            "/api/v1/keys",
            bearer(&owner),
            create(role, scopes.clone()),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{role} {scopes}: {body}");
    }

    let make = |role: &'static str, scopes: Value| {
        let app = app.clone();
        let owner = owner.clone();
        let body = create(role, scopes);
        async move {
            let (st, k) = send(&app, "POST", "/api/v1/keys", bearer(&owner), body).await;
            assert_eq!(st, StatusCode::CREATED, "{k}");
            k
        }
    };

    // Stored canonically, and marked as enforced.
    let k = make("developer", json!([" write,read  secret/app/* "])).await;
    assert_eq!(k["scopes"], json!(["update,read secret/app/*"]));
    assert_eq!(k["scoped"], true);
    let path_admin = make("admin", json!(["read secret/*"])).await;
    let plain_admin = make("admin", json!([])).await;
    assert_eq!(plain_admin["scoped"], false);
    let wallet_admin = make("admin", json!([format!("wallet:{wa}")])).await;
    let wallet_owner = make("owner", json!([format!("wallet:{wa}")])).await;
    let ns_admin = make("admin", json!(["namespace:team"])).await;
    let key = |k: &Value| k["key"].as_str().unwrap().to_string();
    let (path_admin, plain_admin, wallet_admin, wallet_owner, ns_admin) = (
        key(&path_admin),
        key(&plain_admin),
        key(&wallet_admin),
        key(&wallet_owner),
        key(&ns_admin),
    );

    let get = |token: &str, uri: &str| {
        let (app, token, uri) = (app.clone(), token.to_string(), uri.to_string());
        async move { send(&app, "GET", &uri, bearer(&token), Value::Null).await }
    };

    // An unscoped admin key administers as before.
    assert_eq!(get(&plain_admin, "/api/v1/keys").await.0, StatusCode::OK);
    assert_eq!(get(&plain_admin, "/api/v1/wallets").await.0, StatusCode::OK);

    // No scoped key administers keys, users or seed phrases, admin role or not.
    for k in [&path_admin, &wallet_admin, &wallet_owner] {
        for uri in ["/api/v1/keys", "/api/v1/users", "/api/v1/wallet-seeds"] {
            assert_eq!(get(k, uri).await.0, StatusCode::FORBIDDEN, "{uri}");
        }
    }
    // A key scoped to paths manages no wallets.
    assert_eq!(
        get(&path_admin, "/api/v1/wallets").await.0,
        StatusCode::FORBIDDEN
    );
    // A key confined to a namespace cannot use this API at all.
    assert_eq!(
        get(&ns_admin, "/api/v1/auth/me").await.0,
        StatusCode::FORBIDDEN
    );

    // A wallet-scoped key sees and manages only its wallet.
    let (st, list) = get(&wallet_admin, "/api/v1/wallets").await;
    assert_eq!(st, StatusCode::OK);
    let ids: Vec<&str> = list["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [wa.as_str()]);
    for sub in ["", "/grants", "/signatures"] {
        let (st, body) = get(&wallet_admin, &format!("/api/v1/wallets/{wa}{sub}")).await;
        assert_eq!(st, StatusCode::OK, "{sub}: {body}");
        let (st, _) = get(&wallet_admin, &format!("/api/v1/wallets/{wb}{sub}")).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{sub}");
    }
    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/wallets",
        bearer(&wallet_admin),
        json!({ "name": format!("nope-{tag}") }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send(
        &app,
        "DELETE",
        &format!("/api/v1/wallets/{wb}"),
        bearer(&wallet_admin),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Export stays owner-only, and an owner key's scope still applies.
    let address: String = sqlx::query_scalar("SELECT address FROM wallets WHERE id = $1::uuid")
        .bind(wb)
        .fetch_one(&pool)
        .await
        .unwrap();
    let (st, _) = send(
        &app,
        "POST",
        &format!("/api/v1/wallets/{wb}/export"),
        bearer(&wallet_owner),
        json!({ "confirm_address": address }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let address: String = sqlx::query_scalar("SELECT address FROM wallets WHERE id = $1::uuid")
        .bind(wa)
        .fetch_one(&pool)
        .await
        .unwrap();
    let (st, _) = send(
        &app,
        "POST",
        &format!("/api/v1/wallets/{wa}/export"),
        bearer(&wallet_admin),
        json!({ "confirm_address": address }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, body) = send(
        &app,
        "POST",
        &format!("/api/v1/wallets/{wa}/export"),
        bearer(&wallet_owner),
        json!({ "confirm_address": address }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // `me` shows what limits the key.
    let (st, me) = get(&wallet_admin, "/api/v1/auth/me").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["scopes"], json!([format!("wallet:{wa}")]));

    // The key list says which keys' scopes are enforced.
    let (_, keys) = get(&owner, "/api/v1/keys").await;
    let listed = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["scopes"] == json!([format!("wallet:{wa}")]))
        .unwrap()
        .clone();
    assert_eq!(listed["scoped"], true);

    // Clean up what this run made in the shared organization.
    sqlx::query("UPDATE api_keys SET revoked_at = NOW() WHERE name = $1")
        .bind(format!("k-{tag}"))
        .execute(&pool)
        .await
        .unwrap();
    for w in &wallets {
        sqlx::query("UPDATE wallets SET archived_at = NOW() WHERE id = $1::uuid")
            .bind(w)
            .execute(&pool)
            .await
            .unwrap();
    }
}
