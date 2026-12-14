//! Passwords from other password managers, through the API: a Vaultwarden
//! account synced from an in-process server that speaks the Bitwarden client API
//! (prelogin, token, sync) with a vault encrypted the way Bitwarden clients do it
//! (user key, RSA-sealed organization key, per-item keys), and export files from
//! Google Password Manager and Apple Passwords imported over it.
//!
//! Needs a scratch Postgres: set `TEST_DATABASE_URL` (the test skips without it).
use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    routing::{get, post},
    Form, Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use opensourcepasswordmanager::{
    api::native::{
        native_router,
        passwords::{passwords_router, PasswordsState},
        router::NativeState,
    },
    auth::{manager::AuthManager, OidcService, PasskeyService, SessionService},
    config::{AuthConfig, Config},
    core::{CryptoEngine, SecretStore},
    db::{postgres::PostgresBackend, SecretBackend},
    passwords::bitwarden::{master_key, master_password_hash, Kdf, SymKey},
};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const JWT_SECRET: &str = "test-jwt-secret-test-jwt-secret-0123";
const OWNER_ROLE: &str = "00000000-0000-0000-0000-000000000001";
const EMAIL: &str = "Carter@Example.com";
const MASTER: &str = "correct horse battery staple";
const ITERATIONS: u32 = 5000;

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {bearer}"))
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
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

/// A vault and the keys that open it.
struct Fixture {
    user: SymKey,
    org: SymKey,
    org_id: String,
    profile: Value,
}

fn random64() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    b
}

impl Fixture {
    fn new() -> Self {
        let mk = master_key(
            MASTER,
            EMAIL,
            &Kdf::Pbkdf2 {
                iterations: ITERATIONS,
            },
        )
        .unwrap();
        let user_bytes = random64();
        let user = SymKey::from_bytes(&user_bytes).unwrap();
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let pkey = openssl::pkey::PKey::from_rsa(rsa.clone()).unwrap();
        let pkcs8 = pkey.private_key_to_pkcs8().unwrap();
        let org_bytes = random64();
        // Organization keys are sealed with RSA-OAEP (SHA-1): EncString type 4.
        let mut sealed = vec![0u8; rsa.size() as usize];
        let n = rsa
            .public_encrypt(&org_bytes, &mut sealed, openssl::rsa::Padding::PKCS1_OAEP)
            .unwrap();
        sealed.truncate(n);
        let org_id = Uuid::new_v4().to_string();
        let profile = json!({
            "Key": SymKey::stretch(&mk).unwrap().encrypt(&user_bytes).unwrap(),
            "PrivateKey": user.encrypt(&pkcs8).unwrap(),
            "Organizations": [{ "Id": org_id, "Key": format!("4.{}", B64.encode(sealed)) }],
        });
        Self {
            user,
            org: SymKey::from_bytes(&org_bytes).unwrap(),
            org_id,
            profile,
        }
    }

    /// A login cipher, sealed with `key` (and, with `item_key`, its own key).
    fn login(
        &self,
        id: &str,
        org: bool,
        item_key: bool,
        name: &str,
        uri: &str,
        user: &str,
        pw: &str,
    ) -> Value {
        let owner = if org { &self.org } else { &self.user };
        let (key, sealed_key) = if item_key {
            let b = random64();
            (
                SymKey::from_bytes(&b).unwrap(),
                Some(owner.encrypt(&b).unwrap()),
            )
        } else {
            (owner.clone(), None)
        };
        let e = |s: &str| key.encrypt(s.as_bytes()).unwrap();
        json!({
            "Id": id, "Type": 1, "OrganizationId": if org { json!(self.org_id) } else { Value::Null },
            "Key": sealed_key, "Name": e(name), "Notes": null, "DeletedDate": null,
            "RevisionDate": "2026-12-01T00:00:00Z",
            "Login": { "Username": e(user), "Password": e(pw), "Totp": null,
                       "Uris": [{ "Uri": e(uri), "Match": null }] },
        })
    }

    fn sync(&self, ciphers: Vec<Value>) -> Value {
        json!({ "Profile": self.profile, "Ciphers": ciphers, "Folders": [] })
    }
}

#[derive(Clone)]
struct Fake {
    sync: Arc<Mutex<Value>>,
    hash: String,
}

/// The parts of the Bitwarden client API a sync uses.
async fn fake_vaultwarden(fake: Fake) -> String {
    async fn prelogin() -> Json<Value> {
        // PascalCase, as Vaultwarden before 1.28 answers.
        Json(json!({ "Kdf": 0, "KdfIterations": ITERATIONS }))
    }
    async fn token(
        State(f): State<Fake>,
        Form(form): Form<std::collections::HashMap<String, String>>,
    ) -> (StatusCode, Json<Value>) {
        assert_eq!(form.get("grant_type").map(String::as_str), Some("password"));
        assert!(form.contains_key("deviceIdentifier"));
        if form.get("password") != Some(&f.hash) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant",
                    "ErrorModel": { "Message": "Username or password is incorrect. Try again" } })),
            );
        }
        (
            StatusCode::OK,
            Json(json!({ "access_token": "good", "token_type": "Bearer" })),
        )
    }
    async fn sync(State(f): State<Fake>, h: axum::http::HeaderMap) -> (StatusCode, Json<Value>) {
        if h.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer good") {
            return (StatusCode::UNAUTHORIZED, Json(Value::Null));
        }
        (StatusCode::OK, Json(f.sync.lock().unwrap().clone()))
    }
    let app = Router::new()
        .route("/identity/accounts/prelogin", post(prelogin))
        .route("/identity/connect/token", post(token))
        .route("/api/sync", get(sync))
        .with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn passwords_sync_from_vaultwarden_and_import_from_google_and_apple() {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the password sync test");
        return;
    };
    std::env::set_var("SECRETD_KEK_ID", Uuid::new_v4().to_string());
    std::env::set_var("SECRETD_KEK", B64.encode([5u8; 32]));
    let pool = sqlx::PgPool::connect(&db).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let org: Uuid = sqlx::query_scalar(
        "INSERT INTO organizations (name, slug) VALUES ('default', 'default')
         ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (org_id, name, slug) VALUES ($1, 'default', 'default')
         ON CONFLICT (org_id, slug) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(org)
    .fetch_one(&pool)
    .await
    .unwrap();
    let default_env: Uuid = sqlx::query_scalar(
        "INSERT INTO environments (project_id, name, slug) VALUES ($1, 'default', 'default')
         ON CONFLICT (project_id, slug) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(project)
    .fetch_one(&pool)
    .await
    .unwrap();

    let crypto = Arc::new(CryptoEngine::from_env().unwrap());
    let (c1, c2) = (crypto.clone(), crypto.clone());
    let backend: Arc<dyn SecretBackend> = Arc::new(PostgresBackend::new(
        pool.clone(),
        move |pt, b| c1.encrypt(pt, b),
        move |v, b| c2.decrypt(v, b),
    ));
    let store = Arc::new(SecretStore::new(backend.clone(), crypto.clone()));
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
        crypto: crypto.clone(),
        passkey: Arc::new(PasskeyService::from_config(None, None)),
        oidc: Arc::new(OidcService::default()),
    };
    let state = PasswordsState::new(
        native.clone(),
        store.clone(),
        backend.clone(),
        org,
        default_env,
    );
    let app = passwords_router(state).merge(native_router(native.clone()));
    // The env behind the org's `secret` mount, as the import writes there.
    let env: Uuid = sqlx::query_scalar(
        "SELECT environment_id FROM vault_mounts
          WHERE org_id = $1 AND namespace = '' AND mount_path = 'secret'",
    )
    .bind(org)
    .fetch_optional(&pool)
    .await
    .unwrap()
    .flatten()
    .unwrap_or(default_env);

    let tag = Uuid::new_v4().simple().to_string();
    let mut tokens = vec![];
    for (name, role) in [("owner", Some(OWNER_ROLE)), ("reader", None)] {
        let email = format!("pw-{name}-{tag}@example.com");
        let id: Uuid =
            sqlx::query_scalar("INSERT INTO users (org_id, email) VALUES ($1, $2) RETURNING id")
                .bind(org)
                .bind(&email)
                .fetch_one(&pool)
                .await
                .unwrap();
        if let Some(role) = role {
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id, scope_type, scope_id)
                 VALUES ($1, $2::uuid, 'org', $3)",
            )
            .bind(id)
            .bind(role)
            .bind(org)
            .execute(&pool)
            .await
            .unwrap();
        }
        tokens.push(
            sessions
                .issue(id, org, &email, vec![name.into()], true, 600)
                .unwrap(),
        );
    }
    let (owner, reader) = (&tokens[0], &tokens[1]);
    let folder = format!("t{tag}");
    let read = |path: &'static str| {
        let (store, folder) = (store.clone(), folder.clone());
        async move {
            let (dir, name) = path.rsplit_once('/').unwrap();
            let v = store
                .get(env, &format!("/{folder}/{dir}/"), name, None)
                .await
                .ok()?;
            if v.version.deleted_at.is_some() {
                return None;
            }
            Some(serde_json::from_slice::<Value>(&v.plaintext).unwrap())
        }
    };

    // ── A Vaultwarden account ───────────────────────────────────────────────
    let fx = Fixture::new();
    let mk = master_key(
        MASTER,
        EMAIL,
        &Kdf::Pbkdf2 {
            iterations: ITERATIONS,
        },
    )
    .unwrap();
    let mut ciphers = vec![
        fx.login(
            "c1",
            false,
            false,
            "GitHub",
            "https://github.com/login",
            "carter",
            "gh-1",
        ),
        fx.login(
            "c2",
            true,
            false,
            "Netflix",
            "https://www.netflix.com",
            "family@example.com",
            "nf-1",
        ),
        fx.login(
            "c3",
            false,
            true,
            "Bank",
            "https://bank.example",
            "me",
            "bänk ✓",
        ),
    ];
    let mut trashed = fx.login("c4", false, false, "Old", "https://old.example", "x", "y");
    trashed["DeletedDate"] = json!("2026-12-02T00:00:00Z");
    let note = json!({ "Id": "c5", "Type": 2, "Name": fx.user.encrypt(b"note").unwrap() });
    let mut all = ciphers.clone();
    all.extend([trashed, note]);
    let fake = Fake {
        sync: Arc::new(Mutex::new(fx.sync(all))),
        hash: master_password_hash(&mk, MASTER).unwrap(),
    };
    let server = fake_vaultwarden(fake.clone()).await;

    // Only administrators manage sources.
    let (s, _) = call(&app, "GET", "/api/v1/passwords/sources", reader, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // A wrong master password is refused before anything is kept.
    let (s, b) = call(
        &app,
        "POST",
        "/api/v1/passwords/sources",
        owner,
        json!({ "name": format!("bad-{tag}"), "server_url": server, "email": EMAIL,
                "master_password": "wrong", "folder": folder }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["error"].as_str().unwrap().contains("incorrect"), "{b}");

    let (s, b) = call(
        &app,
        "POST",
        "/api/v1/passwords/sources",
        owner,
        json!({ "name": format!("home-{tag}"), "server_url": format!("{server}/"),
                "email": EMAIL, "master_password": MASTER, "folder": folder }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let report = &b["report"];
    assert_eq!(report["created"], 3, "{b}");
    assert_eq!(report["total"], 3, "the trash and the note stay out: {b}");
    let id = b["source"]["id"].as_str().unwrap().to_string();
    assert!(b["source"].get("secrets_sealed").is_none());
    assert!(!b.to_string().contains(MASTER));

    let gh = read("github.com/carter").await.unwrap();
    assert_eq!(gh["password"], "gh-1");
    assert_eq!(gh["url"], "https://github.com/login");
    assert_eq!(gh["source"], format!("vaultwarden:home-{tag}"));
    // The organization's item, and the one with its own key, open too.
    assert_eq!(
        read("netflix.com/family@example.com").await.unwrap()["password"],
        "nf-1"
    );
    assert_eq!(read("bank.example/me").await.unwrap()["password"], "bänk ✓");

    // ── Changes in the account follow on the next sync ──────────────────────
    ciphers[0] = fx.login(
        "c1",
        false,
        false,
        "GitHub",
        "https://github.com/login",
        "carter",
        "gh-2",
    );
    ciphers.remove(2); // the bank login is gone from the account
    *fake.sync.lock().unwrap() = fx.sync(ciphers.clone());
    let sync_uri = format!("/api/v1/passwords/sources/{id}/sync");
    let (s, b) = call(&app, "POST", &sync_uri, owner, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        (&b["updated"], &b["unchanged"], &b["removed"]),
        (&json!(1), &json!(1), &json!(1)),
        "{b}"
    );
    assert_eq!(read("github.com/carter").await.unwrap()["password"], "gh-2");
    assert!(read("bank.example/me").await.is_none());

    // A login changed here is not removed when it goes from the account.
    let (s, b) = call(
        &app,
        "POST",
        "/api/v1/passwords/import",
        owner,
        json!({ "folder": folder, "source": "google",
                "content": "name,url,username,password,note\nNetflix,https://netflix.com/,family@example.com,nf-mine,\n" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["updated"], 1, "{b}");
    ciphers.remove(1);
    *fake.sync.lock().unwrap() = fx.sync(ciphers.clone());
    let (_, b) = call(&app, "POST", &sync_uri, owner, json!({})).await;
    assert_eq!(b["removed"], 0, "{b}");
    assert_eq!(
        read("netflix.com/family@example.com").await.unwrap()["password"],
        "nf-mine"
    );

    // Sources list without their secrets; deleting one keeps its logins.
    let (s, b) = call(&app, "GET", "/api/v1/passwords/sources", owner, json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let src = b["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == id.as_str())
        .unwrap();
    assert_eq!(src["last_report"]["removed"], 0);
    assert!(src["last_error"].is_null());
    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/passwords/sources/{id}"),
        owner,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(read("github.com/carter").await.is_some());

    // ── Google and Apple export files ───────────────────────────────────────
    let google = "name,url,username,password,note\n\
                  github.com,https://github.com/,carter,gh-2,\n\
                  example.com,https://example.com/login,me@x.com,ex-1,from google\n\
                  ,https://nothing.example,,,\n";
    let import = |content: &str, source: &str, extra: Value| {
        let mut body = json!({ "content": content, "source": source, "folder": folder });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let app = app.clone();
        let owner = owner.clone();
        async move { call(&app, "POST", "/api/v1/passwords/import", &owner, body).await }
    };
    let (s, b) = import(google, "google", json!({ "dry_run": true })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        (b["created"].clone(), b["unchanged"].clone()),
        (json!(1), json!(1))
    );
    assert!(
        read("example.com/me@x.com").await.is_none(),
        "a dry run writes nothing"
    );
    let (_, b) = import(google, "google", json!({})).await;
    assert_eq!(b["created"], 1, "{b}");
    assert_eq!(b["skipped"][0]["row"], 3, "{b}");
    // The same file again changes nothing.
    let (_, b) = import(google, "google", json!({})).await;
    assert_eq!(
        (b["created"].clone(), b["unchanged"].clone()),
        (json!(0), json!(2))
    );

    let apple = "Title,URL,Username,Password,Notes,OTPAuth\n\
                 example.com (me@x.com),https://www.example.com/,me@x.com,ex-2,,otpauth://totp/x?secret=ABC\n";
    let (_, b) = import(apple, "apple", json!({ "on_existing": "keep" })).await;
    assert_eq!(b["kept"], 1, "{b}");
    let (_, b) = import(apple, "apple", json!({})).await;
    assert_eq!(b["updated"], 1, "{b}");
    let ex = read("example.com/me@x.com").await.unwrap();
    assert_eq!(ex["password"], "ex-2");
    assert_eq!(ex["totp"], "otpauth://totp/x?secret=ABC");
    assert_eq!(
        ex["notes"], "from google",
        "fields the file leaves empty stay"
    );
    assert_eq!(ex["source"], "apple");

    let (s, _) = import("a,b\n1,2\n", "x", json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = import(google, "x", json!({ "folder": "../etc" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/passwords/import",
        reader,
        json!({ "content": google }),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}
