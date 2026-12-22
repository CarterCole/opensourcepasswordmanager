//! Organization administration on the native API: who may do what, and that it is
//! recorded.
//!
//! Needs a scratch Postgres: set `TEST_DATABASE_URL` (the test skips without it).
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use opensourcepasswordmanager::{
    api::native::{native_router, router::NativeState},
    auth::{manager::AuthManager, OidcService, PasskeyService, SessionService},
    config::{AuthConfig, Config},
    core::CryptoEngine,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

const JWT_SECRET: &str = "test-jwt-secret-test-jwt-secret-0123";
const OWNER_ROLE: &str = "00000000-0000-0000-0000-000000000001";
const ADMIN_ROLE: &str = "00000000-0000-0000-0000-000000000002";

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json");
    if let Some(t) = bearer {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let req = req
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

#[tokio::test]
async fn administration_is_gated_and_recorded() {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the native admin test");
        return;
    };
    std::env::set_var("SECRETD_KEK_ID", Uuid::new_v4().to_string());
    std::env::set_var(
        "SECRETD_KEK",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 32]),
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
    // The organization the native API administers: the first one.
    let org: Uuid = sqlx::query_scalar("SELECT id FROM organizations ORDER BY created_at LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();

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
            auth: AuthConfig {
                email: true,
                ..Default::default()
            },
            cors_origins: vec![],
        }),
        crypto: Arc::new(CryptoEngine::from_env().unwrap()),
        passkey: Arc::new(PasskeyService::from_config(None, None)),
        oidc: Arc::new(OidcService::default()),
    });

    let tag = Uuid::new_v4().simple().to_string();
    let user = |name: &'static str, role: Option<&'static str>| {
        let (pool, tag) = (pool.clone(), tag.clone());
        async move {
            let email = format!("adm-{name}-{tag}@example.com");
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO users (org_id, email) VALUES ($1, $2) RETURNING id",
            )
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
            (id, email)
        }
    };
    let (owner_id, owner_email) = user("owner", Some(OWNER_ROLE)).await;
    let (admin_id, admin_email) = user("admin", Some(ADMIN_ROLE)).await;
    let (target_id, _) = user("target", None).await;
    let session = |id: Uuid, email: &str, role: &str| {
        sessions
            .issue(id, org, email, vec![role.into()], true, 600)
            .unwrap()
    };
    let owner = session(owner_id, &owner_email, "owner");
    let admin = session(admin_id, &admin_email, "admin");
    let roles = |role: &str| format!("/api/v1/users/{target_id}/roles/{role}");

    // An admin cannot promote anyone (themselves included) to owner; an owner can.
    let (s, body) = call(&app, "PUT", &roles("owner"), Some(&admin), json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let (s, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/users/{admin_id}/roles/owner"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, body) = call(&app, "PUT", &roles("owner"), Some(&owner), json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{body}");
    // ...nor take the owner role away, nor deactivate an owner.
    let (s, _) = call(&app, "DELETE", &roles("owner"), Some(&admin), json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/users/{owner_id}"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "DELETE", &roles("owner"), Some(&owner), json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Lesser roles are an admin's to give and take back.
    let (s, _) = call(&app, "PUT", &roles("developer"), Some(&admin), json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, "DELETE", &roles("developer"), Some(&admin), json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, "DELETE", &roles("developer"), Some(&admin), json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/users/{target_id}"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // API keys: no owner key from an admin, and no silently role-less key from a typo.
    let key = |role: &str| json!({ "name": format!("k-{tag}"), "role": role });
    let (s, _) = call(&app, "POST", "/api/v1/keys", Some(&admin), key("owner")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, body) = call(&app, "POST", "/api/v1/keys", Some(&admin), key("readr")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    let (s, body) = call(&app, "POST", "/api/v1/keys", Some(&admin), key("reader")).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let key_id = body["id"].as_str().unwrap().to_string();
    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/keys/{key_id}"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // ...and only an owner can revoke an owner key.
    let (s, body) = call(&app, "POST", "/api/v1/keys", Some(&owner), key("owner")).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let owner_key_id = body["id"].as_str().unwrap().to_string();
    let owner_key = body["key"].as_str().unwrap().to_string();
    let revoke = format!("/api/v1/keys/{owner_key_id}");
    let (s, body) = call(&app, "DELETE", &revoke, Some(&admin), json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    // The refusal left the key working.
    let (s, _) = call(&app, "GET", "/api/v1/keys", Some(&owner_key), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, "DELETE", &revoke, Some(&owner), json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, "GET", "/api/v1/keys", Some(&owner_key), json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // A token confined to a namespace does not administer the organization.
    let confined = sessions
        .issue_in_namespace(admin_id, org, "", vec!["admin".into()], true, 600, "team-a")
        .unwrap();
    let (s, _) = call(&app, "GET", "/api/v1/users", Some(&confined), json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, "GET", "/api/v1/users", Some(&admin), json!({})).await;
    assert_eq!(s, StatusCode::OK);

    // Login says the same thing whether the account is unknown or has no password.
    let login = |email: String| json!({ "provider": "email", "email": email, "password": "wrong" });
    let (s1, unknown) = call(
        &app,
        "POST",
        "/api/v1/auth/login",
        None,
        login(format!("nobody-{tag}@example.com")),
    )
    .await;
    let (s2, passwordless) = call(
        &app,
        "POST",
        "/api/v1/auth/login",
        None,
        login(admin_email.clone()),
    )
    .await;
    assert_eq!(
        (s1, s2),
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
    assert_eq!(unknown, passwordless);
    assert_eq!(unknown["error"], "invalid credentials");

    // A second organization is out of reach: its users cannot be listed, given or
    // stripped of roles, or deactivated by this organization's admin.
    let other_org: Uuid = sqlx::query_scalar(
        "INSERT INTO organizations (name, slug) VALUES ('other', $1) RETURNING id",
    )
    .bind(format!("second-{tag}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    let stranger_email = format!("stranger-{tag}@example.com");
    let stranger: Uuid =
        sqlx::query_scalar("INSERT INTO users (org_id, email) VALUES ($1, $2) RETURNING id")
            .bind(other_org)
            .bind(&stranger_email)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (s, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/users/{stranger}/roles/developer"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/users/{stranger}"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, body) = call(&app, "GET", "/api/v1/users", Some(&admin), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(!body.to_string().contains(&stranger_email), "{body}");
    let active: bool = sqlx::query_scalar("SELECT is_active FROM users WHERE id = $1")
        .bind(stranger)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(active);

    // Registration stays closed once anyone exists.
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/auth/register",
        None,
        json!({ "email": format!("late-{tag}@example.com"), "password": "correct horse battery" }),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Everything that changed something is in the audit log, with who did it.
    let recorded: Vec<(String, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "SELECT action, actor_id, resource_id FROM audit_logs
         WHERE actor_id = ANY($1) ORDER BY id",
    )
    .bind(vec![owner_id, admin_id])
    .fetch_all(&pool)
    .await
    .unwrap();
    let got: Vec<(&str, Option<Uuid>)> = recorded
        .iter()
        .map(|(action, actor, _)| (action.as_str(), *actor))
        .collect();
    assert_eq!(
        got,
        [
            ("role.assign", Some(owner_id)),
            ("role.remove", Some(owner_id)),
            ("role.assign", Some(admin_id)),
            ("role.remove", Some(admin_id)),
            ("user.deactivate", Some(admin_id)),
            ("apikey.create", Some(admin_id)),
            ("apikey.revoke", Some(admin_id)),
            ("apikey.create", Some(owner_id)),
            ("apikey.revoke", Some(owner_id)),
        ]
    );
    assert!(recorded[..5]
        .iter()
        .all(|(_, _, target)| *target == Some(target_id)));

    read_back(&app, &pool, org, &admin, &tag, admin_id, &admin_email).await;

    sqlx::query("DELETE FROM users WHERE email LIKE $1")
        .bind(format!("adm-%-{tag}@example.com"))
        .execute(&pool)
        .await
        .unwrap();
}

/// `GET /api/v1/audit`: admins read their own organization's log, filtered and paged.
async fn read_back(
    app: &Router,
    pool: &sqlx::PgPool,
    org: Uuid,
    admin: &str,
    tag: &str,
    admin_id: Uuid,
    admin_email: &str,
) {
    let get = |uri: String, bearer: Option<String>| async move {
        call(app, "GET", &uri, bearer.as_deref(), json!({})).await
    };
    let as_admin = |query: String| get(format!("/api/v1/audit?{query}"), Some(admin.into()));

    // Admin only: not without a credential, and not for a lesser role.
    let (s, _) = get("/api/v1/audit".into(), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let developer = SessionService::from_secret(JWT_SECRET)
        .issue(
            admin_id,
            org,
            admin_email,
            vec!["developer".into()],
            true,
            600,
        )
        .unwrap();
    let (s, _) = get("/api/v1/audit".into(), Some(developer)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Rows as the Vault API (mount in the metadata) and the shims (whole path) write
    // them, and one belonging to another organization.
    let other: Uuid =
        sqlx::query_scalar("INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id")
            .bind(format!("other-{tag}"))
            .fetch_one(pool)
            .await
            .unwrap();
    for (org_id, name, metadata, ts) in [
        (
            org,
            format!("/{tag}/db"),
            json!({"mount": "kv"}),
            "2001-02-03T04:05:06Z",
        ),
        (
            org,
            format!("secret/{tag}/api"),
            json!({}),
            "2001-02-04T04:05:06Z",
        ),
        (
            other,
            format!("secret/{tag}/foreign"),
            json!({}),
            "2001-02-05T04:05:06Z",
        ),
    ] {
        sqlx::query(
            "INSERT INTO audit_logs
                (org_id, actor_id, actor_type, action, resource_type, resource_name, metadata, ts)
             VALUES ($1, $2, 'token', 'secret.read', 'secret', $3, $4, $5::timestamptz)",
        )
        .bind(org_id)
        .bind(admin_id)
        .bind(name)
        .bind(metadata)
        .bind(ts)
        .execute(pool)
        .await
        .unwrap();
    }
    let resources = |body: &Value| -> Vec<String> {
        body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["resource"].as_str().unwrap_or_default().to_string())
            .collect()
    };
    let api = format!("secret/{tag}/api");
    let db = format!("kv/{tag}/db");

    // Newest first, full paths, the actor named, and nothing from the other organization.
    let (s, body) = as_admin(format!("q={tag}/")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(resources(&body), [api.clone(), db.clone()]);
    assert_eq!(body["events"][0]["actor"], admin_email);
    assert_eq!(body["next_before"], Value::Null);

    // Paging walks the same list.
    let (_, first) = as_admin(format!("q={tag}/&limit=1")).await;
    assert_eq!(resources(&first), [api.clone()]);
    let before = first["next_before"].as_i64().unwrap();
    let (_, second) = as_admin(format!("q={tag}/&limit=1&before={before}")).await;
    assert_eq!(resources(&second), [db.clone()]);
    assert_eq!(second["next_before"], Value::Null);

    // Search ignores case and treats wildcards as plain text.
    let (_, body) = as_admin(format!("q=KV/{}", tag.to_uppercase())).await;
    assert_eq!(resources(&body), [db.clone()]);
    let (_, body) = as_admin(format!("q={tag}%25db")).await;
    assert!(resources(&body).is_empty(), "{body}");

    // `from` is inclusive, `to` exclusive.
    let (_, body) = as_admin(format!(
        "q={tag}/&from=2001-02-03T04:05:06Z&to=2001-02-04T04:05:06Z"
    ))
    .await;
    assert_eq!(resources(&body), [db]);
    let (s, _) = as_admin("from=yesterday".into()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // An entry about a key that recorded no name is shown with the key's name.
    let (_, body) = as_admin("q=apikey.revoke&limit=500".into()).await;
    let name = format!("k-{tag}");
    assert!(resources(&body).contains(&name), "{body}");
}
