//! The cloud-compat shims (AWS/GCP/Azure/Bitwarden/Cloudflare) enforce the same
//! token policies as the Vault KV API.
//!
//! The PostgreSQL test (API keys) runs when `SECRETD_TEST_DATABASE_URL` points at a
//! database the test may write to.
mod common;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use opensourcepasswordmanager::{
    api::{
        aws::aws_router,
        azure::router::azure_router,
        bitwarden::router::bitwarden_router,
        cloudflare::router::cf_router,
        common::AppState,
        gcp::router::gcp_router,
        vault::{auth::VaultState, vault_router},
    },
    auth::{ApiKeyService, SessionService},
    core::{CryptoEngine, SecretStore},
    db::{postgres::PostgresBackend, SecretBackend, SecretBinding, StoredValue},
};

const ROOT: &str = "test-token";
const ALL_CAPS: [&str; 6] = ["read", "create", "update", "delete", "list", "destroy"];
const CF: &str = "/client/v4/accounts/a/secrets_store";

// ── harness ─────────────────────────────────────────────────────────────────

/// Every API on one backend, mounted as `main.rs` mounts them.
fn mount(state: AppState) -> Router {
    let vault = VaultState {
        store: state.store.clone(),
        db: state.db.clone(),
        dev_root_token: state.dev_root_token.clone(),
        default_org_id: state.default_org_id,
        default_env_id: state.default_env_id,
        pg_pool: state.pg_pool.clone(),
        sessions: state.sessions.clone(),
    };
    Router::new()
        .nest("/v1", vault_router(vault))
        .nest("/", aws_router(state.clone()))
        .nest("/gcp", gcp_router(state.clone()))
        .nest("/azure", azure_router(state.clone()))
        .nest("/client", cf_router(state.clone()))
        .nest("/bitwarden", bitwarden_router(state))
}

/// A session token carrying `policies`, in the root namespace of the default org.
fn session(state: &AppState, policies: &[&str]) -> String {
    let roles = policies.iter().map(|p| p.to_string()).collect();
    state
        .sessions
        .issue(Uuid::new_v4(), state.default_org_id, "", roles, true, 3600)
        .unwrap()
}

#[derive(Clone)]
struct Op {
    name: &'static str,
    method: &'static str,
    uri: String,
    /// `X-Amz-Target` operation; set for AWS calls only.
    aws: Option<&'static str>,
    body: Value,
    /// The capability and target the operation must require.
    cap: &'static str,
    target: &'static str,
    /// Status when the caller is allowed.
    ok: StatusCode,
}

fn op(
    name: &'static str,
    method: &'static str,
    uri: impl Into<String>,
    body: Value,
    cap: &'static str,
    target: &'static str,
) -> Op {
    Op {
        name,
        method,
        uri: uri.into(),
        aws: None,
        body,
        cap,
        target,
        ok: StatusCode::OK,
    }
}

fn aws(target_op: &'static str, body: Value, cap: &'static str, target: &'static str) -> Op {
    Op {
        aws: Some(target_op),
        ..op(target_op, "POST", "/", body, cap, target)
    }
}

impl Op {
    fn answers(self, ok: StatusCode) -> Op {
        Op { ok, ..self }
    }

    fn request(&self, token: &str) -> Request<Body> {
        let mut b = Request::builder()
            .method(self.method)
            .uri(&self.uri)
            .header("Content-Type", "application/json");
        b = match self.aws {
            Some(t) => b
                .header("X-Amz-Target", format!("secretsmanager.{t}"))
                .header(
                    "Authorization",
                    format!("AWS4-HMAC-SHA256 Credential={token}/20240101/us-east-1/secretsmanager/aws4_request"),
                ),
            None => b.header("Authorization", format!("Bearer {token}")),
        };
        let body = if self.body.is_null() {
            Body::empty()
        } else {
            Body::from(serde_json::to_vec(&self.body).unwrap())
        };
        b.body(body).unwrap()
    }
}

async fn run(app: &Router, op: &Op, token: &str) -> (StatusCode, Value) {
    common::call(app.clone(), op.request(token)).await
}

/// Every shim operation that touches a secret path.
fn operations() -> Vec<Op> {
    let id = |extra: Value| {
        let mut body = json!({ "SecretId": "app/db" });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let db = "secret/app/db";
    let gcp = "/gcp/v1/projects/p/secrets";
    let az = "/azure/vault/secrets";
    let az_del = "/azure/vault/deletedsecrets/gsecret";
    let gs = "secret/gsecret";
    let store = format!("{CF}/stores/mystore");
    let secrets = format!("{store}/secrets");
    let key = format!("{secrets}/KEY");
    let cf_key = "secret/cf/mystore/KEY";
    let bw = "/bitwarden/api/public";
    let data = B64.encode(b"changed");
    let not_found = StatusCode::NOT_FOUND;

    vec![
        // ── AWS ──
        aws("GetSecretValue", id(json!({})), "read", db),
        aws(
            "CreateSecret",
            json!({ "Name": "app/new", "SecretString": "x" }),
            "update",
            "secret/app/new",
        ),
        aws(
            "PutSecretValue",
            id(json!({ "SecretString": "changed" })),
            "update",
            db,
        ),
        aws(
            "UpdateSecret",
            id(json!({ "SecretString": "changed" })),
            "update",
            db,
        ),
        aws("DeleteSecret", id(json!({})), "delete", db),
        aws(
            "RestoreSecret",
            json!({ "SecretId": "app/gone" }),
            "update",
            "secret/app/gone",
        ),
        aws("ListSecrets", json!({}), "list", "secret/"),
        aws("ListSecretVersionIds", id(json!({})), "read", db),
        aws("DescribeSecret", id(json!({})), "read", db),
        aws(
            "TagResource",
            id(json!({ "Tags": [{ "Key": "k", "Value": "v" }] })),
            "update",
            db,
        ),
        aws(
            "UntagResource",
            id(json!({ "TagKeys": ["k"] })),
            "update",
            db,
        ),
        aws("RotateSecret", id(json!({})), "update", db),
        // ── GCP ──
        op("gcp list", "GET", gcp, Value::Null, "list", "secret/"),
        op(
            "gcp create",
            "POST",
            format!("{gcp}?secretId=gnew"),
            json!({}),
            "update",
            "secret/gnew",
        ),
        op(
            "gcp addVersion",
            "POST",
            format!("{gcp}/gsecret:addVersion"),
            json!({ "payload": { "data": data } }),
            "update",
            gs,
        ),
        op(
            "gcp get",
            "GET",
            format!("{gcp}/gsecret"),
            Value::Null,
            "read",
            gs,
        ),
        op(
            "gcp access",
            "GET",
            format!("{gcp}/gsecret/versions/latest:access"),
            Value::Null,
            "read",
            gs,
        ),
        op(
            "gcp delete",
            "DELETE",
            format!("{gcp}/gsecret"),
            Value::Null,
            "delete",
            gs,
        ),
        // ── Azure ──
        op("azure list", "GET", az, Value::Null, "list", "secret/"),
        op(
            "azure set",
            "PUT",
            format!("{az}/gsecret"),
            json!({ "value": "changed" }),
            "update",
            gs,
        ),
        op(
            "azure get",
            "GET",
            format!("{az}/gsecret"),
            Value::Null,
            "read",
            gs,
        ),
        op(
            "azure get version",
            "GET",
            format!("{az}/gsecret/v1"),
            Value::Null,
            "read",
            gs,
        ),
        op(
            "azure list versions",
            "GET",
            format!("{az}/gsecret/versions"),
            Value::Null,
            "read",
            gs,
        ),
        op(
            "azure delete",
            "DELETE",
            format!("{az}/gsecret"),
            Value::Null,
            "delete",
            gs,
        ),
        op("azure get deleted", "GET", az_del, Value::Null, "read", gs).answers(not_found),
        op(
            "azure recover",
            "POST",
            format!("{az_del}/recover"),
            Value::Null,
            "update",
            gs,
        )
        .answers(not_found),
        op("azure purge", "DELETE", az_del, Value::Null, "destroy", gs)
            .answers(StatusCode::NO_CONTENT),
        // ── Cloudflare ──
        op(
            "cf quota",
            "GET",
            format!("{CF}/quota"),
            Value::Null,
            "list",
            "secret/",
        ),
        op(
            "cf list stores",
            "GET",
            format!("{CF}/stores"),
            Value::Null,
            "list",
            "secret/cf",
        ),
        op(
            "cf create store",
            "POST",
            format!("{CF}/stores"),
            json!({ "name": "newstore" }),
            "update",
            "secret/cf/newstore",
        ),
        op(
            "cf get store",
            "GET",
            store.clone(),
            Value::Null,
            "read",
            "secret/cf/mystore",
        ),
        op(
            "cf delete store",
            "DELETE",
            store.clone(),
            Value::Null,
            "delete",
            "secret/cf/mystore",
        ),
        op(
            "cf list secrets",
            "GET",
            secrets.clone(),
            Value::Null,
            "list",
            "secret/cf/mystore",
        ),
        op(
            "cf create secrets",
            "POST",
            secrets,
            json!([{ "name": "NEW", "text": "x" }]),
            "update",
            "secret/cf/mystore/NEW",
        ),
        op(
            "cf get secret",
            "GET",
            key.clone(),
            Value::Null,
            "read",
            cf_key,
        ),
        op(
            "cf update secret",
            "PATCH",
            key.clone(),
            json!({ "text": "changed" }),
            "update",
            cf_key,
        ),
        op(
            "cf delete secret",
            "DELETE",
            key,
            Value::Null,
            "delete",
            cf_key,
        ),
        // ── Bitwarden (collections and policies are stubs: gated on the root) ──
        op(
            "bw list collections",
            "GET",
            format!("{bw}/collections"),
            Value::Null,
            "list",
            "secret/",
        ),
        op(
            "bw create collection",
            "POST",
            format!("{bw}/collections"),
            json!({ "name": "team" }),
            "update",
            "secret/",
        ),
        op(
            "bw get collection",
            "GET",
            format!("{bw}/collections/c1"),
            Value::Null,
            "read",
            "secret/",
        ),
        op(
            "bw update collection",
            "PUT",
            format!("{bw}/collections/c1"),
            json!({ "name": "team" }),
            "update",
            "secret/",
        ),
        op(
            "bw delete collection",
            "DELETE",
            format!("{bw}/collections/c1"),
            Value::Null,
            "delete",
            "secret/",
        )
        .answers(StatusCode::NO_CONTENT),
        op(
            "bw events",
            "GET",
            format!("{bw}/events"),
            Value::Null,
            "list",
            "secret/",
        ),
        op(
            "bw policies",
            "GET",
            format!("{bw}/policies"),
            Value::Null,
            "list",
            "secret/",
        ),
        op(
            "bw policy",
            "GET",
            format!("{bw}/policies/1"),
            Value::Null,
            "read",
            "secret/",
        ),
    ]
}

/// A fresh app holding `app/db`, a soft-deleted `app/gone`, `gsecret` and `cf/mystore/KEY`.
async fn seeded() -> (AppState, Router) {
    let state = common::make_app_state();
    let app = mount(state.clone());
    seed(&app, ROOT).await;
    (state, app)
}

async fn seed(app: &Router, token: &str) {
    let writes = [
        aws(
            "CreateSecret",
            json!({ "Name": "app/db", "SecretString": "original" }),
            "",
            "",
        ),
        aws(
            "CreateSecret",
            json!({ "Name": "app/gone", "SecretString": "x" }),
            "",
            "",
        ),
        aws("DeleteSecret", json!({ "SecretId": "app/gone" }), "", ""),
        op(
            "seed gsecret",
            "PUT",
            "/azure/vault/secrets/gsecret",
            json!({ "value": "original" }),
            "",
            "",
        ),
        op(
            "seed cf",
            "POST",
            format!("{CF}/stores/mystore/secrets"),
            json!([{ "name": "KEY", "text": "original" }]),
            "",
            "",
        ),
    ];
    for w in writes {
        let (status, body) = run(app, &w, token).await;
        assert_eq!(status, StatusCode::OK, "{}: {body}", w.name);
    }
}

/// `app/db` still holds the seeded value, as its only version.
async fn assert_untouched(app: &Router, token: &str) {
    let get = aws("GetSecretValue", json!({ "SecretId": "app/db" }), "", "");
    let (status, body) = run(app, &get, token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["SecretString"], "original");
    let versions = aws(
        "ListSecretVersionIds",
        json!({ "SecretId": "app/db" }),
        "",
        "",
    );
    let (_, body) = run(app, &versions, token).await;
    assert_eq!(body["Versions"].as_array().map(Vec::len), Some(1), "{body}");
}

fn assert_denied(op: &Op, who: &str, status: StatusCode, body: &Value) {
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{} must be denied to {who}: {body}",
        op.name
    );
}

// ── the mapping ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn each_operation_requires_its_capability_on_its_path() {
    for op in operations() {
        let (state, app) = seeded().await;

        // Every other capability, everywhere, is not enough.
        let others: Vec<&str> = ALL_CAPS.into_iter().filter(|c| *c != op.cap).collect();
        let rule = format!("{} *", others.join(","));
        let (status, body) = run(&app, &op, &session(&state, &[&rule])).await;
        assert_denied(&op, &rule, status, &body);

        // The right capability on some other path is not enough.
        let rule = format!("{} secret/elsewhere/*", op.cap);
        let (status, body) = run(&app, &op, &session(&state, &[&rule])).await;
        assert_denied(&op, &rule, status, &body);
        assert_untouched(&app, ROOT).await;

        // Exactly that capability on exactly that path is.
        let rule = format!("{} {}", op.cap, op.target);
        let (status, body) = run(&app, &op, &session(&state, &[&rule])).await;
        assert_eq!(status, op.ok, "{} with {rule:?}: {body}", op.name);
    }
}

#[tokio::test]
async fn session_without_roles_is_denied_everything() {
    let (state, app) = seeded().await;
    let nobody = session(&state, &[]);
    for op in operations() {
        let (status, body) = run(&app, &op, &nobody).await;
        assert_denied(&op, "a session with no roles", status, &body);
    }
    assert_untouched(&app, ROOT).await;
}

#[tokio::test]
async fn reader_can_read_but_not_change_anything() {
    let (state, app) = seeded().await;
    let reader = session(&state, &["reader"]);
    // Reads first: a denied write must leave nothing behind for them to see.
    for op in operations() {
        let (status, body) = run(&app, &op, &reader).await;
        if matches!(op.cap, "read" | "list") {
            assert_eq!(status, op.ok, "{} as reader: {body}", op.name);
        } else {
            assert_denied(&op, "reader", status, &body);
        }
    }
    assert_untouched(&app, ROOT).await;
}

#[tokio::test]
async fn developer_can_do_everything_but_destroy() {
    for op in operations() {
        let (state, app) = seeded().await;
        let (status, body) = run(&app, &op, &session(&state, &["developer"])).await;
        if op.cap == "destroy" {
            assert_denied(&op, "developer", status, &body);
        } else {
            assert_eq!(status, op.ok, "{} as developer: {body}", op.name);
        }
    }
}

#[tokio::test]
async fn root_owner_and_admin_keep_full_access() {
    for who in ["dev root", "owner", "admin"] {
        for op in operations() {
            let (state, app) = seeded().await;
            let token = match who {
                "dev root" => ROOT.to_string(),
                role => session(&state, &[role]),
            };
            let (status, body) = run(&app, &op, &token).await;
            assert_eq!(status, op.ok, "{} as {who}: {body}", op.name);
        }
    }
}

// ── cases the table does not cover ──────────────────────────────────────────

#[tokio::test]
async fn denial_does_not_reveal_whether_a_secret_exists() {
    let (state, app) = seeded().await;
    let token = session(&state, &["read,update,delete secret/mine/*"]);
    for name in ["app/db", "app/nothing"] {
        for target in ["GetSecretValue", "DescribeSecret", "DeleteSecret"] {
            let probe = aws(target, json!({ "SecretId": name }), "", "");
            let (status, body) = run(&app, &probe, &token).await;
            assert_denied(&probe, name, status, &body);
        }
    }
}

#[tokio::test]
async fn arn_is_checked_as_the_secret_it_names() {
    let (state, app) = seeded().await;
    let get = aws(
        "GetSecretValue",
        json!({ "SecretId": "arn:aws:secretsmanager:us-east-1:123456789012:secret:app/db" }),
        "",
        "",
    );
    let (status, body) = run(&app, &get, &session(&state, &["read secret/app/*"])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = run(&app, &get, &session(&state, &["read secret/other/*"])).await;
    assert_denied(&get, "another path", status, &body);
}

#[tokio::test]
async fn leading_slash_name_is_not_covered_by_the_plain_name_rule() {
    // `/gsecret` is stored apart from `gsecret`, so a rule for one is not a rule
    // for the other.
    let (state, app) = seeded().await;
    let create = aws(
        "CreateSecret",
        json!({ "Name": "/gsecret", "SecretString": "x" }),
        "",
        "",
    );
    let (status, body) = run(&app, &create, &session(&state, &["update secret/gsecret"])).await;
    assert_denied(&create, "a rule for the plain name", status, &body);
}

#[tokio::test]
async fn batch_get_returns_only_what_the_caller_may_read() {
    let (state, app) = seeded().await;
    let batch = aws(
        "BatchGetSecretValue",
        json!({ "SecretIdList": ["app/db", "gsecret", "nothing"] }),
        "",
        "",
    );
    let (status, body) = run(&app, &batch, &session(&state, &["read secret/app/*"])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["SecretValues"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["SecretValues"][0]["Name"], "app/db");
    let errors = body["Errors"].as_array().unwrap();
    assert_eq!(errors.len(), 2, "{body}");
    assert!(errors
        .iter()
        .all(|e| e["ErrorCode"] == "AccessDeniedException"));

    let (status, body) = run(&app, &batch, &session(&state, &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["SecretValues"], json!([]), "{body}");
}

#[tokio::test]
async fn cloudflare_batch_write_is_all_or_nothing() {
    let (state, app) = seeded().await;
    let secrets = format!("{CF}/stores/mystore/secrets");
    let batch = op(
        "cf batch",
        "POST",
        secrets.clone(),
        json!([{ "name": "ALLOWED", "text": "x" }, { "name": "KEY", "text": "changed" }]),
        "",
        "",
    );
    let token = session(&state, &["update secret/cf/mystore/ALLOWED"]);
    let (status, body) = run(&app, &batch, &token).await;
    assert_denied(&batch, "a partial rule", status, &body);
    let list = op("cf list", "GET", secrets, Value::Null, "", "");
    let (_, body) = run(&app, &list, ROOT).await;
    assert_eq!(body["result"].as_array().unwrap().len(), 1, "{body}");
}

#[tokio::test]
async fn cloudflare_rename_is_checked_against_both_names() {
    let (state, app) = seeded().await;
    let rename = op(
        "cf rename",
        "PATCH",
        format!("{CF}/stores/mystore/secrets/MINE"),
        json!({ "name": "KEY", "text": "changed" }),
        "",
        "",
    );
    let token = session(&state, &["update secret/cf/mystore/MINE"]);
    let (status, body) = run(&app, &rename, &token).await;
    assert_denied(&rename, "a rule for the URL name only", status, &body);
    let token = session(&state, &["update secret/cf/mystore/KEY"]);
    let (status, body) = run(&app, &rename, &token).await;
    assert_denied(&rename, "a rule for the body name only", status, &body);
}

#[tokio::test]
async fn cloudflare_listing_stays_inside_the_named_store() {
    let (state, app) = seeded().await;
    let neighbour = op(
        "cf seed neighbour",
        "POST",
        format!("{CF}/stores/mystore-private/secrets"),
        json!([{ "name": "HIDDEN", "text": "x" }]),
        "",
        "",
    );
    assert_eq!(run(&app, &neighbour, ROOT).await.0, StatusCode::OK);
    let list = op(
        "cf list",
        "GET",
        format!("{CF}/stores/mystore/secrets"),
        Value::Null,
        "",
        "",
    );
    let token = session(&state, &["list secret/cf/mystore"]);
    let (status, body) = run(&app, &list, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert_eq!(names, ["KEY"], "{body}");
}

#[tokio::test]
async fn bitwarden_member_list_is_admin_only() {
    let (state, app) = seeded().await;
    let members = op(
        "bw members",
        "GET",
        "/bitwarden/api/public/members",
        Value::Null,
        "",
        "",
    );
    for policies in [&[][..], &["reader"], &["developer"], &["list *"]] {
        let (status, body) = run(&app, &members, &session(&state, policies)).await;
        assert_denied(&members, &format!("{policies:?}"), status, &body);
    }
    for role in ["owner", "admin"] {
        let (status, body) = run(&app, &members, &session(&state, &[role])).await;
        assert_eq!(status, StatusCode::OK, "{role}: {body}");
    }
}

#[tokio::test]
async fn namespaced_token_cannot_reach_root_secrets_through_a_shim() {
    let (state, app) = seeded().await;
    // The shims only serve the root namespace, which a child namespace's token may
    // not touch, whatever its policies.
    let token = state
        .sessions
        .issue_in_namespace(
            Uuid::new_v4(),
            state.default_org_id,
            "",
            vec!["root".into()],
            true,
            3600,
            "team-a",
        )
        .unwrap();
    for op in operations() {
        // Refused at authentication, which Azure and Bitwarden answer with 401.
        let (status, body) = run(&app, &op, &token).await;
        assert!(
            matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
            "{} must refuse a namespaced token: {status} {body}",
            op.name
        );
    }
    assert_untouched(&app, ROOT).await;
}

// ── tokens from /auth/token/create ──────────────────────────────────────────

/// `parent` asks for a child token with `body`; returns the child.
async fn child(app: &Router, parent: &str, body: Value) -> (StatusCode, Option<String>) {
    let create = op(
        "token create",
        "POST",
        "/v1/auth/token/create",
        body,
        "",
        "",
    );
    let (status, body) = run(app, &create, parent).await;
    let token = body["auth"]["client_token"].as_str().map(str::to_string);
    (status, token)
}

#[tokio::test]
async fn path_scoped_child_token_is_confined_in_the_shims() {
    let (_state, app) = seeded().await;
    let (_, token) = child(&app, ROOT, json!({ "policies": ["read secret/app/*"] })).await;
    let token = token.unwrap();

    let read = aws("GetSecretValue", json!({ "SecretId": "app/db" }), "", "");
    assert_eq!(run(&app, &read, &token).await.0, StatusCode::OK);
    for denied in operations().into_iter().filter(|o| o.cap != "read") {
        let (status, body) = run(&app, &denied, &token).await;
        assert_denied(&denied, "a read-only scoped child", status, &body);
    }
    assert_untouched(&app, ROOT).await;
}

#[tokio::test]
async fn narrow_tokens_cannot_mint_a_broader_child() {
    let (state, app) = seeded().await;
    let outside = op(
        "read outside",
        "GET",
        "/v1/secret/data/gsecret",
        Value::Null,
        "",
        "",
    );
    let parents: [&[&str]; 3] = [&["read secret/app/*"], &["deny"], &[]];
    for parent in parents {
        let token = session(&state, parent);
        for body in [json!({}), json!({ "policies": ["default"] })] {
            let (_, minted) = child(&app, &token, body.clone()).await;
            // Refusing to mint is fine; a child that reads more than its parent is not.
            let Some(minted) = minted else { continue };
            let (status, resp) = run(&app, &outside, &minted).await;
            assert_denied(
                &outside,
                &format!("child of {parent:?} {body}"),
                status,
                &resp,
            );
        }
    }
}

#[tokio::test]
async fn broad_tokens_can_still_delegate_read_access() {
    let (state, app) = seeded().await;
    let read = op(
        "read",
        "GET",
        "/v1/secret/data/gsecret",
        Value::Null,
        "",
        "",
    );
    for parent in ["owner", "developer", "reader", "default"] {
        let token = session(&state, &[parent]);
        for body in [json!({}), json!({ "policies": ["reader"] })] {
            let (status, minted) = child(&app, &token, body.clone()).await;
            assert_eq!(status, StatusCode::OK);
            let (status, resp) = run(&app, &read, &minted.unwrap()).await;
            assert_eq!(status, StatusCode::OK, "child of {parent} {body}: {resp}");
        }
    }
}

// ── the Vault API with a role-less session ──────────────────────────────────

#[tokio::test]
async fn vault_api_denies_a_session_without_roles() {
    let (state, app) = seeded().await;
    let nobody = session(&state, &[]);
    let calls = [
        ("GET", "/v1/secret/data/app/db", Value::Null),
        ("GET", "/v1/secret/metadata?list=true", Value::Null),
        ("GET", "/v1/secret/metadata/app/db", Value::Null),
        ("POST", "/v1/secret/data/app/db", json!({ "data": {} })),
        ("GET", "/v1/sys/mounts", Value::Null),
        ("POST", "/v1/sys/namespaces/mine", json!({})),
        ("POST", "/v1/auth/token/create", json!({})),
    ];
    for (method, uri, body) in calls {
        let call = op("vault", method, uri, body, "", "");
        let (status, resp) = run(&app, &call, &nobody).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {resp}");
    }
}

// ── API keys (PostgreSQL) ───────────────────────────────────────────────────

async fn api_key(pool: &sqlx::PgPool, org: Uuid, role: Option<&str>) -> String {
    let (raw, prefix, hash) = ApiKeyService::generate().unwrap();
    sqlx::query(
        "INSERT INTO api_keys (org_id, owner_id, owner_type, name, key_prefix, key_hash, role_id)
         VALUES ($1, $1, 'system', 'test', $2, $3,
                 (SELECT id FROM roles WHERE name = $4 AND is_builtin))",
    )
    .bind(org)
    .bind(prefix)
    .bind(hash)
    .bind(role)
    .execute(pool)
    .await
    .unwrap();
    raw
}

/// A Bitwarden OAuth2 access token for the API key `secret`.
async fn bitwarden_token(app: &Router, secret: &str) -> String {
    let form = format!("grant_type=client_credentials&client_id=c&client_secret={secret}");
    let req = Request::builder()
        .method("POST")
        .uri("/bitwarden/identity/connect/token")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let (status, body) = common::call(app.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn api_key_roles_are_enforced() {
    let Ok(url) = std::env::var("SECRETD_TEST_DATABASE_URL") else {
        eprintln!("skipped: SECRETD_TEST_DATABASE_URL is not set");
        return;
    };
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();

    // A fresh organization per run, so reruns against one database do not collide.
    let slug = format!("authz-{}", Uuid::new_v4());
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
    let app = mount(AppState {
        store: Arc::new(SecretStore::new(db.clone(), crypto)),
        db,
        dev_root_token: None,
        default_org_id: org,
        default_env_id: env,
        pg_pool: Some(pool.clone()),
        sessions: Arc::new(SessionService::from_secret("test-jwt-secret")),
    });

    let owner = api_key(&pool, org, Some("owner")).await;
    let reader = api_key(&pool, org, Some("reader")).await;
    let roleless = api_key(&pool, org, None).await;
    seed(&app, &owner).await;

    let reader_session = bitwarden_token(&app, &reader).await;
    let roleless_session = bitwarden_token(&app, &roleless).await;
    for op in operations() {
        for token in [&reader, &reader_session] {
            let (status, body) = run(&app, &op, token).await;
            if matches!(op.cap, "read" | "list") {
                assert_eq!(status, op.ok, "{} as reader key: {body}", op.name);
            } else {
                assert_denied(&op, "a reader key", status, &body);
            }
        }
        for token in [&roleless, &roleless_session] {
            let (status, body) = run(&app, &op, token).await;
            assert_denied(&op, "a key with no role", status, &body);
        }
    }
    let read = op(
        "vault read",
        "GET",
        "/v1/secret/data/app/db",
        Value::Null,
        "",
        "",
    );
    assert_eq!(run(&app, &read, &reader).await.0, StatusCode::OK);
    assert_eq!(run(&app, &read, &roleless).await.0, StatusCode::FORBIDDEN);
    assert_untouched(&app, &owner).await;

    // Revoking a key also ends what was made from it: the session it was exchanged
    // for and the tokens it created, not just the key.
    let mint = op(
        "token create",
        "POST",
        "/v1/auth/token/create",
        json!({ "policies": ["reader"] }),
        "",
        "",
    );
    let (status, body) = run(&app, &mint, &reader).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let child = body["auth"]["client_token"].as_str().unwrap().to_string();
    for token in [&reader, &reader_session, &child] {
        assert_eq!(run(&app, &read, token).await.0, StatusCode::OK);
    }
    sqlx::query("UPDATE api_keys SET revoked_at = NOW() WHERE key_prefix = $1")
        .bind(&reader[..12])
        .execute(&pool)
        .await
        .unwrap();
    for token in [&reader, &reader_session, &child] {
        assert_eq!(run(&app, &read, token).await.0, StatusCode::FORBIDDEN);
    }
    // Other keys are unaffected.
    assert_eq!(run(&app, &read, &owner).await.0, StatusCode::OK);

    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
}
