//! `auth/token/create` gives a child exactly what was asked for, or nothing.
mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use uuid::Uuid;

use opensourcepasswordmanager::api::vault::{auth::VaultState, vault_router};

fn setup() -> (VaultState, Router) {
    let state = common::make_vault_state();
    (state.clone(), vault_router(state))
}

fn session(state: &VaultState, policies: &[&str]) -> String {
    state
        .sessions
        .issue_in_namespace(
            Uuid::new_v4(),
            state.default_org_id,
            "",
            policies.iter().map(|p| p.to_string()).collect(),
            true,
            3600,
            "",
        )
        .unwrap()
}

async fn call(
    app: &Router,
    token: &str,
    method: &str,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-Vault-Token", token)
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    common::call(app.clone(), req).await
}

async fn create(app: &Router, parent: &str, policies: &[&str]) -> (StatusCode, Value) {
    let body = json!({ "policies": policies });
    call(app, parent, "POST", "/auth/token/create", body).await
}

/// The child must hold exactly the requested policies; returns its token.
async fn granted(app: &Router, state: &VaultState, parent: &[&str], wanted: &[&str]) -> String {
    let (status, body) = create(app, &session(state, parent), wanted).await;
    assert_eq!(status, StatusCode::OK, "{parent:?} -> {wanted:?}: {body}");
    assert_eq!(body["auth"]["policies"], json!(wanted), "{parent:?}");
    body["auth"]["client_token"].as_str().unwrap().to_string()
}

async fn refused(app: &Router, state: &VaultState, parent: &[&str], wanted: &[&str]) {
    let (status, body) = create(app, &session(state, parent), wanted).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{parent:?} -> {wanted:?}: {body}"
    );
    assert!(body["auth"].is_null(), "{body}");
}

#[tokio::test]
async fn a_narrow_request_gets_a_narrow_child() {
    let (state, app) = setup();
    let one = "read secret/relayctl/clouds/hetzner";
    for parent in ["developer", "reader", "default"] {
        let child = granted(&app, &state, &[parent], &[one]).await;
        // The secret asked for (absent, so 404 rather than 403) and nothing else.
        let read = |path: &'static str| call(&app, &child, "GET", path, Value::Null);
        let (own, _) = read("/secret/data/relayctl/clouds/hetzner").await;
        assert_eq!(own, StatusCode::NOT_FOUND, "{parent}");
        let (other, _) = read("/secret/data/relayctl/clouds/aws").await;
        assert_eq!(other, StatusCode::FORBIDDEN, "{parent}");
    }
    let writes = "read,list,create,update,delete secret/app/*";
    granted(&app, &state, &["developer"], &[writes, "reader"]).await;
}

#[tokio::test]
async fn path_scoped_tokens_can_narrow_themselves() {
    let (state, app) = setup();
    let parent = [
        "read,list,update,delete secret/relayctl/*",
        "list secret/relayctl",
    ];
    for wanted in [
        "read secret/relayctl/clouds/hetzner",
        "read,delete secret/relayctl/clouds/*",
        "read,list,update,delete secret/relayctl/*",
        "list secret/relayctl",
        "deny",
    ] {
        granted(&app, &state, &parent, &[wanted]).await;
    }
    // Capabilities may come from different rules of the parent.
    let split = ["read secret/app/*", "update secret/*"];
    granted(&app, &state, &split, &["read,update secret/app/db"]).await;
    // An exact rule covers only itself.
    let exact = ["read secret/app/db"];
    granted(&app, &state, &exact, &["read secret/app/db"]).await;
    refused(&app, &state, &exact, &["read secret/app/db*"]).await;
    refused(&app, &state, &exact, &["read secret/app/db2"]).await;
}

#[tokio::test]
async fn anything_wider_than_the_parent_is_refused() {
    let (state, app) = setup();
    let scoped: &[&str] = &["read,list secret/app/*"];
    let cases: [(&[&str], &str); 16] = [
        (scoped, "update secret/app/db"),
        (scoped, "read,update secret/app/db"),
        (scoped, "read secret/other"),
        (scoped, "read secret/app"),
        (scoped, "read secret/ap*"),
        (scoped, "read *"),
        (scoped, "reader"),
        (scoped, "default"),
        (scoped, "developer"),
        (&["read,list *"], "reader"),
        (&["developer"], "destroy secret/app/db"),
        (&["developer"], "owner"),
        (&["reader"], "developer"),
        (&["reader"], "update secret/app/db"),
        (&["reader"], "read,typo secret/app/db"),
        (&["deny"], "read secret/app/db"),
    ];
    for (parent, wanted) in cases {
        refused(&app, &state, parent, &[wanted]).await;
    }
    // One uncovered policy refuses the whole request; none is silently dropped.
    refused(&app, &state, &["reader"], &["reader", "root"]).await;
    refused(&app, &state, &["developer"], &["read secret/x", "nonsense"]).await;
}

#[tokio::test]
async fn admins_may_delegate_anything() {
    let (state, app) = setup();
    for parent in ["owner", "admin", "root"] {
        granted(&app, &state, &[parent], &["developer", "destroy secret/x"]).await;
    }
}

/// The native API reads a token's policies as its roles, and only an owner may act on
/// owners there. An admin must not be able to mint an `owner` token, directly or
/// through a root-equivalent child of its own.
#[tokio::test]
async fn only_an_owner_can_create_an_owner_token() {
    let (state, app) = setup();
    granted(&app, &state, &["owner"], &["owner"]).await;
    for parent in ["admin", "root", "sudo"] {
        refused(&app, &state, &[parent], &["owner"]).await;
    }
    let root_child = granted(&app, &state, &["admin"], &["root"]).await;
    let (status, body) = create(&app, &root_child, &["owner"]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn a_request_naming_no_policies_never_yields_a_useless_token() {
    let (state, app) = setup();
    for parent in ["developer", "reader"] {
        let (status, body) = create(&app, &session(&state, &[parent]), &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["auth"]["policies"], json!(["default"]));
    }
    for parent in ["read secret/app/*", "deny"] {
        refused(&app, &state, &[parent], &[]).await;
    }
}

// ── request fields ──────────────────────────────────────────────────────────

async fn root_create(app: &Router, body: Value) -> (StatusCode, Value) {
    call(app, "test-token", "POST", "/auth/token/create", body).await
}

#[tokio::test]
async fn ttl_accepts_vault_durations_and_rejects_the_rest() {
    let (_state, app) = setup();
    for (ttl, seconds) in [
        (json!("900"), 900),
        (json!(900), 900),
        (json!("900s"), 900),
        (json!("15m"), 900),
        (json!("2h"), 7200),
        (json!("1d"), 86400),
        (json!("1h30m"), 5400),
        // Unset, in the ways clients say it.
        (json!(null), 3600),
        (json!(""), 3600),
        (json!("0s"), 3600),
        // Capped, not refused.
        (json!("9000d"), 32 * 86400),
    ] {
        let (status, body) = root_create(&app, json!({ "ttl": ttl })).await;
        assert_eq!(status, StatusCode::OK, "{ttl}: {body}");
        assert_eq!(body["auth"]["lease_duration"], seconds, "{ttl}");
    }
    for ttl in [
        json!("15 minutes"),
        json!("m"),
        json!("1w"),
        json!("1.5h"),
        json!("500ms"),
        json!("-5s"),
        json!("1h30"),
        json!(-5),
        json!(1.5),
        json!(true),
        json!("99999999999999999999d"),
    ] {
        let (status, body) = root_create(&app, json!({ "ttl": ttl })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{ttl}: {body}");
        assert!(body["auth"].is_null(), "{ttl}: {body}");
    }
}

#[tokio::test]
async fn unsupported_options_fail_loudly() {
    let (_state, app) = setup();
    // What a Vault client sends when no option is set.
    let defaults = json!({
        "policies": ["reader"], "display_name": "ci", "num_uses": 0, "renewable": true,
        "type": "service", "entity_alias": "", "no_parent": false, "no_default_policy": false,
    });
    let (status, body) = root_create(&app, defaults).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for unsupported in [
        json!({ "num_uses": 1 }),
        json!({ "num_use": 1 }),
        json!({ "period": "1h" }),
        json!({ "explicit_max_ttl": "1h" }),
        json!({ "meta": { "a": "b" } }),
        json!({ "bound_cidrs": ["10.0.0.0/8"] }),
        json!({ "no_parent": true }),
        json!({ "type": "batch" }),
        json!({ "entity_alias": "ada" }),
        json!({ "no_default_policy": true }),
        json!({ "policies": "reader" }),
    ] {
        let (status, body) = root_create(&app, unsupported.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{unsupported}: {body}");
        assert!(body["auth"].is_null(), "{unsupported}: {body}");
    }
}
