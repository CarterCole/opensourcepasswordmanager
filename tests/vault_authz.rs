//! Who may administer namespaces and permanently delete secrets on the Vault API.
mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use uuid::Uuid;

use opensourcepasswordmanager::api::vault::{auth::VaultState, vault_router};

const ROOT: &str = "test-token";

/// Policy sets that fall short of root/owner/admin, from broad to narrow.
const NOT_ADMIN: [&str; 7] = [
    "developer",
    "reader",
    "default",
    "read,list,create,update,delete,destroy *",
    "create,update,delete sys/*",
    "read,list,update,delete secret/app/*",
    "deny",
];

fn setup() -> (VaultState, Router) {
    let state = common::make_vault_state();
    (state.clone(), vault_router(state))
}

fn session(state: &VaultState, policy: &str) -> String {
    session_in(state, policy, "")
}

fn session_in(state: &VaultState, policy: &str, namespace: &str) -> String {
    state
        .sessions
        .issue_in_namespace(
            Uuid::new_v4(),
            state.default_org_id,
            "",
            vec![policy.to_string()],
            true,
            3600,
            namespace,
        )
        .unwrap()
}

async fn call(app: &Router, token: &str, method: &str, uri: &str) -> (StatusCode, Value) {
    let body = match method {
        "POST" | "PUT" => Body::from(json!({ "data": { "v": "1" } }).to_string()),
        _ => Body::empty(),
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-Vault-Token", token)
        .header("Content-Type", "application/json")
        .body(body)
        .unwrap();
    common::call(app.clone(), req).await
}

async fn expect(app: &Router, token: &str, method: &str, uri: &str, status: StatusCode) {
    let (got, body) = call(app, token, method, uri).await;
    assert_eq!(got, status, "{method} {uri}: {body}");
}

// ── namespaces ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn only_admins_change_namespaces() {
    let (state, app) = setup();
    expect(&app, ROOT, "POST", "/sys/namespaces/team-a", StatusCode::OK).await;

    for policy in NOT_ADMIN {
        let token = session(&state, policy);
        for (method, uri) in [
            ("POST", "/sys/namespaces/mine"),
            ("PUT", "/sys/namespaces/mine"),
            ("DELETE", "/sys/namespaces/team-a"),
            // The same routes reached through a namespace prefix.
            ("POST", "/team-a/sys/namespaces/child"),
        ] {
            let (status, body) = call(&app, &token, method, uri).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{method} {uri} as {policy:?}: {body}"
            );
        }
    }

    // Nothing was created or removed.
    expect(&app, ROOT, "GET", "/sys/namespaces/team-a", StatusCode::OK).await;
    for absent in ["/sys/namespaces/mine", "/sys/namespaces/team-a/child"] {
        expect(&app, ROOT, "GET", absent, StatusCode::NOT_FOUND).await;
    }
}

#[tokio::test]
async fn root_owner_and_admin_change_namespaces() {
    let (state, app) = setup();
    let mut tokens = vec![ROOT.to_string()];
    tokens.extend(["root", "owner", "admin", "sudo"].map(|p| session(&state, p)));
    for token in tokens {
        expect(&app, &token, "POST", "/sys/namespaces/ns", StatusCode::OK).await;
        let gone = StatusCode::NO_CONTENT;
        expect(&app, &token, "DELETE", "/sys/namespaces/ns", gone).await;
    }
}

#[tokio::test]
async fn namespace_admin_manages_children_of_its_namespace_only() {
    let (state, app) = setup();
    expect(&app, ROOT, "POST", "/sys/namespaces/team-a", StatusCode::OK).await;
    let token = session_in(&state, "admin", "team-a");
    let child = "/team-a/sys/namespaces/child";
    expect(&app, &token, "POST", child, StatusCode::OK).await;
    expect(&app, &token, "DELETE", child, StatusCode::NO_CONTENT).await;
    let sibling = "/sys/namespaces/team-b";
    expect(&app, &token, "POST", sibling, StatusCode::FORBIDDEN).await;
}

#[tokio::test]
async fn listing_namespaces_needs_read_access_to_everything() {
    let (state, app) = setup();
    expect(&app, ROOT, "POST", "/sys/namespaces/team-a", StatusCode::OK).await;
    let reads = [
        ("GET", "/sys/namespaces"),
        ("GET", "/sys/namespaces?list=true"),
        ("GET", "/sys/namespaces/team-a"),
        ("HEAD", "/sys/namespaces/team-a"),
    ];

    for policy in ["owner", "developer", "reader", "default"] {
        let token = session(&state, policy);
        for (method, uri) in reads {
            expect(&app, &token, method, uri, StatusCode::OK).await;
        }
    }
    for policy in [
        "read,list secret/app/*",
        "read,list sys/*",
        "update secret/*",
        "deny",
    ] {
        let token = session(&state, policy);
        for (method, uri) in reads {
            let (status, body) = call(&app, &token, method, uri).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{method} {uri} as {policy:?}: {body}"
            );
        }
    }
}

// ── permanent deletion ──────────────────────────────────────────────────────

const DATA: &str = "/secret/data/app/db";
const META: &str = "/secret/metadata/app/db";

#[tokio::test]
async fn deleting_metadata_needs_destroy() {
    let (state, app) = setup();
    expect(&app, ROOT, "POST", DATA, StatusCode::OK).await;

    for policy in [
        "developer",
        "reader",
        "delete secret/app/*",
        "read,list,create,update,delete *",
        "destroy secret/other/*",
    ] {
        let token = session(&state, policy);
        let (status, body) = call(&app, &token, "DELETE", META).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{policy:?}: {body}");
    }
    expect(&app, ROOT, "GET", DATA, StatusCode::OK).await;

    for policy in ["owner", "admin", "destroy secret/app/*"] {
        expect(&app, ROOT, "POST", DATA, StatusCode::OK).await;
        let token = session(&state, policy);
        expect(&app, &token, "DELETE", META, StatusCode::NO_CONTENT).await;
        expect(&app, ROOT, "GET", DATA, StatusCode::NOT_FOUND).await;
    }
}

#[tokio::test]
async fn developer_can_still_soft_delete() {
    let (state, app) = setup();
    expect(&app, ROOT, "POST", DATA, StatusCode::OK).await;
    let developer = session(&state, "developer");
    expect(&app, &developer, "DELETE", DATA, StatusCode::NO_CONTENT).await;
}

// ── HEAD is a read ──────────────────────────────────────────────────────────

#[tokio::test]
async fn head_is_gated_like_get() {
    // HEAD runs the GET handler, so its status would reveal what exists.
    let (state, app) = setup();
    expect(&app, ROOT, "POST", DATA, StatusCode::OK).await;
    let outsider = session(&state, "read,list secret/other/*");
    for uri in [DATA, META, "/secret/metadata", "/secret/data/app/nothing"] {
        expect(&app, &outsider, "HEAD", uri, StatusCode::FORBIDDEN).await;
    }
    let reader = session(&state, "reader");
    expect(&app, &reader, "HEAD", DATA, StatusCode::OK).await;
}

// ── listing is not reading ──────────────────────────────────────────────────

#[tokio::test]
async fn list_only_tokens_cannot_read_metadata() {
    // The gate must see `list=true` exactly as the handler does: anything else is a
    // metadata read, which needs `read`.
    let (state, app) = setup();
    expect(&app, ROOT, "POST", DATA, StatusCode::OK).await;
    let lister = session(&state, "list secret/*");
    expect(
        &app,
        &lister,
        "GET",
        "/secret/metadata/app?list=true",
        StatusCode::OK,
    )
    .await;
    for query in [
        "?xlist=true",
        "?list=truex",
        "?a=list=true",
        "?list=false&b=list=true",
    ] {
        let uri = format!("{META}{query}");
        expect(&app, &lister, "GET", &uri, StatusCode::FORBIDDEN).await;
    }
}
