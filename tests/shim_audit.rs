//! The cloud-compat shims (AWS/GCP/Azure/Cloudflare/Bitwarden) record what they do
//! to secrets in the audit log, as the Vault API does, and cap their batch calls.
mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use uuid::Uuid;

use opensourcepasswordmanager::{
    api::{
        aws::aws_router,
        azure::router::azure_router,
        bitwarden::router::bitwarden_router,
        cloudflare::router::cf_router,
        common::{audited, AppState},
        gcp::router::gcp_router,
    },
    db::AuditLog,
};

const ROOT: &str = "test-token";
const GCP: &str = "/gcp/v1/projects/p/secrets";
const AZURE: &str = "/azure/vault/secrets";
const CF: &str = "/client/v4/accounts/a/secrets_store/stores/mystore/secrets";

// ── harness ─────────────────────────────────────────────────────────────────

/// Every shim on one backend, mounted as `main.rs` mounts them, plus that
/// backend's audit log.
struct Harness {
    state: AppState,
    backend: common::MemBackend,
    app: Router,
}

fn harness() -> Harness {
    let (state, backend) = common::make_app_state_with_backend();
    // Mounted as main.rs mounts them, failure recording included.
    let app = Router::new()
        .nest("/", audited("aws", aws_router(state.clone()), &state))
        .nest("/gcp", audited("gcp", gcp_router(state.clone()), &state))
        .nest(
            "/azure",
            audited("azure", azure_router(state.clone()), &state),
        )
        .nest(
            "/client",
            audited("cloudflare", cf_router(state.clone()), &state),
        )
        .nest(
            "/bitwarden",
            audited("bitwarden", bitwarden_router(state.clone()), &state),
        );
    Harness {
        state,
        backend,
        app,
    }
}

/// One audit row, reduced to what these tests compare: action, resource name,
/// and the `api` and `op` of its metadata.
type Entry = (String, String, String, String);

fn entry(action: &str, resource: &str, api: &str, op: &str) -> Entry {
    (action.into(), resource.into(), api.into(), op.into())
}

impl Harness {
    /// A session token carrying `policies`, in the root namespace of the default org.
    fn session(&self, policies: &[&str]) -> String {
        let roles = policies.iter().map(|p| p.to_string()).collect();
        self.state
            .sessions
            .issue(
                Uuid::new_v4(),
                self.state.default_org_id,
                "",
                roles,
                true,
                3600,
            )
            .unwrap()
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, Value) {
        common::call(self.app.clone(), req).await
    }

    /// An AWS call that must succeed.
    async fn aws_ok(&self, op: &str, body: Value) -> Value {
        let (status, body) = self.send(aws(ROOT, op, body)).await;
        assert_eq!(status, StatusCode::OK, "{op}: {body}");
        body
    }

    /// A GCP/Azure/Cloudflare/Bitwarden call that must succeed.
    async fn ok(&self, method: &str, uri: &str, body: Value) -> Value {
        let (status, answer) = self.send(bearer(ROOT, method, uri, body)).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {answer}");
        answer
    }

    fn rows(&self) -> Vec<AuditLog> {
        self.backend.audits()
    }

    fn entries(&self) -> Vec<Entry> {
        self.rows()
            .iter()
            .map(|r| {
                assert_eq!(r.resource_type.as_deref(), Some("secret"), "{r:?}");
                assert_eq!(r.org_id, Some(self.state.default_org_id), "{r:?}");
                (
                    r.action.clone(),
                    r.resource_name.clone().unwrap_or_default(),
                    r.metadata["api"].as_str().unwrap_or_default().to_string(),
                    r.metadata["op"].as_str().unwrap_or_default().to_string(),
                )
            })
            .collect()
    }

    /// The metadata of the only row recorded for `op`.
    fn metadata_of(&self, op: &str) -> Value {
        let found: Vec<Value> = self
            .rows()
            .into_iter()
            .filter(|r| r.metadata["op"] == op)
            .map(|r| r.metadata)
            .collect();
        assert_eq!(found.len(), 1, "rows for {op}: {found:?}");
        found[0].clone()
    }

    /// No audit row may carry a secret value, as text or as base64, anywhere in it.
    fn assert_no_values(&self, values: &[&str]) {
        for row in self.rows() {
            let whole = serde_json::to_string(&row).unwrap();
            for value in values {
                for form in [value.to_string(), B64.encode(value)] {
                    assert!(
                        !whole.contains(&form),
                        "audit row holds the secret value {value:?}: {whole}"
                    );
                }
            }
        }
    }
}

/// An AWS Secrets Manager request for `op`, signed (as far as the shim checks) by `token`.
fn aws(token: &str, op: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/")
        .header("Content-Type", "application/x-amz-json-1.1")
        .header("X-Amz-Target", format!("secretsmanager.{op}"))
        .header(
            "Authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={token}/20240101/us-east-1/secretsmanager/aws4_request"
            ),
        )
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

/// A request to one of the bearer-token shims (GCP, Azure, Cloudflare, Bitwarden).
fn bearer(token: &str, method: &str, uri: &str, body: Value) -> Request<Body> {
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(serde_json::to_vec(&body).unwrap())
    };
    Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {token}"))
        .body(body)
        .unwrap()
}

// ── AWS ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn aws_operations_each_leave_their_entry() {
    let h = harness();
    let id = json!({ "SecretId": "app/db" });
    let with = |extra: Value| {
        let mut body = json!({ "SecretId": "app/db" });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };

    h.aws_ok(
        "CreateSecret",
        json!({ "Name": "app/db", "SecretString": "aws-value-one", "Description": "d" }),
    )
    .await;
    let got = h.aws_ok("GetSecretValue", id.clone()).await;
    assert_eq!(got["SecretString"], "aws-value-one");
    h.aws_ok("DescribeSecret", id.clone()).await;
    h.aws_ok("ListSecretVersionIds", id.clone()).await;
    h.aws_ok("ListSecrets", json!({})).await;
    h.aws_ok(
        "PutSecretValue",
        with(json!({ "SecretString": "aws-value-two" })),
    )
    .await;
    h.aws_ok(
        "UpdateSecret",
        with(json!({ "SecretString": "aws-value-three", "Description": "changed" })),
    )
    .await;
    h.aws_ok(
        "TagResource",
        with(json!({ "Tags": [{ "Key": "env", "Value": "prod" }] })),
    )
    .await;
    h.aws_ok("UntagResource", with(json!({ "TagKeys": ["env"] })))
        .await;
    h.aws_ok("RotateSecret", id.clone()).await;
    h.aws_ok("DeleteSecret", id.clone()).await;
    h.aws_ok("RestoreSecret", id.clone()).await;

    let db = "/app/db";
    assert_eq!(
        h.entries(),
        vec![
            entry("secret.write", db, "aws", "CreateSecret"),
            entry("secret.read", db, "aws", "GetSecretValue"),
            entry("secret.describe", db, "aws", "DescribeSecret"),
            entry("secret.describe", db, "aws", "ListSecretVersionIds"),
            entry("secret.list", "/", "aws", "ListSecrets"),
            entry("secret.write", db, "aws", "PutSecretValue"),
            entry("secret.write", db, "aws", "UpdateSecret"),
            entry("secret.write", db, "aws", "TagResource"),
            entry("secret.write", db, "aws", "UntagResource"),
            entry("secret.write", db, "aws", "RotateSecret"),
            entry("secret.delete", db, "aws", "DeleteSecret"),
            entry("secret.restore", db, "aws", "RestoreSecret"),
        ]
    );

    // The version at hand is recorded with the operation.
    assert_eq!(h.metadata_of("CreateSecret")["version"], 1);
    assert_eq!(h.metadata_of("GetSecretValue")["version"], 1);
    assert_eq!(h.metadata_of("PutSecretValue")["version"], 2);
    let update = h.metadata_of("UpdateSecret");
    assert_eq!(update["version"], 3);
    assert_eq!(update["changed"], json!(["value", "description"]));
    assert_eq!(h.metadata_of("RotateSecret")["version"], 4);

    h.assert_no_values(&["aws-value-one", "aws-value-two", "aws-value-three"]);
}

#[tokio::test]
async fn aws_names_are_recorded_as_the_vault_api_stores_them() {
    let h = harness();
    // A secret at the root, one in a nested folder, and one named by its ARN.
    for name in ["top", "a/b/c"] {
        h.aws_ok(
            "CreateSecret",
            json!({ "Name": name, "SecretString": "aws-named-value" }),
        )
        .await;
    }
    h.aws_ok(
        "GetSecretValue",
        json!({ "SecretId": "arn:aws:secretsmanager:us-east-1:123456789012:secret:a/b/c" }),
    )
    .await;
    // A binary value is a secret value too.
    h.aws_ok(
        "PutSecretValue",
        json!({ "SecretId": "top", "SecretBinary": B64.encode("aws-binary-value") }),
    )
    .await;

    assert_eq!(
        h.entries(),
        vec![
            entry("secret.write", "/top", "aws", "CreateSecret"),
            entry("secret.write", "/a/b/c", "aws", "CreateSecret"),
            entry("secret.read", "/a/b/c", "aws", "GetSecretValue"),
            entry("secret.write", "/top", "aws", "PutSecretValue"),
        ]
    );
    h.assert_no_values(&["aws-named-value", "aws-binary-value"]);
}

#[tokio::test]
async fn aws_update_that_changes_nothing_writes_nothing() {
    let h = harness();
    h.aws_ok(
        "CreateSecret",
        json!({ "Name": "app/db", "SecretString": "aws-noop-value" }),
    )
    .await;
    h.aws_ok("UpdateSecret", json!({ "SecretId": "app/db" }))
        .await;
    h.aws_ok(
        "UpdateSecret",
        json!({ "SecretId": "app/db", "Description": "only this" }),
    )
    .await;

    assert_eq!(
        h.entries(),
        vec![
            entry("secret.write", "/app/db", "aws", "CreateSecret"),
            entry("secret.write", "/app/db", "aws", "UpdateSecret"),
        ]
    );
    let update = h.metadata_of("UpdateSecret");
    assert_eq!(update["changed"], json!(["description"]));
    assert!(update.get("version").is_none(), "{update}");
    h.assert_no_values(&["aws-noop-value"]);
}

// ── refused and failed calls ────────────────────────────────────────────────

#[tokio::test]
async fn refused_and_failed_calls_are_recorded() {
    let h = harness();
    h.aws_ok(
        "CreateSecret",
        json!({ "Name": "app/db", "SecretString": "refused-value" }),
    )
    .await;
    h.ok(
        "PUT",
        &format!("{AZURE}/gsecret"),
        json!({ "value": "refused-value" }),
    )
    .await;
    h.ok(
        "POST",
        CF,
        json!([{ "name": "KEY", "text": "refused-value" }]),
    )
    .await;
    let seeded = h.entries();
    assert_eq!(seeded.len(), 3, "{seeded:?}");

    let id = json!({ "SecretId": "app/db" });
    let data = B64.encode("refused-value");
    let elsewhere = h.session(&["read,update,delete,list secret/elsewhere/*"]);
    let reader = h.session(&["reader"]);

    // Refused: a token whose policy covers some other path, for every kind of call.
    for (op, body) in [
        ("GetSecretValue", id.clone()),
        ("DescribeSecret", id.clone()),
        ("ListSecretVersionIds", id.clone()),
        ("ListSecrets", json!({})),
        (
            "CreateSecret",
            json!({ "Name": "app/new", "SecretString": "refused-value" }),
        ),
        (
            "PutSecretValue",
            json!({ "SecretId": "app/db", "SecretString": "refused-value" }),
        ),
        (
            "UpdateSecret",
            json!({ "SecretId": "app/db", "SecretString": "refused-value" }),
        ),
        (
            "TagResource",
            json!({ "SecretId": "app/db", "Tags": [{ "Key": "k", "Value": "v" }] }),
        ),
        ("RotateSecret", id.clone()),
        ("DeleteSecret", id.clone()),
        ("RestoreSecret", id.clone()),
    ] {
        let (status, answer) = h.send(aws(&elsewhere, op, body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{op}: {answer}");
    }
    for (method, uri, body) in [
        ("GET", GCP.to_string(), Value::Null),
        ("POST", format!("{GCP}?secretId=gnew"), json!({})),
        (
            "POST",
            format!("{GCP}/gsecret:addVersion"),
            json!({ "payload": { "data": data } }),
        ),
        ("GET", format!("{GCP}/gsecret"), Value::Null),
        (
            "GET",
            format!("{GCP}/gsecret/versions/latest:access"),
            Value::Null,
        ),
        ("DELETE", format!("{GCP}/gsecret"), Value::Null),
        ("GET", AZURE.to_string(), Value::Null),
        (
            "PUT",
            format!("{AZURE}/gsecret"),
            json!({ "value": "refused-value" }),
        ),
        ("GET", format!("{AZURE}/gsecret"), Value::Null),
        ("GET", format!("{AZURE}/gsecret/versions"), Value::Null),
        ("DELETE", format!("{AZURE}/gsecret"), Value::Null),
        ("GET", CF.to_string(), Value::Null),
        (
            "POST",
            CF.to_string(),
            json!([{ "name": "KEY", "text": "refused-value" }]),
        ),
        ("GET", format!("{CF}/KEY"), Value::Null),
        (
            "PATCH",
            format!("{CF}/KEY"),
            json!({ "text": "refused-value" }),
        ),
        ("DELETE", format!("{CF}/KEY"), Value::Null),
        (
            "GET",
            "/bitwarden/api/public/collections".to_string(),
            Value::Null,
        ),
    ] {
        let (status, answer) = h.send(bearer(&elsewhere, method, &uri, body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {answer}");
    }

    // Refused: a read-only role asking to write, and a caller with no credential.
    let (status, _) = h
        .send(aws(
            &reader,
            "PutSecretValue",
            json!({ "SecretId": "app/db", "SecretString": "refused-value" }),
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .send(aws("not-a-token", "GetSecretValue", id.clone()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Failed: the secret is not there. (PutSecretValue creates what is missing,
    // so it is not asked here.)
    let missing = json!({ "SecretId": "app/missing" });
    for op in [
        "GetSecretValue",
        "DescribeSecret",
        "ListSecretVersionIds",
        "UpdateSecret",
        "TagResource",
        "RotateSecret",
        "DeleteSecret",
        "RestoreSecret",
    ] {
        let (status, answer) = h.send(aws(ROOT, op, missing.clone())).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{op}: {answer}");
    }
    for (method, uri) in [
        ("GET", format!("{GCP}/nothing")),
        ("GET", format!("{GCP}/nothing/versions/latest:access")),
        ("DELETE", format!("{GCP}/nothing")),
        ("GET", format!("{AZURE}/nothing")),
        ("GET", format!("{AZURE}/nothing/versions")),
        ("DELETE", format!("{AZURE}/nothing")),
        ("GET", format!("{CF}/NOTHING")),
        ("DELETE", format!("{CF}/NOTHING")),
    ] {
        let (status, answer) = h.send(bearer(ROOT, method, &uri, Value::Null)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}: {answer}");
    }

    // Failed: creating what already exists, a call with no secret named, bad base64.
    let (status, answer) = h
        .send(aws(
            ROOT,
            "CreateSecret",
            json!({ "Name": "app/db", "SecretString": "refused-value" }),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    let (status, _) = h.send(aws(ROOT, "GetSecretValue", json!({}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = h
        .send(bearer(
            ROOT,
            "POST",
            &format!("{GCP}/gsecret:addVersion"),
            json!({ "payload": { "data": "not base64!" } }),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Each refusal (11 AWS, 17 others, a read-only role's write, and the caller with no
    // credential) leaves one secret.denied; each failed call by a known caller (8 AWS
    // not-found, 8 others, 3 bad requests) leaves one secret.failed.
    let recorded = h.entries()[seeded.len()..].to_vec();
    let denied = recorded.iter().filter(|e| e.0 == "secret.denied").count();
    let failed = recorded.iter().filter(|e| e.0 == "secret.failed").count();
    assert_eq!((denied, failed), (30, 19), "{recorded:?}");
    assert_eq!(recorded.len(), denied + failed, "{recorded:?}");
    h.assert_no_values(&["refused-value"]);

    // The same tokens are recorded once they are allowed.
    let before = h.entries().len();
    let allowed = h.session(&["read secret/app/*"]);
    let (status, _) = h.send(aws(&allowed, "GetSecretValue", id)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h.send(aws(&reader, "ListSecrets", json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        h.entries()[before..],
        [
            entry("secret.read", "/app/db", "aws", "GetSecretValue"),
            entry("secret.list", "/", "aws", "ListSecrets"),
        ]
    );
    h.assert_no_values(&["refused-value"]);
}

// ── BatchGetSecretValue ─────────────────────────────────────────────────────

#[tokio::test]
async fn aws_batch_get_records_each_secret_returned() {
    let h = harness();
    for name in ["app/one", "app/two", "other/three"] {
        h.aws_ok(
            "CreateSecret",
            json!({ "Name": name, "SecretString": "batch-value" }),
        )
        .await;
    }
    let before = h.entries().len();

    // Root: two that exist and one that does not.
    let body = h
        .aws_ok(
            "BatchGetSecretValue",
            json!({ "SecretIdList": ["app/one", "app/missing", "app/two"] }),
        )
        .await;
    assert_eq!(body["SecretValues"].as_array().unwrap().len(), 2, "{body}");
    assert_eq!(body["Errors"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(
        h.entries()[before..],
        [
            entry("secret.read", "/app/one", "aws", "BatchGetSecretValue"),
            entry("secret.read", "/app/two", "aws", "BatchGetSecretValue"),
        ]
    );

    // A scoped token: only the secret it may read is returned, and recorded.
    let before = h.entries().len();
    let scoped = h.session(&["read secret/other/*"]);
    let (status, body) = h
        .send(aws(
            &scoped,
            "BatchGetSecretValue",
            json!({ "SecretIdList": ["app/one", "other/three"] }),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["SecretValues"].as_array().unwrap().len(), 1, "{body}");
    // The secret the token may not read is refused, and recorded as such.
    assert_eq!(
        h.entries()[before..],
        [
            entry("secret.denied", "/app/one", "", ""),
            entry("secret.read", "/other/three", "aws", "BatchGetSecretValue"),
        ]
    );
    h.assert_no_values(&["batch-value"]);
}

#[tokio::test]
async fn aws_batch_get_is_capped_at_twenty_ids() {
    let h = harness();
    h.aws_ok(
        "CreateSecret",
        json!({ "Name": "app/db", "SecretString": "capped-value" }),
    )
    .await;
    let before = h.entries();
    let ids = |n: usize| -> Value { json!({ "SecretIdList": vec!["app/db"; n] }) };

    // 21 is refused whole, in AWS's error shape, and nothing is read.
    let (status, body) = h.send(aws(ROOT, "BatchGetSecretValue", ids(21))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["__type"], "InvalidParameterException", "{body}");
    assert!(body["message"].as_str().unwrap().contains("20"), "{body}");
    assert!(body.get("SecretValues").is_none(), "{body}");
    // Nothing is read, and the refused batch is recorded as a failure.
    assert_eq!(
        h.entries()[before.len()..],
        [entry("secret.failed", "/", "aws", "BatchGetSecretValue")]
    );

    // Entries that are not strings count toward the limit too.
    let mixed: Vec<Value> = (0..21).map(|n| json!(n)).collect();
    let (status, body) = h
        .send(aws(
            ROOT,
            "BatchGetSecretValue",
            json!({ "SecretIdList": mixed }),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // 20 is the most allowed.
    let body = h.aws_ok("BatchGetSecretValue", ids(20)).await;
    assert_eq!(body["SecretValues"].as_array().unwrap().len(), 20, "{body}");
    // Both refused batches (21 ids, and 21 mixed entries) are recorded as failures.
    assert_eq!(h.entries().len(), before.len() + 2 + 20);
    h.assert_no_values(&["capped-value"]);
}

// ── GCP ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn gcp_operations_each_leave_their_entry() {
    let h = harness();
    let secret = format!("{GCP}/gsecret");

    h.ok("POST", &format!("{GCP}?secretId=gsecret"), json!({}))
        .await;
    h.ok(
        "POST",
        &format!("{secret}:addVersion"),
        json!({ "payload": { "data": B64.encode("gcp-value") } }),
    )
    .await;
    let got = h
        .ok(
            "GET",
            &format!("{secret}/versions/latest:access"),
            Value::Null,
        )
        .await;
    assert_eq!(got["payload"]["data"], B64.encode("gcp-value"));
    h.ok("GET", &secret, Value::Null).await;
    h.ok("GET", GCP, Value::Null).await;
    h.ok("DELETE", &secret, Value::Null).await;

    let gs = "/gsecret";
    assert_eq!(
        h.entries(),
        vec![
            entry("secret.write", gs, "gcp", "CreateSecret"),
            entry("secret.write", gs, "gcp", "AddSecretVersion"),
            entry("secret.read", gs, "gcp", "AccessSecretVersion"),
            entry("secret.describe", gs, "gcp", "GetSecret"),
            entry("secret.list", "/", "gcp", "ListSecrets"),
            entry("secret.delete", gs, "gcp", "DeleteSecret"),
        ]
    );
    assert_eq!(h.metadata_of("AddSecretVersion")["version"], 2);
    assert_eq!(h.metadata_of("AccessSecretVersion")["version"], 2);
    h.assert_no_values(&["gcp-value"]);
}

#[tokio::test]
async fn gcp_placeholder_version_is_not_a_read() {
    let h = harness();
    h.ok("POST", &format!("{GCP}?secretId=empty"), json!({}))
        .await;
    // A secret with no version added yet has no value to return.
    let (status, body) = h
        .send(bearer(
            ROOT,
            "GET",
            &format!("{GCP}/empty/versions/latest:access"),
            Value::Null,
        ))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // Not a read, and a failure: recorded as one.
    assert_eq!(
        h.entries(),
        vec![
            entry("secret.write", "/empty", "gcp", "CreateSecret"),
            entry(
                "secret.failed",
                "/v1/projects/p/secrets/empty/versions/latest:access",
                "gcp",
                "GET"
            ),
        ]
    );
}

// ── Azure ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn azure_operations_each_leave_their_entry() {
    let h = harness();
    let secret = format!("{AZURE}/asecret");

    h.ok("PUT", &secret, json!({ "value": "azure-value" }))
        .await;
    let got = h.ok("GET", &secret, Value::Null).await;
    assert_eq!(got["value"], "azure-value");
    h.ok("GET", &format!("{secret}/v1"), Value::Null).await;
    h.ok("GET", &format!("{secret}/versions"), Value::Null)
        .await;
    h.ok("GET", AZURE, Value::Null).await;
    h.ok("DELETE", &secret, Value::Null).await;

    let name = "/asecret";
    assert_eq!(
        h.entries(),
        vec![
            entry("secret.write", name, "azure", "SetSecret"),
            entry("secret.read", name, "azure", "GetSecret"),
            entry("secret.read", name, "azure", "GetSecretVersion"),
            entry("secret.describe", name, "azure", "GetSecretVersions"),
            entry("secret.list", "/", "azure", "GetSecrets"),
            entry("secret.delete", name, "azure", "DeleteSecret"),
        ]
    );
    assert_eq!(h.metadata_of("SetSecret")["version"], 1);
    assert_eq!(h.metadata_of("GetSecret")["version"], 1);
    h.assert_no_values(&["azure-value"]);
}

#[tokio::test]
async fn azure_deleted_secret_stubs_record_only_their_failures() {
    let h = harness();
    let deleted = "/azure/vault/deletedsecrets/asecret";
    // These touch nothing stored: two always answer 404, and purge is a no-op. The 404s
    // are failures and are recorded; the purge succeeds, so it is not.
    for (method, uri, expected) in [
        ("GET", deleted.to_string(), StatusCode::NOT_FOUND),
        ("POST", format!("{deleted}/recover"), StatusCode::NOT_FOUND),
        ("DELETE", deleted.to_string(), StatusCode::NO_CONTENT),
    ] {
        let (status, body) = h.send(bearer(ROOT, method, &uri, Value::Null)).await;
        assert_eq!(status, expected, "{method} {uri}: {body}");
    }
    assert_eq!(
        h.entries(),
        vec![
            entry(
                "secret.failed",
                "/vault/deletedsecrets/asecret",
                "azure",
                "GET"
            ),
            entry(
                "secret.failed",
                "/vault/deletedsecrets/asecret/recover",
                "azure",
                "POST"
            ),
        ]
    );
}

// ── Cloudflare ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn cloudflare_operations_each_leave_their_entry() {
    let h = harness();
    let key = format!("{CF}/KEY");

    h.ok(
        "POST",
        CF,
        json!([
            { "name": "KEY", "text": "cf-value-one" },
            { "name": "OTHER", "text": "cf-value-two" },
        ]),
    )
    .await;
    // Values are write-only: this is the metadata.
    let got = h.ok("GET", &key, Value::Null).await;
    assert!(!got.to_string().contains("cf-value-one"), "{got}");
    h.ok("GET", CF, Value::Null).await;
    h.ok("PATCH", &key, json!({ "text": "cf-value-three" }))
        .await;
    h.ok("DELETE", &key, Value::Null).await;

    let name = "/cf/mystore/KEY";
    assert_eq!(
        h.entries(),
        vec![
            entry("secret.write", name, "cloudflare", "CreateSecrets"),
            entry(
                "secret.write",
                "/cf/mystore/OTHER",
                "cloudflare",
                "CreateSecrets"
            ),
            entry("secret.describe", name, "cloudflare", "GetSecret"),
            entry("secret.list", "/cf/mystore", "cloudflare", "ListSecrets"),
            entry("secret.write", name, "cloudflare", "UpdateSecret"),
            entry("secret.delete", name, "cloudflare", "DeleteSecret"),
        ]
    );
    assert_eq!(h.metadata_of("UpdateSecret")["version"], 2);
    h.assert_no_values(&["cf-value-one", "cf-value-two", "cf-value-three"]);
}

#[tokio::test]
async fn cloudflare_store_stubs_leave_no_entry() {
    let h = harness();
    let base = "/client/v4/accounts/a/secrets_store";
    // Stores are not persisted, and the quota is a count: no secret is named.
    for (method, uri, body) in [
        ("GET", format!("{base}/quota"), Value::Null),
        ("GET", format!("{base}/stores"), Value::Null),
        ("POST", format!("{base}/stores"), json!({ "name": "s" })),
        ("GET", format!("{base}/stores/s"), Value::Null),
        ("DELETE", format!("{base}/stores/s"), Value::Null),
    ] {
        h.ok(method, &uri, body).await;
    }
    assert_eq!(h.entries(), vec![]);
}

#[tokio::test]
async fn cloudflare_batch_create_is_capped_at_a_hundred() {
    let h = harness();
    let batch = |n: usize| -> Value {
        Value::Array(
            (0..n)
                .map(|i| json!({ "name": format!("K{i}"), "text": "cf-capped-value" }))
                .collect(),
        )
    };

    // 101 is refused whole, in the shim's error shape, and nothing is written.
    let (status, body) = h.send(bearer(ROOT, "POST", CF, batch(101))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["success"], false, "{body}");
    assert_eq!(body["errors"][0]["code"], 7001, "{body}");
    assert!(
        body["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("100"),
        "{body}"
    );
    assert!(body["result"].is_null(), "{body}");
    assert_eq!(
        h.entries()[0..],
        [entry(
            "secret.failed",
            "/v4/accounts/a/secrets_store/stores/mystore/secrets",
            "cloudflare",
            "POST"
        )]
    );
    let (status, _) = h
        .send(bearer(ROOT, "GET", &format!("{CF}/K0"), Value::Null))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an oversized batch was partly written"
    );
    assert_eq!(
        h.entries(),
        vec![
            entry(
                "secret.failed",
                "/v4/accounts/a/secrets_store/stores/mystore/secrets",
                "cloudflare",
                "POST"
            ),
            entry(
                "secret.failed",
                "/v4/accounts/a/secrets_store/stores/mystore/secrets/K0",
                "cloudflare",
                "GET"
            ),
        ]
    );

    // 100 is the most allowed, and each secret written is recorded.
    let body = h.ok("POST", CF, batch(100)).await;
    assert_eq!(body["result"].as_array().unwrap().len(), 100, "{body}");
    // The two failures above come first; the 100 writes follow them.
    let entries = h.entries();
    assert_eq!(entries.len(), 2 + 100);
    assert_eq!(
        entries[2],
        entry(
            "secret.write",
            "/cf/mystore/K0",
            "cloudflare",
            "CreateSecrets"
        )
    );
    assert_eq!(
        entries[101],
        entry(
            "secret.write",
            "/cf/mystore/K99",
            "cloudflare",
            "CreateSecrets"
        )
    );
    h.assert_no_values(&["cf-capped-value"]);
}

// ── Bitwarden ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn bitwarden_records_only_the_collection_listing() {
    let h = harness();
    let bw = "/bitwarden/api/public";
    // Stubs: nothing stored is read or written.
    for (method, uri, body, expected) in [
        (
            "POST",
            format!("{bw}/collections"),
            json!({ "name": "c" }),
            StatusCode::OK,
        ),
        (
            "GET",
            format!("{bw}/collections/1"),
            Value::Null,
            StatusCode::OK,
        ),
        (
            "PUT",
            format!("{bw}/collections/1"),
            json!({ "name": "c" }),
            StatusCode::OK,
        ),
        (
            "DELETE",
            format!("{bw}/collections/1"),
            Value::Null,
            StatusCode::NO_CONTENT,
        ),
        ("GET", format!("{bw}/members"), Value::Null, StatusCode::OK),
        ("GET", format!("{bw}/events"), Value::Null, StatusCode::OK),
        ("GET", format!("{bw}/policies"), Value::Null, StatusCode::OK),
        (
            "GET",
            format!("{bw}/policies/1"),
            Value::Null,
            StatusCode::OK,
        ),
    ] {
        let (status, answer) = h.send(bearer(ROOT, method, &uri, body)).await;
        assert_eq!(status, expected, "{method} {uri}: {answer}");
    }
    assert_eq!(h.entries(), vec![]);

    // Listing collections reads the stored secrets to name their folders.
    h.ok("GET", &format!("{bw}/collections"), Value::Null).await;
    assert_eq!(
        h.entries(),
        vec![entry("secret.list", "/", "bitwarden", "ListCollections")]
    );
}
