//! Lightning wallets through the API: import a Nostr Wallet Connect connection,
//! grant it to a Kith agent with msat limits, and have the agent pay invoices
//! through an in-process relay and wallet service that speak NIP-47 over a real
//! WebSocket, with NIP-44 encryption and signed events.
//!
//! Needs a scratch Postgres: set `TEST_DATABASE_URL` (the test skips without it).
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::{SinkExt, StreamExt};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use opensourcepasswordmanager::{
    api::native::{
        native_router,
        router::NativeState,
        wallets::{wallet_router, WalletState},
    },
    auth::{
        kith::KithAgentVerifier, manager::AuthManager, OidcService, PasskeyService, SessionService,
    },
    config::{AuthConfig, Config},
    core::CryptoEngine,
    wallet::{
        bolt11,
        chain::sha256,
        evm::hex_encode,
        nostr::{nip44, Event, Keys},
        nwc::{KIND_INFO, KIND_REQUEST, KIND_RESPONSE},
    },
};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio_tungstenite::tungstenite::Message;
use tower::ServiceExt;
use uuid::Uuid;

const JWT_SECRET: &str = "test-jwt-secret-test-jwt-secret-0123";
const OWNER_ROLE: &str = "00000000-0000-0000-0000-000000000001";
const ADMIN_ROLE: &str = "00000000-0000-0000-0000-000000000002";
const HUB: &str = "https://hub.example";
const AUD: &str = "api://secretd";
/// Every invoice the fake wallet pays has this preimage.
const PREIMAGE: [u8; 32] = [7; 32];
const FEE_MSAT: u64 = 1000;
const BALANCE_MSAT: u64 = 123_456;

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

struct Hub {
    enc: EncodingKey,
    jwks: Value,
}

impl Hub {
    fn new() -> Self {
        let k = openssl::pkey::PKey::generate_ed25519().unwrap();
        let pem = k.private_key_to_pem_pkcs8().unwrap();
        let x = URL_SAFE_NO_PAD.encode(k.raw_public_key().unwrap());
        Self {
            enc: EncodingKey::from_ed_pem(&pem).unwrap(),
            jwks: json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k1",
                                   "alg": "EdDSA", "use": "sig"}]}),
        }
    }

    fn token(&self, sub: &str) -> String {
        let now = chrono::Utc::now().timestamp();
        let c = json!({
            "iss": HUB, "aud": AUD, "sub": sub, "iat": now, "exp": now + 900,
            "jti": Uuid::new_v4().to_string(), "aal": 1, "amr": ["swk", "agent"],
            "dev": "dev_agent", "inst": "worker-1",
        });
        let mut h = Header::new(Algorithm::EdDSA);
        h.typ = Some("at+jwt".into());
        h.kid = Some("k1".into());
        jsonwebtoken::encode(&h, &c, &self.enc).unwrap()
    }
}

fn now() -> u64 {
    chrono::Utc::now().timestamp() as u64
}

/// A relay and a NIP-47 wallet service in one. What it does with `pay_invoice`
/// depends on the invoice's description: `ok` pays, `fail` refuses with
/// INSUFFICIENT_BALANCE, `silent` never answers.
async fn fake_wallet(wallet: Arc<Keys>, node: Arc<k256::ecdsa::SigningKey>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (wallet, node) = (wallet.clone(), node.clone());
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                while let Some(Ok(m)) = ws.next().await {
                    let Message::Text(t) = m else { continue };
                    let msg: Vec<Value> = serde_json::from_str(t.as_str()).unwrap();
                    match msg[0].as_str().unwrap() {
                        "REQ" if msg[1] == "info" => {
                            let info = wallet
                                .sign_event(
                                    now(),
                                    KIND_INFO,
                                    vec![vec!["encryption".into(), "nip44_v2 nip04".into()]],
                                    "pay_invoice get_balance get_info make_invoice".into(),
                                )
                                .unwrap();
                            let out = [
                                json!(["EVENT", "info", info.to_value()]),
                                json!(["EOSE", "info"]),
                            ];
                            for o in out {
                                ws.send(Message::text(o.to_string())).await.unwrap();
                            }
                        }
                        "EVENT" => {
                            let ev: Event = serde_json::from_value(msg[1].clone()).unwrap();
                            ev.verify().unwrap();
                            assert_eq!(ev.kind, KIND_REQUEST);
                            assert_eq!(ev.tag("p"), Some(wallet.public_hex().as_str()));
                            assert_eq!(ev.tag("encryption"), Some("nip44_v2"));
                            ws.send(Message::text(json!(["OK", ev.id, true, ""]).to_string()))
                                .await
                                .unwrap();
                            let ck = nip44::conversation_key(&wallet, &ev.pubkey).unwrap();
                            let req: Value =
                                serde_json::from_str(&nip44::decrypt(&ev.content, &ck).unwrap())
                                    .unwrap();
                            let method = req["method"].as_str().unwrap();
                            let answer = match method {
                                "pay_invoice" => {
                                    let inv = req["params"]["invoice"].as_str().unwrap();
                                    let d = bolt11::decode(inv).unwrap();
                                    match d.description.as_deref() {
                                        Some("ok") => json!({"result_type": method, "result": {
                                            "preimage": hex_encode(&PREIMAGE), "fees_paid": FEE_MSAT }}),
                                        Some("fail") => json!({"result_type": method, "error": {
                                            "code": "INSUFFICIENT_BALANCE", "message": "not enough sats" }}),
                                        _ => continue,
                                    }
                                }
                                "get_balance" => json!({"result_type": method,
                                                        "result": {"balance": BALANCE_MSAT}}),
                                "get_info" => json!({"result_type": method, "result": {
                                    "alias": "fake", "network": "regtest",
                                    "methods": ["pay_invoice", "get_balance", "get_info", "make_invoice"]}}),
                                "make_invoice" => {
                                    let amt = req["params"]["amount"].as_u64().unwrap();
                                    let hash = sha256(&PREIMAGE);
                                    let inv = bolt11::encode(
                                        &node,
                                        "regtest",
                                        Some(amt),
                                        now(),
                                        &hash,
                                        req["params"]["description"].as_str().unwrap_or(""),
                                        None,
                                    )
                                    .unwrap();
                                    json!({"result_type": method, "result": {
                                        "type": "incoming", "invoice": inv,
                                        "payment_hash": hex_encode(&hash), "amount": amt,
                                        "expires_at": now() + 3600 }})
                                }
                                _ => json!({"result_type": method, "error": {
                                    "code": "NOT_IMPLEMENTED", "message": "no" }}),
                            };
                            let content = nip44::encrypt(&answer.to_string(), &ck).unwrap();
                            let res = wallet
                                .sign_event(
                                    now(),
                                    KIND_RESPONSE,
                                    vec![
                                        vec!["p".into(), ev.pubkey.clone()],
                                        vec!["e".into(), ev.id.clone()],
                                    ],
                                    content,
                                )
                                .unwrap();
                            ws.send(Message::text(
                                json!(["EVENT", "res", res.to_value()]).to_string(),
                            ))
                            .await
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    url
}

#[tokio::test]
async fn lightning_wallets_pay_through_nwc() {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the Lightning wallet test");
        return;
    };
    std::env::set_var("SECRETD_KEK_ID", Uuid::new_v4().to_string());
    std::env::set_var(
        "SECRETD_KEK",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [3u8; 32]),
    );
    // The "silent" payment waits this long.
    std::env::set_var("SECRETD_NWC_TIMEOUT_SECS", "5");
    let pool = sqlx::PgPool::connect(&db).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO organizations (name, slug) VALUES ('default', 'default')
         ON CONFLICT (slug) DO NOTHING",
    )
    .execute(&pool)
    .await
    .unwrap();
    let org: Uuid = sqlx::query_scalar("SELECT id FROM organizations ORDER BY created_at LIMIT 1")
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
    let hub = Hub::new();
    let app = wallet_router(WalletState {
        native: native.clone(),
        agents: Some(Arc::new(KithAgentVerifier::with_jwks(
            HUB,
            AUD,
            hub.jwks.clone(),
        ))),
    })
    .merge(native_router(native.clone()));

    let tag = Uuid::new_v4().simple().to_string();
    let mut tokens = vec![];
    for (name, role) in [("owner", OWNER_ROLE), ("admin", ADMIN_ROLE)] {
        let email = format!("ln-{name}-{tag}@example.com");
        let id: Uuid =
            sqlx::query_scalar("INSERT INTO users (org_id, email) VALUES ($1, $2) RETURNING id")
                .bind(org)
                .bind(&email)
                .fetch_one(&pool)
                .await
                .unwrap();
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
        tokens.push(
            sessions
                .issue(id, org, &email, vec![name.into()], true, 600)
                .unwrap(),
        );
    }
    let (owner, admin) = (&tokens[0], &tokens[1]);
    let subject = format!("did:kith:ln-{tag}");
    let agent = hub.token(&subject);

    // ── The wallet service and its connection ───────────────────────────────
    let wallet_keys = Arc::new(Keys::generate());
    let node = Arc::new(k256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng));
    let node_pub = hex_encode(node.verifying_key().to_encoded_point(true).as_bytes());
    let relay = fake_wallet(wallet_keys.clone(), node.clone()).await;
    let client = Keys::generate();
    let secret = hex_encode(&*client.secret_bytes());
    let uri = format!(
        "nostr+walletconnect://{}?relay={}&secret={secret}",
        wallet_keys.public_hex(),
        relay.replace(':', "%3A").replace('/', "%2F"),
    );

    // ── Creating one ────────────────────────────────────────────────────────
    let wallets = "/api/v1/wallets";
    let bad = uri.replace("relay=", "relay=https%3A%2F%2Fx&nope=");
    let (st, e) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("ln-bad-{tag}"), "chain": "lightning", "nwc_uri": bad}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    assert!(!e.to_string().contains(&secret), "{e}");
    let (st, e) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("ln-bad-{tag}"), "chain": "lightning"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    let (st, e) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("ln-bad-{tag}"), "chain": "lightning", "nwc_uri": uri,
               "private_key": secret}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    let (st, e) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("evm-bad-{tag}"), "nwc_uri": uri}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");

    let (st, w) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("ln-{tag}"), "chain": "lightning", "nwc_uri": uri}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{w}");
    assert_eq!(w["chain"], "lightning");
    assert_eq!(w["address"], client.public_hex());
    let id = w["id"].as_str().unwrap().to_string();
    // The same connection twice is one wallet.
    let (st, _) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("ln-again-{tag}"), "chain": "lightning", "nwc_uri": uri}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Its balance, asked live.
    let (st, b) = call(
        &app,
        "GET",
        &format!("{wallets}/{id}/balance"),
        Some(admin),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["balance_msat"], BALANCE_MSAT);
    assert_eq!(b["info"]["alias"], "fake");

    // ── Grants ──────────────────────────────────────────────────────────────
    let grants = format!("{wallets}/{id}/grants");
    let grant = |limits: Value| json!({"delegate": {"subject": subject}, "limits": limits});
    for bad in [
        json!({"to": "*", "max_per_tx": "1000", "allow_message_signing": true}),
        json!({"to": "*", "max_per_tx": "1000", "networks": ["public"]}),
        json!({"to": ["02abc"], "max_per_tx": "1000"}),
    ] {
        let (st, e) = call(&app, "POST", &grants, Some(admin), grant(bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    }
    let (st, g) = call(
        &app,
        "POST",
        &grants,
        Some(admin),
        grant(json!({
            "to": "*", "max_per_tx": "200000", "max_per_day": "300000", "networks": ["regtest"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{g}");
    assert_eq!(g["limits"]["networks"], json!(["regtest"]));

    let (st, list) = call(
        &app,
        "GET",
        "/api/v1/agent/wallets",
        Some(&agent),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(list["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["id"] == id.as_str() && w["chain"] == "lightning"));

    // ── Paying ──────────────────────────────────────────────────────────────
    let pay_url = format!("/api/v1/agent/wallets/{id}/transactions");
    let invoice = |net: &str, amt: Option<u64>, desc: &str| {
        bolt11::encode(&node, net, amt, now(), &sha256(&PREIMAGE), desc, None).unwrap()
    };
    let pay = |body: Value| call(&app, "POST", &pay_url, Some(&agent), body);

    let (st, r) = pay(json!({"invoice": invoice("regtest", Some(150_000), "ok")})).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["status"], "paid");
    assert_eq!(r["preimage"], hex_encode(&PREIMAGE));
    assert_eq!(r["proven"], true);
    assert_eq!(r["fees_paid_msat"], "1000");
    assert_eq!(r["cost"], "151000");
    assert_eq!(r["unit"], "msat");

    // A `lightning:` URI in upper case (as QR codes carry it) is the same invoice.
    let (st, r) = pay(json!({"invoice": format!("lightning:{}", invoice("regtest", Some(1000), "ok").to_uppercase())})).await;
    assert_eq!(st, StatusCode::OK, "{r}");

    // Over the per-payment cap; for a network the grant does not cover.
    let (st, r) = pay(json!({"invoice": invoice("regtest", Some(250_000), "ok")})).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{r}");
    let (st, r) = pay(json!({"invoice": invoice("bitcoin", Some(1000), "ok")})).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{r}");

    // Bad requests.
    let amountless = invoice("regtest", None, "ok");
    let (st, r) = pay(json!({"invoice": amountless})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{r}");
    let (st, r) =
        pay(json!({"invoice": invoice("regtest", Some(5000), "ok"), "amount_msat": "6000"})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{r}");
    let expired = bolt11::encode(
        &node,
        "regtest",
        Some(1000),
        now() - 7200,
        &sha256(&PREIMAGE),
        "ok",
        None,
    )
    .unwrap();
    let (st, r) = pay(json!({"invoice": expired})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{r}");
    let (st, r) = pay(json!({"invoice": "lnbcrt1garbage"})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{r}");
    let (st, r) = pay(json!({"chain_id": 1})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{r}");

    // An invoice with no amount, paid the amount the agent names.
    let (st, r) = pay(json!({"invoice": amountless, "amount_msat": 1000})).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["cost"], "2000");

    // The wallet refuses: nothing paid, nothing counted.
    let (st, r) = pay(json!({"invoice": invoice("regtest", Some(100_000), "fail")})).await;
    assert_eq!(st, StatusCode::BAD_GATEWAY, "{r}");
    assert_eq!(r["status"], "failed");
    assert_eq!(r["code"], "INSUFFICIENT_BALANCE");

    // No answer: counted as paid. 151000 + 2000 + 2000 + 100000 = 255000 so far.
    let (st, r) = pay(json!({"invoice": invoice("regtest", Some(100_000), "silent")})).await;
    assert_eq!(st, StatusCode::GATEWAY_TIMEOUT, "{r}");
    assert_eq!(r["status"], "unknown");
    let (st, r) = pay(json!({"invoice": invoice("regtest", Some(50_000), "ok")})).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{r}");
    assert!(r["error"].as_str().unwrap().contains("24-hour"), "{r}");
    let (st, r) = pay(json!({"invoice": invoice("regtest", Some(40_000), "ok")})).await;
    assert_eq!(st, StatusCode::OK, "{r}");

    // Lightning wallets sign nothing.
    let (st, r) = call(
        &app,
        "POST",
        &format!("/api/v1/agent/wallets/{id}/messages"),
        Some(&agent),
        json!({"message": "hi"}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{r}");

    // ── Receiving ───────────────────────────────────────────────────────────
    let (st, r) = call(
        &app,
        "POST",
        &format!("/api/v1/agent/wallets/{id}/invoices"),
        Some(&agent),
        json!({"amount_msat": 21_000, "description": "for the agent"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let made = bolt11::decode(r["invoice"].as_str().unwrap()).unwrap();
    assert_eq!(made.amount_msat, Some(21_000));
    assert_eq!(made.payee_hex(), node_pub);
    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/v1/agent/wallets/{id}/invoices"),
        Some(&hub.token("did:kith:stranger")),
        json!({"amount_msat": 1}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // ── The record ──────────────────────────────────────────────────────────
    let (st, sigs) = call(
        &app,
        "GET",
        &format!("{wallets}/{id}/signatures"),
        Some(admin),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sigs = sigs["signatures"].as_array().unwrap();
    let statuses: Vec<&str> = sigs.iter().map(|s| s["status"].as_str().unwrap()).collect();
    assert_eq!(statuses, ["paid", "unknown", "paid", "paid", "paid"]);
    assert!(sigs
        .iter()
        .all(|s| s["kind"] == "payment" && s["to"] == node_pub.as_str()));
    assert_eq!(sigs[0]["fee"], "1000");
    assert_eq!(sigs[0]["tx_hash"], hex_encode(&sha256(&PREIMAGE)));

    // ── Export: the connection URI, for an owner only ───────────────────────
    let export = format!("{wallets}/{id}/export");
    let confirm = json!({"confirm_address": client.public_hex().to_uppercase()});
    let (st, _) = call(&app, "POST", &export, Some(admin), confirm.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, x) = call(&app, "POST", &export, Some(owner), confirm).await;
    assert_eq!(st, StatusCode::OK, "{x}");
    assert_eq!(x["chain"], "lightning");
    let back = opensourcepasswordmanager::wallet::nwc::Connection::parse(
        x["private_key"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(back.client_pubkey(), client.public_hex());
    assert_eq!(back.relays, vec![relay]);

    // ── Not a seed chain ────────────────────────────────────────────────────
    let (st, e) = call(
        &app,
        "POST",
        "/api/v1/wallet-seeds",
        Some(owner),
        json!({"name": format!("ln-seed-{tag}"), "chains": ["lightning"]}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    // Balances are only for Lightning wallets.
    let (_, evm) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("evm-{tag}")}),
    )
    .await;
    let (st, _) = call(
        &app,
        "GET",
        &format!("{wallets}/{}/balance", evm["id"].as_str().unwrap()),
        Some(admin),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}
