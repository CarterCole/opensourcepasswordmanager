//! Crypto wallets delegated to Kith agents: who may manage them, what an agent may
//! sign, that limits hold under concurrency, and that the key never reaches an agent.
//!
//! Needs a scratch Postgres: set `TEST_DATABASE_URL` (the test skips without it).
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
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
        erc20,
        evm::{hex_encode, Address, Eip1559Tx, EvmKey},
    },
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

const JWT_SECRET: &str = "test-jwt-secret-test-jwt-secret-0123";
const OWNER_ROLE: &str = "00000000-0000-0000-0000-000000000001";
const ADMIN_ROLE: &str = "00000000-0000-0000-0000-000000000002";
const DEV_ROLE: &str = "00000000-0000-0000-0000-000000000003";
const HUB: &str = "https://hub.example";
const AUD: &str = "api://secretd";
/// The EIP-155 example key, so signatures can be checked against a local signer.
const KEY: &str = "4646464646464646464646464646464646464646464646464646464646464646";
const KEY_ADDRESS: &str = "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F";
const ALICE: &str = "0x3535353535353535353535353535353535353535";
const USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SPENDER: &str = "0x1111111111111111111111111111111111111111";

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

/// A stand-in Kith hub: an Ed25519 key that mints access tokens (spec §3.5).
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

    fn token(&self, edit: impl FnOnce(&mut Value)) -> String {
        let now = chrono::Utc::now().timestamp();
        let mut c = json!({
            "iss": HUB, "aud": AUD, "sub": "did:kith:bot", "iat": now, "exp": now + 900,
            "jti": Uuid::new_v4().to_string(), "aal": 1, "amr": ["swk", "agent"],
            "dev": "dev_agent", "inst": "worker-1",
        });
        edit(&mut c);
        let mut h = Header::new(Algorithm::EdDSA);
        h.typ = Some("at+jwt".into());
        h.kid = Some("k1".into());
        jsonwebtoken::encode(&h, &c, &self.enc).unwrap()
    }
}

fn tx_body(value: u64, to: &str) -> Value {
    json!({
        "chain_id": 8453, "nonce": 3, "to": to, "value": value.to_string(),
        "gas_limit": 21000, "max_fee_per_gas": "10", "max_priority_fee_per_gas": "0x1",
    })
}

#[tokio::test]
async fn wallets_are_delegated_to_kith_agents_within_limits() {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the wallet test");
        return;
    };
    std::env::set_var("SECRETD_KEK_ID", Uuid::new_v4().to_string());
    std::env::set_var(
        "SECRETD_KEK",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [3u8; 32]),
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
    // The same server with agent access switched off.
    let app_no_agents = wallet_router(WalletState {
        native: native.clone(),
        agents: None,
    });

    let tag = Uuid::new_v4().simple().to_string();
    let mut tokens = vec![];
    for (name, role) in [
        ("owner", OWNER_ROLE),
        ("admin", ADMIN_ROLE),
        ("dev", DEV_ROLE),
    ] {
        let email = format!("wallet-{name}-{tag}@example.com");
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
        let role_name = match name {
            "dev" => "developer",
            n => n,
        };
        tokens.push(
            sessions
                .issue(id, org, &email, vec![role_name.into()], true, 600)
                .unwrap(),
        );
    }
    let (owner, admin, dev) = (&tokens[0], &tokens[1], &tokens[2]);

    // ── Managing wallets is for administrators ──────────────────────────────
    let (st, _) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(dev),
        json!({"name": "x"}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "POST", "/api/v1/wallets", None, json!({"name": "x"})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // An agent's Kith token is not an administrator's credential.
    let (st, _) = call(
        &app,
        "GET",
        "/api/v1/wallets",
        Some(&hub.token(|_| {})),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, generated) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(admin),
        json!({"name": format!("gen-{tag}")}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{generated}");
    assert!(Address::parse(generated["address"].as_str().unwrap()).is_ok());
    assert!(generated.get("private_key").is_none());

    // One live wallet per address: retire earlier runs' copies of this key.
    sqlx::query(
        "UPDATE wallets SET archived_at = NOW() WHERE address = $1 AND archived_at IS NULL",
    )
    .bind(KEY_ADDRESS)
    .execute(&pool)
    .await
    .unwrap();
    let (st, w) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(admin),
        json!({"name": format!("treasury-{tag}"), "private_key": format!("0x{KEY}")}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{w}");
    // The same key twice is refused while one is live.
    let (st, again) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(admin),
        json!({"name": format!("again-{tag}"), "private_key": format!("0x{KEY}")}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{again}");
    assert_eq!(w["address"], KEY_ADDRESS);
    let wid = w["id"].as_str().unwrap().to_string();
    // Stored sealed, not in the clear.
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT key_sealed FROM wallets WHERE id = $1::uuid")
        .bind(&wid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!hex_encode(&sealed).contains(KEY));
    assert!(!sealed.windows(32).any(|win| hex_encode(win) == KEY));

    let (st, _) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(admin),
        json!({"name": format!("treasury-{tag}")}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, list) = call(&app, "GET", "/api/v1/wallets", Some(admin), json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!list.to_string().contains(KEY));

    // ── Grants ──────────────────────────────────────────────────────────────
    let grant = json!({
        "delegate": {"subject": "did:kith:bot", "instance": "worker-*"},
        "limits": {
            "chain_ids": [8453], "to": [ALICE],
            "max_per_tx_wei": "1000000", "max_per_day_wei": "1500000",
        },
        "note": "trading bot",
    });
    let grants_uri = format!("/api/v1/wallets/{wid}/grants");
    let (st, _) = call(&app, "POST", &grants_uri, Some(dev), grant.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &app_no_agents,
        "POST",
        &grants_uri,
        Some(admin),
        grant.clone(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "no grants without agent access configured"
    );
    // Limits must be explicit.
    let (st, _) = call(
        &app,
        "POST",
        &grants_uri,
        Some(admin),
        json!({"delegate": {"subject": "did:kith:bot"}, "limits": {"chain_ids": [1]}}),
    )
    .await;
    assert!(st.is_client_error());
    let (st, g) = call(&app, "POST", &grants_uri, Some(admin), grant.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{g}");
    assert_eq!(g["issuer"], HUB);
    let gid = g["id"].as_str().unwrap().to_string();

    // ── An agent sees and uses its grant ────────────────────────────────────
    let agent = hub.token(|_| {});
    let (st, mine) = call(
        &app,
        "GET",
        "/api/v1/agent/wallets",
        Some(&agent),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mine = mine["wallets"].as_array().unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0]["address"], KEY_ADDRESS);

    let sign_uri = format!("/api/v1/agent/wallets/{wid}/transactions");
    let (st, signed) = call(
        &app,
        "POST",
        &sign_uri,
        Some(&agent),
        tx_body(500_000, ALICE),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed}");
    // Exactly what the wallet's own key would produce (RFC 6979 is deterministic).
    let expected = EvmKey::from_hex(KEY)
        .unwrap()
        .sign_eip1559(&Eip1559Tx {
            chain_id: 8453,
            nonce: 3,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: 21_000,
            to: Address::parse(ALICE).unwrap(),
            value: 500_000,
            data: vec![],
        })
        .unwrap();
    assert_eq!(
        signed["raw_transaction"],
        format!("0x{}", hex_encode(&expected.raw))
    );
    assert_eq!(signed["hash"], format!("0x{}", hex_encode(&expected.hash)));
    assert_eq!(signed["cost_wei"], "710000"); // 500000 + 21000 * 10
    assert!(!signed.to_string().contains(KEY));

    // Over the per-transaction cap (fees count), and then over the day's.
    let (st, e) = call(
        &app,
        "POST",
        &sign_uri,
        Some(&agent),
        tx_body(900_000, ALICE),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{e}");
    let (st, _) = call(
        &app,
        "POST",
        &sign_uri,
        Some(&agent),
        tx_body(500_000, ALICE),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, e) = call(
        &app,
        "POST",
        &sign_uri,
        Some(&agent),
        tx_body(100_000, ALICE),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{e}");
    assert!(e["error"].as_str().unwrap().contains("24-hour"));
    // Another recipient, another chain, a contract call, a message: refused.
    let (st, _) = call(
        &app,
        "POST",
        &sign_uri,
        Some(&agent),
        tx_body(1, "0x0000000000000000000000000000000000000001"),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let mut other_chain = tx_body(1, ALICE);
    other_chain["chain_id"] = json!(1);
    assert_eq!(
        call(&app, "POST", &sign_uri, Some(&agent), other_chain)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let mut with_data = tx_body(0, ALICE);
    with_data["data"] = json!("0xa9059cbb");
    assert_eq!(
        call(&app, "POST", &sign_uri, Some(&agent), with_data)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let msg_uri = format!("/api/v1/agent/wallets/{wid}/messages");
    let (st, _) = call(
        &app,
        "POST",
        &msg_uri,
        Some(&agent),
        json!({"message": "hi"}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Malformed requests.
    let mut bad = tx_body(1, ALICE);
    bad["extra"] = json!(1);
    assert!(call(&app, "POST", &sign_uri, Some(&agent), bad)
        .await
        .0
        .is_client_error());
    let mut bad = tx_body(1, ALICE);
    bad["to"] = json!("0xzz35353535353535353535353535353535353535");
    assert_eq!(
        call(&app, "POST", &sign_uri, Some(&agent), bad).await.0,
        StatusCode::BAD_REQUEST
    );

    // ── Who is not the delegate ─────────────────────────────────────────────
    let not_found = |t: String| {
        let (app, uri) = (app.clone(), sign_uri.clone());
        async move {
            call(&app, "POST", &uri, Some(&t), tx_body(1, ALICE))
                .await
                .0
        }
    };
    // Another identity, another instance, a person's own login, someone acting for it.
    for t in [
        hub.token(|c| c["sub"] = json!("did:kith:other")),
        hub.token(|c| c["inst"] = json!("other-1")),
        hub.token(|c| {
            c.as_object_mut().unwrap().remove("inst");
        }),
        hub.token(|c| c["amr"] = json!(["hwk"])),
        hub.token(|c| c["act"] = json!({"sub": "did:kith:mallory"})),
    ] {
        assert_eq!(not_found(t).await, StatusCode::NOT_FOUND);
    }
    // Tokens that are not valid at all.
    for t in [
        hub.token(|c| c["aud"] = json!("api://elsewhere")),
        hub.token(|c| c["iss"] = json!("https://evil.example")),
        hub.token(|c| c["exp"] = json!(chrono::Utc::now().timestamp() - 120)),
        Hub::new().token(|_| {}), // signed by another key under the same kid
        admin.to_string(),
    ] {
        assert_eq!(not_found(t).await, StatusCode::UNAUTHORIZED);
    }
    let (st, _) = call(
        &app_no_agents,
        "POST",
        &sign_uri,
        Some(&agent),
        tx_body(1, ALICE),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // ── The day's limit holds when requests race ────────────────────────────
    let (_, race_wallet) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(admin),
        json!({"name": format!("race-{tag}")}),
    )
    .await;
    let race_id = race_wallet["id"].as_str().unwrap().to_string();
    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/v1/wallets/{race_id}/grants"),
        Some(admin),
        json!({
            "delegate": {"subject": "did:kith:racer", "device": "dev_r", "require_agent": false},
            "limits": {"chain_ids": [8453], "to": "*", "max_per_tx_wei": "1000000",
                       "max_per_day_wei": "3000000", "allow_message_signing": true},
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let racer = hub.token(|c| {
        c["sub"] = json!("did:kith:racer");
        c["dev"] = json!("dev_r");
    });
    let race_uri = format!("/api/v1/agent/wallets/{race_id}/transactions");
    // Each costs 790000 + 210000 = 1000000: three fit in the day, not ten.
    let attempts = (0..10).map(|_| {
        let (app, uri, t) = (app.clone(), race_uri.clone(), racer.clone());
        tokio::spawn(async move {
            call(&app, "POST", &uri, Some(&t), tx_body(790_000, ALICE))
                .await
                .0
        })
    });
    let mut ok = 0;
    for a in attempts {
        if a.await.unwrap() == StatusCode::OK {
            ok += 1;
        }
    }
    assert_eq!(ok, 3);
    // Messages are allowed on this grant, and recover to the wallet.
    let (st, m) = call(
        &app,
        "POST",
        &format!("/api/v1/agent/wallets/{race_id}/messages"),
        Some(&racer),
        json!({"message": "sign in to example.com"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m}");
    let sig =
        opensourcepasswordmanager::wallet::evm::hex_decode_0x(m["signature"].as_str().unwrap())
            .unwrap();
    let who = opensourcepasswordmanager::wallet::evm::recover(
        &opensourcepasswordmanager::wallet::evm::eip191_hash(b"sign in to example.com"),
        &sig[..32],
        &sig[32..64],
        sig[64] - 27,
    )
    .unwrap();
    assert_eq!(who.to_string(), race_wallet["address"].as_str().unwrap());

    // ── Token transfers count against per-token caps ────────────────────────
    let (_, token_wallet) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(admin),
        json!({"name": format!("tokens-{tag}")}),
    )
    .await;
    let token_wid = token_wallet["id"].as_str().unwrap().to_string();
    let (st, g) = call(
        &app,
        "POST",
        &format!("/api/v1/wallets/{token_wid}/grants"),
        Some(admin),
        json!({
            "delegate": {"subject": "did:kith:tokenbot"},
            "limits": {
                "chain_ids": [8453], "to": [ALICE], "max_per_tx_wei": "1000000",
                "tokens": [{
                    "chain_id": 8453, "contract": USDC, "symbol": "USDC",
                    "to": [ALICE], "max_per_tx": "100", "max_per_day": "300",
                    "spenders": [SPENDER],
                }],
            },
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{g}");
    assert_eq!(g["limits"]["tokens"][0]["max_per_day"], "300");
    // A token entry on a chain the grant does not cover is refused.
    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/v1/wallets/{token_wid}/grants"),
        Some(admin),
        json!({
            "delegate": {"subject": "did:kith:tokenbot"},
            "limits": {"chain_ids": [8453], "to": "*", "max_per_tx_wei": "1",
                       "tokens": [{"chain_id": 1, "contract": USDC, "to": "*", "max_per_tx": "1"}]},
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let tokenbot = hub.token(|c| c["sub"] = json!("did:kith:tokenbot"));
    let token_uri = format!("/api/v1/agent/wallets/{token_wid}/transactions");
    let usdc = |data: Vec<u8>| {
        json!({
            "chain_id": 8453, "nonce": 0, "to": USDC, "data": format!("0x{}", hex_encode(&data)),
            "gas_limit": 60000, "max_fee_per_gas": "10", "max_priority_fee_per_gas": "1",
        })
    };
    let alice = Address::parse(ALICE).unwrap();
    let spender = Address::parse(SPENDER).unwrap();
    let (st, signed) = call(
        &app,
        "POST",
        &token_uri,
        Some(&tokenbot),
        usdc(erc20::encode_transfer(&alice, 100)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed}");
    assert_eq!(signed["cost_wei"], "600000");
    assert_eq!(signed["token"]["amount"], "100");
    assert_eq!(signed["token"]["function"], "transfer");
    assert_eq!(signed["token"]["to"], ALICE);
    // Over the per-call cap, to someone else, an unlimited approval, a spender not
    // listed, an unknown function: refused.
    for data in [
        erc20::encode_transfer(&alice, 101),
        erc20::encode_transfer(&Address([1; 20]), 1),
        {
            let mut d = erc20::encode_approve(&spender, 0);
            d[36..].fill(0xff);
            d
        },
        erc20::encode_approve(&alice, 1),
        vec![0x40, 0xc1, 0x0f, 0x19],
    ] {
        let (st, e) = call(&app, "POST", &token_uri, Some(&tokenbot), usdc(data)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{e}");
    }
    // An approval counts too: 100 sent + 150 approved leaves 50 for the day.
    let (st, e) = call(
        &app,
        "POST",
        &token_uri,
        Some(&tokenbot),
        usdc(erc20::encode_approve(&spender, 100)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{e}");
    let (st, e) = call(
        &app,
        "POST",
        &token_uri,
        Some(&tokenbot),
        usdc(erc20::encode_approve(&spender, 50)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{e}");

    // Racing: 50 left, ten requests for 20 each. Two fit.
    let attempts = (0..10).map(|_| {
        let (app, uri, t) = (app.clone(), token_uri.clone(), tokenbot.clone());
        let body = usdc(erc20::encode_transfer(&alice, 20));
        tokio::spawn(async move { call(&app, "POST", &uri, Some(&t), body).await.0 })
    });
    let mut ok = 0;
    for a in attempts {
        if a.await.unwrap() == StatusCode::OK {
            ok += 1;
        }
    }
    assert_eq!(ok, 2);
    let (st, e) = call(
        &app,
        "POST",
        &token_uri,
        Some(&tokenbot),
        usdc(erc20::encode_transfer(&alice, 11)),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{e}");
    assert!(e["error"].as_str().unwrap().contains("24-hour"));
    // Revoking an allowance still works with the day's cap used up.
    let (st, e) = call(
        &app,
        "POST",
        &token_uri,
        Some(&tokenbot),
        usdc(erc20::encode_approve(&spender, 0)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{e}");
    let (_, sigs) = call(
        &app,
        "GET",
        &format!("/api/v1/wallets/{token_wid}/signatures"),
        Some(admin),
        json!({}),
    )
    .await;
    let sigs = sigs["signatures"].as_array().unwrap();
    assert_eq!(sigs.len(), 6);
    assert_eq!(sigs[0]["token"]["function"], "approve");
    assert_eq!(sigs[0]["token"]["amount"], "0");
    assert_eq!(sigs[0]["token"]["contract"], USDC);

    // ── Revoking ends it at once ────────────────────────────────────────────
    let (st, sigs) = call(
        &app,
        "GET",
        &format!("/api/v1/wallets/{wid}/signatures"),
        Some(admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sigs["signatures"].as_array().unwrap().len(), 2);
    assert_eq!(sigs["signatures"][0]["agent"]["instance"], "worker-1");
    let (st, _) = call(
        &app,
        "DELETE",
        &format!("{grants_uri}/{gid}"),
        Some(admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&app, "POST", &sign_uri, Some(&agent), tx_body(1, ALICE)).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (_, mine) = call(
        &app,
        "GET",
        "/api/v1/agent/wallets",
        Some(&agent),
        json!({}),
    )
    .await;
    assert!(mine["wallets"].as_array().unwrap().is_empty());

    // ── A sealed key only opens in its own wallet's record ──────────────────
    // Copy the generated wallet's key and address over the race wallet's (archived,
    // as one address has one live wallet): the address check alone would pass, the
    // binding to the wallet id does not.
    let (_, victim) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(admin),
        json!({"name": format!("moved-{tag}")}),
    )
    .await;
    let victim_id = victim["id"].as_str().unwrap().to_string();
    sqlx::query(
        "UPDATE wallets SET (key_sealed, address, archived_at) =
            (SELECT key_sealed, address, NOW() FROM wallets WHERE id = $1::uuid)
         WHERE id = $2::uuid",
    )
    .bind(generated["id"].as_str().unwrap())
    .bind(&victim_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, e) = call(
        &app,
        "POST",
        &format!("/api/v1/wallets/{victim_id}/export"),
        Some(owner),
        json!({"confirm_address": generated["address"]}),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{e}");
    assert!(e.get("private_key").is_none());
    // Like every API here, a 5xx says nothing more.
    assert_eq!(e["error"], "internal error");
    // Moving a wallet to another organization breaks it the same way.
    sqlx::query("INSERT INTO organizations (name, slug) VALUES ('other', $1)")
        .bind(format!("other-{tag}"))
        .execute(&pool)
        .await
        .unwrap();
    let theirs: Uuid = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(format!("other-{tag}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    let key_ok = |org: Uuid, id: &str| {
        let (pool, crypto, id) = (pool.clone(), native.crypto.clone(), id.to_string());
        async move {
            let (sealed, address): (Vec<u8>, String) =
                sqlx::query_as("SELECT key_sealed, address FROM wallets WHERE id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            opensourcepasswordmanager::wallet::open_key(
                &crypto,
                &sealed,
                org,
                Uuid::parse_str(&id).unwrap(),
                &address,
            )
            .is_ok()
        }
    };
    assert!(key_ok(org, &wid).await);
    assert!(!key_ok(theirs, &wid).await);

    // ── Only an owner exports a key, and must name the wallet ───────────────
    let export_uri = format!("/api/v1/wallets/{wid}/export");
    let confirm = json!({"confirm_address": KEY_ADDRESS.to_lowercase()});
    assert_eq!(
        call(&app, "POST", &export_uri, Some(admin), confirm.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (st, _) = call(
        &app,
        "POST",
        &export_uri,
        Some(owner),
        json!({"confirm_address": ALICE}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, exported) = call(&app, "POST", &export_uri, Some(owner), confirm).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exported["private_key"], format!("0x{KEY}"));

    // ── Archiving revokes every grant ───────────────────────────────────────
    let (st, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/wallets/{race_id}"),
        Some(admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&app, "POST", &race_uri, Some(&racer), tx_body(1, ALICE)).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let live: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM wallet_grants WHERE wallet_id = $1::uuid AND revoked_at IS NULL",
    )
    .bind(&race_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live, 0);

    // ── Recorded, never with key material ───────────────────────────────────
    let audits: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, metadata FROM audit_logs WHERE resource_id IN ($1::uuid, $2::uuid) ORDER BY id",
    )
    .bind(&wid)
    .bind(&race_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    let actions: Vec<&str> = audits.iter().map(|(a, _)| a.as_str()).collect();
    for want in [
        "wallet.create",
        "wallet.grant",
        "wallet.sign_transaction",
        "wallet.sign_denied",
        "wallet.sign_message",
        "wallet.revoke",
        "wallet.export",
        "wallet.archive",
    ] {
        assert!(actions.contains(&want), "{want} not in {actions:?}");
    }
    for (_, m) in &audits {
        assert!(!m.to_string().contains(KEY));
    }
}
