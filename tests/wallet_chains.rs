//! Wallets on Bitcoin, Solana, Stellar and the XRP Ledger through the API: create
//! and import them, grant them to a Kith agent with the chain's limits, have the
//! agent's transactions and messages signed (byte for byte what the reference
//! libraries in `fixtures/chains` produce), export keys, and derive seed accounts
//! on every chain.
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
/// The first EVM account of the "abandon … about" mnemonic: the seed's name.
const SEED_FIRST: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";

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

#[tokio::test]
async fn wallets_on_other_chains() {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the wallet chains test");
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

    let tag = Uuid::new_v4().simple().to_string();
    let mut tokens = vec![];
    for (name, role) in [
        ("owner", OWNER_ROLE),
        ("admin", ADMIN_ROLE),
        ("dev", DEV_ROLE),
    ] {
        let email = format!("chains-{name}-{tag}@example.com");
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
    let (owner, admin) = (&tokens[0], &tokens[1]);

    let v: Value = serde_json::from_str(include_str!("fixtures/chains/vectors.json")).unwrap();
    let st_ = |v: &Value| v.as_str().unwrap().to_string();
    let wallets = "/api/v1/wallets";
    let subject = format!("did:kith:chains-{tag}");
    let agent = hub.token(|c| c["sub"] = json!(subject));

    // Earlier runs' copies of the fixed keys and seed would clash (one live wallet
    // per address, one live copy of a seed).
    let mut fixed: Vec<String> = ["bitcoin", "solana", "stellar", "xrpl"]
        .iter()
        .map(|c| st_(&v["keys"][c]["address"]))
        .collect();
    for a in v["seed_accounts"].as_array().unwrap() {
        fixed.push(st_(&a["address"]));
    }
    sqlx::query(
        "UPDATE wallets SET archived_at = NOW() WHERE address = ANY($1) AND archived_at IS NULL",
    )
    .bind(&fixed)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE wallet_seeds SET archived_at = NOW() WHERE first_address = $1 AND archived_at IS NULL")
        .bind(SEED_FIRST)
        .execute(&pool)
        .await
        .unwrap();

    // ── Generated and imported wallets on each chain ────────────────────────
    for (chain, prefix) in [
        ("bitcoin", "bc1q"),
        ("bitcoin-testnet", "tb1q"),
        ("solana", ""),
        ("stellar", "G"),
        ("xrpl", "r"),
    ] {
        let (st, w) = call(
            &app,
            "POST",
            wallets,
            Some(admin),
            json!({"name": format!("gen-{chain}-{tag}"), "chain": chain}),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{w}");
        assert_eq!(w["chain"], chain);
        assert!(w["address"].as_str().unwrap().starts_with(prefix), "{w}");
        assert!(w.get("private_key").is_none());
    }
    let (st, e) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("bad-{tag}"), "chain": "dogecoin"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    // A key in the wrong format is refused without being repeated.
    let wif = st_(&v["keys"]["bitcoin"]["export"]);
    let (st, e) = call(
        &app,
        "POST",
        wallets,
        Some(admin),
        json!({"name": format!("bad-{tag}"), "chain": "stellar", "private_key": wif}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(!e.to_string().contains(&wif), "{e}");

    let mut ids = std::collections::HashMap::new();
    for chain in ["bitcoin", "solana", "stellar", "xrpl"] {
        let (st, w) = call(
            &app,
            "POST",
            wallets,
            Some(admin),
            json!({
                "name": format!("{chain}-{tag}"), "chain": chain,
                "private_key": v["keys"][chain]["export"],
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{w}");
        assert_eq!(w["address"], v["keys"][chain]["address"], "{chain}");
        ids.insert(chain, st_(&w["id"]));
    }

    // ── Grants take the chain's limits ──────────────────────────────────────
    let grant = |limits: Value| json!({"delegate": {"subject": subject}, "limits": limits});
    let gr = |chain: &str| format!("/api/v1/wallets/{}/grants", ids[chain]);
    // EVM-shaped limits on a Bitcoin wallet, a Stellar grant without networks,
    // message signing on the XRP Ledger, a recipient on the wrong network.
    for (chain, limits) in [
        (
            "bitcoin",
            json!({"chain_ids": [1], "to": "*", "max_per_tx_wei": "1"}),
        ),
        ("stellar", json!({"to": "*", "max_per_tx": "1"})),
        (
            "xrpl",
            json!({"to": "*", "max_per_tx": "1", "allow_message_signing": true}),
        ),
        (
            "bitcoin",
            json!({"to": ["tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"], "max_per_tx": "1"}),
        ),
        (
            "solana",
            json!({"to": "*", "max_per_tx": 10, "max_per_day": 5}),
        ),
    ] {
        let (st, e) = call(&app, "POST", &gr(chain), Some(admin), grant(limits)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{chain}: {e}");
    }
    let (st, g) = call(&app, "POST", &gr("bitcoin"), Some(admin), grant(json!({
        // Upper case: stored in canonical (lower case) form.
        "to": ["BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"],
        "max_per_tx": 130000, "max_per_day": "200000", "allow_message_signing": true,
    }))).await;
    assert_eq!(st, StatusCode::CREATED, "{g}");
    assert_eq!(
        g["limits"]["to"][0],
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );
    for (chain, limits) in [
        (
            "solana",
            json!({"to": "*", "max_per_tx": 2000000, "allow_message_signing": true}),
        ),
        (
            "stellar",
            json!({"networks": ["public"], "to": "*", "max_per_tx": "200000000",
                           "allow_message_signing": true}),
        ),
        (
            "xrpl",
            json!({"to": ["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"], "max_per_tx": 30000000}),
        ),
    ] {
        let (st, g) = call(&app, "POST", &gr(chain), Some(admin), grant(limits)).await;
        assert_eq!(st, StatusCode::CREATED, "{chain}: {g}");
    }

    let (st, mine) = call(
        &app,
        "GET",
        "/api/v1/agent/wallets",
        Some(&agent),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut chains: Vec<&str> = mine["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["chain"].as_str().unwrap())
        .collect();
    chains.sort();
    assert_eq!(chains, ["bitcoin", "solana", "stellar", "xrpl"]);

    // ── Agents get signed transactions, within the limits ───────────────────
    let tx_uri = |chain: &str| format!("/api/v1/agent/wallets/{}/transactions", ids[chain]);
    let msg_uri = |chain: &str| format!("/api/v1/agent/wallets/{}/messages", ids[chain]);

    // Bitcoin: a recipient the grant does not list is refused.
    let mut other = v["bitcoin_tx"]["request"].clone();
    other["outputs"][0]["address"] = json!("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
    let (st, e) = call(&app, "POST", &tx_uri("bitcoin"), Some(&agent), other).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{e}");
    // A malformed request is a 400, not a refusal.
    let (st, _) = call(
        &app,
        "POST",
        &tx_uri("bitcoin"),
        Some(&agent),
        json!({"chain_id": 1, "nonce": 0}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, b) = call(
        &app,
        "POST",
        &tx_uri("bitcoin"),
        Some(&agent),
        v["bitcoin_tx"]["request"].clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["raw_transaction"], v["bitcoin_tx"]["raw_transaction"]);
    assert_eq!(b["txid"], v["bitcoin_tx"]["txid"]);
    assert_eq!(b["cost"], "121000");
    assert_eq!(b["unit"], "sat");
    // 121,000 more would pass the 200,000 daily cap.
    let (st, e) = call(
        &app,
        "POST",
        &tx_uri("bitcoin"),
        Some(&agent),
        v["bitcoin_tx"]["request"].clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{e}");
    assert!(e["error"].as_str().unwrap().contains("24-hour"), "{e}");
    let (st, m) = call(
        &app,
        "POST",
        &msg_uri("bitcoin"),
        Some(&agent),
        json!({"message": v["bitcoin_message"]["message"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m}");
    assert_eq!(m["signature"], v["bitcoin_message"]["signature"]);

    // Solana.
    for case in ["solana_tx", "solana_tx_priority"] {
        let (st, b) = call(
            &app,
            "POST",
            &tx_uri("solana"),
            Some(&agent),
            v[case]["request"].clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        assert_eq!(b["transaction"], v[case]["transaction"]);
        assert_eq!(b["signature"], v[case]["signature"]);
    }
    let mut big = v["solana_tx"]["request"].clone();
    big["lamports"] = json!(1_995_001);
    let (st, _) = call(&app, "POST", &tx_uri("solana"), Some(&agent), big).await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "lamports plus the fee pass max_per_tx"
    );
    let (st, m) = call(
        &app,
        "POST",
        &msg_uri("solana"),
        Some(&agent),
        json!({"message": v["solana_message"]["message"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m}");
    assert_eq!(m["signature"], v["solana_message"]["signature"]);
    // Bytes that could be a transaction message are not signed as a message.
    let (st, _) = call(
        &app,
        "POST",
        &msg_uri("solana"),
        Some(&agent),
        json!({"message_hex": "0x01000103"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Stellar: only the networks the grant names.
    let (st, b) = call(
        &app,
        "POST",
        &tx_uri("stellar"),
        Some(&agent),
        v["stellar_tx"]["request"].clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["envelope_xdr"], v["stellar_tx"]["envelope_xdr"]);
    assert_eq!(b["hash"], v["stellar_tx"]["hash"]);
    let (st, e) = call(
        &app,
        "POST",
        &tx_uri("stellar"),
        Some(&agent),
        v["stellar_create"]["request"].clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{e}");
    assert!(e["error"].as_str().unwrap().contains("network"), "{e}");
    let (st, m) = call(
        &app,
        "POST",
        &msg_uri("stellar"),
        Some(&agent),
        json!({"message": v["stellar_message"]["message"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m}");
    assert_eq!(m["signature"], v["stellar_message"]["signature"]);

    // XRP Ledger.
    let (st, b) = call(
        &app,
        "POST",
        &tx_uri("xrpl"),
        Some(&agent),
        v["xrpl_tx"]["request"].clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["tx_blob"], v["xrpl_tx"]["tx_blob"]);
    assert_eq!(b["hash"], v["xrpl_tx"]["hash"]);
    let (st, _) = call(
        &app,
        "POST",
        &msg_uri("xrpl"),
        Some(&agent),
        json!({"message": "hi"}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // What was signed is recorded in the chain's unit.
    let (st, sigs) = call(
        &app,
        "GET",
        &format!("/api/v1/wallets/{}/signatures", ids["xrpl"]),
        Some(admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sigs["signatures"][0]["cost_wei"], "25000012");
    assert_eq!(
        sigs["signatures"][0]["to"],
        "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
    );
    assert_eq!(sigs["signatures"][0]["tx_hash"], v["xrpl_tx"]["hash"]);

    // ── An owner exports a key in the chain's format ────────────────────────
    for chain in ["bitcoin", "solana", "stellar", "xrpl"] {
        let uri = format!("/api/v1/wallets/{}/export", ids[chain]);
        let (st, _) = call(
            &app,
            "POST",
            &uri,
            Some(admin),
            json!({"confirm_address": v["keys"][chain]["address"]}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            &app,
            "POST",
            &uri,
            Some(owner),
            json!({"confirm_address": v["keys"]["xrpl_family_seed"]["address"]}),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, x) = call(
            &app,
            "POST",
            &uri,
            Some(owner),
            json!({"confirm_address": v["keys"][chain]["address"]}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{x}");
        assert_eq!(x["private_key"], v["keys"][chain]["export"], "{chain}");
    }

    // ── A seed derives accounts on every chain ──────────────────────────────
    let (st, seed) = call(
        &app,
        "POST",
        "/api/v1/wallet-seeds",
        Some(admin),
        json!({
            "name": format!("multi-{tag}"), "mnemonic": v["mnemonic"], "accounts": 2,
            "chains": ["evm", "bitcoin", "bitcoin-testnet", "solana", "stellar", "xrpl"],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{seed}");
    assert_eq!(seed["first_address"], SEED_FIRST);
    assert_eq!(seed["chains"].as_array().unwrap().len(), 6);
    let accounts = seed["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 12);
    for want in v["seed_accounts"].as_array().unwrap() {
        if want["path"].as_str().unwrap().ends_with("2")
            || want["path"] == "m/44'/501'/2'/0'"
            || want["path"] == "m/44'/148'/2'"
        {
            continue; // index 2 is derived below
        }
        let got = accounts
            .iter()
            .find(|a| a["chain"] == want["chain"] && a["derivation_path"] == want["path"])
            .unwrap_or_else(|| panic!("no account for {want}"));
        assert_eq!(got["address"], want["address"]);
    }
    let sid = st_(&seed["id"]);
    let derive = format!("/api/v1/wallet-seeds/{sid}/accounts");
    let (st, a) = call(
        &app,
        "POST",
        &derive,
        Some(admin),
        json!({"chain": "solana"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{a}");
    assert_eq!(a["derivation_path"], "m/44'/501'/2'/0'");
    assert_eq!(a["name"], format!("multi-{tag} solana #2"));
    let want = v["seed_accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["path"] == "m/44'/501'/2'/0'")
        .unwrap();
    assert_eq!(a["address"], want["address"]);
    // The same path on another chain is another account; on the same chain, a conflict.
    let (st, _) = call(
        &app,
        "POST",
        &derive,
        Some(admin),
        json!({"chain": "xrpl", "path": "m/84'/0'/0'/0/0"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = call(
        &app,
        "POST",
        &derive,
        Some(admin),
        json!({"chain": "bitcoin", "path": "m/84'/0'/0'/0/0"}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    // ed25519 paths are hardened at every step.
    let (st, _) = call(
        &app,
        "POST",
        &derive,
        Some(admin),
        json!({"chain": "stellar", "path": "m/44'/148'/0'/0"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Extended public keys for watch-only wallets (BIP-84's published zpub).
    let xp = format!("/api/v1/wallet-seeds/{sid}/xpub");
    let (st, _) = call(&app, "POST", &xp, Some(admin), json!({"chain": "bitcoin"})).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "owner only");
    let (st, x) = call(&app, "POST", &xp, Some(owner), json!({"chain": "bitcoin"})).await;
    assert_eq!(st, StatusCode::OK, "{x}");
    assert_eq!(x["path"], "m/84'/0'/0'");
    assert_eq!(x["extended_key"], "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs");
    assert_eq!(x["fingerprint"], "73c5da0a");
    assert!(x["descriptors"][0]
        .as_str()
        .unwrap()
        .starts_with("wpkh([73c5da0a/84h/0h/0h]xpub"));
    let (st, x) = call(
        &app,
        "POST",
        &xp,
        Some(owner),
        json!({"chain": "xrpl", "account": 1}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{x}");
    assert_eq!(x["path"], "m/44'/144'/1'");
    let (st, _) = call(&app, "POST", &xp, Some(owner), json!({"chain": "solana"})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // An EVM account with no chain given keeps its plain name.
    let (st, a) = call(&app, "POST", &derive, Some(admin), json!({})).await;
    assert_eq!(st, StatusCode::CREATED, "{a}");
    assert_eq!(a["name"], format!("multi-{tag} #2"));
    assert_eq!(a["chain"], "evm");
}
