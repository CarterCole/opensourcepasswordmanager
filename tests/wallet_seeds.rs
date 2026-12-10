//! Seed-phrase wallets: importing and generating BIP-39 mnemonics, deriving accounts,
//! delegating a derived account to a Kith agent, and the owner-only mnemonic export.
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
    wallet::evm::{eip191_hash, hex_decode_0x, recover, Address},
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
/// The development mnemonic every Ethereum toolkit ships (Hardhat, Anvil).
const WORDS: &str = "test test test test test test test test test test test junk";
/// The private key of `ACCOUNTS[0]`, as those toolkits print it.
const HARDHAT_KEY_0: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ACCOUNTS: [&str; 3] = [
    "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
];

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
async fn seed_phrase_wallets() {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the wallet seed test");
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

    let tag = Uuid::new_v4().simple().to_string();
    let mut tokens = vec![];
    for (name, role) in [
        ("owner", OWNER_ROLE),
        ("admin", ADMIN_ROLE),
        ("dev", DEV_ROLE),
    ] {
        let email = format!("seed-{name}-{tag}@example.com");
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

    // A seed, and an address, is held once per organization: retire earlier runs'
    // seeds and their accounts.
    sqlx::query("UPDATE wallet_seeds SET archived_at = NOW() WHERE archived_at IS NULL")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE wallets SET archived_at = NOW() WHERE seed_id IS NOT NULL AND archived_at IS NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    let seeds = "/api/v1/wallet-seeds";
    // Its own agent, so the wallet test's agent sees none of these grants.
    let bot_did = format!("did:kith:seed-bot-{tag}");
    let seed_name = format!("dev-seed-{tag}");

    // ── Only administrators manage seeds ────────────────────────────────────
    let (st, _) = call(&app, "POST", seeds, Some(dev), json!({"name": "x"})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "POST", seeds, None, json!({"name": "x"})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // ── Import: bad phrases are refused without being repeated ──────────────
    let bad = WORDS.replace("junk", "test");
    let (st, e) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": format!("bad-{tag}"), "mnemonic": bad}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(e["error"].as_str().unwrap().contains("checksum"), "{e}");
    assert!(!e.to_string().contains("test test"));
    let (st, _) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": format!("bad-{tag}"), "mnemonic": WORDS, "words": 12}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, seed) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": seed_name, "mnemonic": format!("  {}  ", WORDS.to_uppercase()),
               "accounts": 2}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{seed}");
    assert!(
        !seed.to_string().contains("junk"),
        "no mnemonic in the reply"
    );
    assert_eq!(seed["words"], 12);
    assert_eq!(seed["has_passphrase"], false);
    assert_eq!(seed["first_address"], ACCOUNTS[0]);
    let accts = seed["accounts"].as_array().unwrap();
    assert_eq!(accts.len(), 2);
    for (i, a) in accts.iter().enumerate() {
        assert_eq!(a["address"], ACCOUNTS[i]);
        assert_eq!(a["derivation_path"], format!("m/44'/60'/0'/0/{i}"));
        assert_eq!(a["name"], format!("{seed_name} #{i}"));
        assert_eq!(a["seed_id"], seed["id"]);
    }
    let sid = seed["id"].as_str().unwrap().to_string();
    // Sealed at rest.
    let sealed: Vec<u8> =
        sqlx::query_scalar("SELECT mnemonic_sealed FROM wallet_seeds WHERE id = $1::uuid")
            .bind(&sid)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!sealed.windows(4).any(|w| w == b"junk"));
    // Bound to its record: it opens for this seed and organization only, and
    // each derived account's key is bound to its own wallet row.
    let crypto = CryptoEngine::from_env().unwrap();
    let seed_uuid = Uuid::parse_str(&sid).unwrap();
    let open = |org: Uuid, id: Uuid| {
        opensourcepasswordmanager::wallet::open_seed(&crypto, &sealed, None, org, id, ACCOUNTS[0])
            .is_ok()
    };
    assert!(open(org, seed_uuid));
    assert!(!open(org, Uuid::new_v4()));
    assert!(!open(Uuid::new_v4(), seed_uuid));
    for a in accts {
        let wid = Uuid::parse_str(a["id"].as_str().unwrap()).unwrap();
        let key_sealed: Vec<u8> =
            sqlx::query_scalar("SELECT key_sealed FROM wallets WHERE id = $1")
                .bind(wid)
                .fetch_one(&pool)
                .await
                .unwrap();
        let address = a["address"].as_str().unwrap();
        assert!(opensourcepasswordmanager::wallet::open_key(
            &crypto,
            &key_sealed,
            org,
            wid,
            address
        )
        .is_ok());
        assert!(opensourcepasswordmanager::wallet::open_key(
            &crypto,
            &key_sealed,
            org,
            Uuid::new_v4(),
            address
        )
        .is_err());
    }

    // A derived account's key imported as a plain wallet is refused: one key, one
    // live wallet.
    let (st, dup) = call(
        &app,
        "POST",
        "/api/v1/wallets",
        Some(admin),
        json!({"name": format!("dup-{tag}"), "private_key": HARDHAT_KEY_0}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{dup}");
    assert_eq!(
        dup["error"],
        "a live wallet here already holds this address"
    );

    // The same seed twice is refused; with a passphrase it is another wallet.
    let (st, _) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": format!("again-{tag}"), "mnemonic": WORDS}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, with_pw) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": format!("pw-{tag}"), "mnemonic": WORDS, "passphrase": "hunter2"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{with_pw}");
    assert_eq!(with_pw["has_passphrase"], true);
    assert_ne!(with_pw["first_address"], ACCOUNTS[0]);

    // ── Deriving more accounts ──────────────────────────────────────────────
    let accounts_uri = format!("{seeds}/{sid}/accounts");
    let (st, _) = call(&app, "POST", &accounts_uri, Some(dev), json!({})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, next) = call(&app, "POST", &accounts_uri, Some(admin), json!({})).await;
    assert_eq!(st, StatusCode::CREATED, "{next}");
    assert_eq!(next["address"], ACCOUNTS[2]);
    assert_eq!(next["derivation_path"], "m/44'/60'/0'/0/2");
    let (st, _) = call(
        &app,
        "POST",
        &accounts_uri,
        Some(admin),
        json!({"index": 1}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "already derived");
    let (st, _) = call(
        &app,
        "POST",
        &accounts_uri,
        Some(admin),
        json!({"index": 1, "path": "m/0"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        &app,
        "POST",
        &accounts_uri,
        Some(admin),
        json!({"path": "not a path"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, ledger) = call(
        &app,
        "POST",
        &accounts_uri,
        Some(admin),
        json!({"path": "m/44h/60h/1h/0/0", "name": format!("ledger-{tag}")}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ledger}");
    assert_eq!(ledger["derivation_path"], "m/44'/60'/1'/0/0");
    assert_eq!(ledger["name"], format!("ledger-{tag}"));
    // A custom path does not move the next default index.
    let (st, fourth) = call(&app, "POST", &accounts_uri, Some(admin), json!({})).await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(fourth["derivation_path"], "m/44'/60'/0'/0/3");

    let (st, got) = call(
        &app,
        "GET",
        &format!("{seeds}/{sid}"),
        Some(admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got["accounts"].as_array().unwrap().len(), 5);
    let (st, list) = call(&app, "GET", seeds, Some(admin), json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(list["seeds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["id"] == sid.as_str()));
    // Derived accounts are wallets like any other.
    let (st, wallets) = call(&app, "GET", "/api/v1/wallets", Some(admin), json!({})).await;
    assert_eq!(st, StatusCode::OK);
    let w1 = wallets["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["address"] == ACCOUNTS[1] && w["seed_id"] == sid.as_str())
        .unwrap()
        .clone();
    assert_eq!(w1["seed_id"], sid.as_str());
    let w1_id = w1["id"].as_str().unwrap().to_string();

    // ── A grant on a derived account; the agent signs and sees no secret ────
    let (st, g) = call(
        &app,
        "POST",
        &format!("/api/v1/wallets/{w1_id}/grants"),
        Some(admin),
        json!({
            "delegate": {"subject": bot_did, "device": "dev_agent"},
            "limits": {"chain_ids": [8453], "to": "*", "max_per_tx_wei": "1000",
                       "max_per_day_wei": "1000", "allow_message_signing": true},
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{g}");
    let bot = hub.token(|c| c["sub"] = json!(bot_did));
    let (st, mine) = call(&app, "GET", "/api/v1/agent/wallets", Some(&bot), json!({})).await;
    assert_eq!(st, StatusCode::OK);
    let mine_s = mine.to_string();
    assert!(mine_s.contains(ACCOUNTS[1]), "{mine}");
    assert!(!mine_s.contains("junk") && !mine_s.contains("seed_id") && !mine_s.contains("m/44"));
    let (st, sig) = call(
        &app,
        "POST",
        &format!("/api/v1/agent/wallets/{w1_id}/messages"),
        Some(&bot),
        json!({"message": "hello"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sig}");
    let sig = hex_decode_0x(sig["signature"].as_str().unwrap()).unwrap();
    let signer = recover(
        &eip191_hash(b"hello"),
        &sig[..32],
        &sig[32..64],
        sig[64] - 27,
    )
    .unwrap();
    assert_eq!(signer, Address::parse(ACCOUNTS[1]).unwrap());
    // Agent tokens are not admin credentials for seeds either.
    let (st, _) = call(&app, "GET", seeds, Some(&bot), json!({})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // ── Export: owner only, confirmed by the first address, recorded ────────
    let export_uri = format!("{seeds}/{sid}/export");
    let confirm = json!({"confirm_address": ACCOUNTS[0].to_lowercase()});
    let (st, _) = call(&app, "POST", &export_uri, Some(admin), confirm.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "POST", &export_uri, Some(&bot), confirm.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(
        &app,
        "POST",
        &export_uri,
        Some(owner),
        json!({"confirm_address": ACCOUNTS[1]}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, exported) = call(&app, "POST", &export_uri, Some(owner), confirm).await;
    assert_eq!(st, StatusCode::OK, "{exported}");
    assert_eq!(exported["mnemonic"], WORDS);
    assert!(exported.get("passphrase").is_none());
    let (st, exported) = call(
        &app,
        "POST",
        &format!("{seeds}/{}/export", with_pw["id"].as_str().unwrap()),
        Some(owner),
        json!({"confirm_address": with_pw["first_address"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exported["passphrase"], "hunter2");

    // ── Generate: 24 words by default, or as asked ──────────────────────────
    let (st, gen) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": format!("gen-{tag}")}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{gen}");
    assert_eq!(gen["words"], 24);
    assert!(gen.get("mnemonic").is_none());
    let (st, gen_export) = call(
        &app,
        "POST",
        &format!("{seeds}/{}/export", gen["id"].as_str().unwrap()),
        Some(owner),
        json!({"confirm_address": gen["first_address"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let phrase = gen_export["mnemonic"].as_str().unwrap().to_string();
    assert_eq!(phrase.split(' ').count(), 24);
    // Exported words restore the same accounts elsewhere.
    let restored = opensourcepasswordmanager::wallet::hd::Seed::import(&phrase, "").unwrap();
    let p0 = opensourcepasswordmanager::wallet::hd::parse_path("m/44'/60'/0'/0/0").unwrap();
    assert_eq!(
        restored.derive(&p0).unwrap().address().to_string(),
        gen["first_address"].as_str().unwrap()
    );
    let (st, g12) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": format!("gen12-{tag}"), "words": 12, "accounts": 3}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(g12["words"], 12);
    assert_eq!(g12["accounts"].as_array().unwrap().len(), 3);
    let (st, _) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": format!("gen13-{tag}"), "words": 13}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // ── Sealed words are bound to their row ─────────────────────────────────
    // The development seed's sealed words copied over the generated seed's: they
    // would derive another first address, but they do not even open there.
    sqlx::query(
        "UPDATE wallet_seeds SET mnemonic_sealed =
            (SELECT mnemonic_sealed FROM wallet_seeds WHERE id = $1::uuid)
         WHERE id = $2::uuid",
    )
    .bind(&sid)
    .bind(gen["id"].as_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (st, moved) = call(
        &app,
        "POST",
        &format!("{seeds}/{}/export", gen["id"].as_str().unwrap()),
        Some(owner),
        json!({"confirm_address": gen["first_address"]}),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!moved.to_string().contains("junk"));

    // ── Archive: every derived account stops signing; export still works ───
    let (st, _) = call(
        &app,
        "DELETE",
        &format!("{seeds}/{sid}"),
        Some(admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/v1/agent/wallets/{w1_id}/messages"),
        Some(&bot),
        json!({"message": "hello"}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let live: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM wallets WHERE seed_id = $1::uuid AND archived_at IS NULL",
    )
    .bind(&sid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live, 0);
    let (st, _) = call(&app, "POST", &accounts_uri, Some(admin), json!({})).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = call(
        &app,
        "POST",
        &export_uri,
        Some(owner),
        json!({"confirm_address": ACCOUNTS[0]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Once archived, the same seed may be imported again.
    let (st, _) = call(
        &app,
        "POST",
        seeds,
        Some(admin),
        json!({"name": format!("reimport-{tag}"), "mnemonic": WORDS}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // ── Everything was recorded, and no record holds the words ──────────────
    let audits: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, metadata FROM audit_logs WHERE resource_id = $1::uuid ORDER BY id",
    )
    .bind(&sid)
    .fetch_all(&pool)
    .await
    .unwrap();
    let actions: Vec<&str> = audits.iter().map(|(a, _)| a.as_str()).collect();
    for want in [
        "wallet_seed.create",
        "wallet_seed.derive",
        "wallet_seed.export",
        "wallet_seed.archive",
    ] {
        assert!(actions.contains(&want), "{want} not in {actions:?}");
    }
    let all: Vec<Value> = sqlx::query_scalar("SELECT metadata FROM audit_logs")
        .fetch_all(&pool)
        .await
        .unwrap();
    for m in &all {
        let m = m.to_string();
        assert!(!m.contains("junk") && !m.contains("hunter2") && !m.contains(&phrase));
    }
}
