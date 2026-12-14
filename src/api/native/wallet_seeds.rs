//! /api/v1/wallet-seeds — seed-phrase (HD) wallets.
//!
//! A seed is a BIP-39 mnemonic, generated here or imported, with an optional
//! passphrase. Its accounts are derived on any chain secretd supports, along each
//! chain's usual path (BIP-44 `m/44'/60'/0'/0/{index}` for EVM, BIP-84 for
//! Bitcoin, SLIP-10 for Solana and Stellar: see
//! [`Chain::default_path`](crate::wallet::chain::Chain::default_path)), and each
//! becomes an ordinary wallet: it is listed, granted to Kith agents and signed
//! with exactly like a single-key wallet.
//! An agent only ever sees a derived account's address; neither the mnemonic nor
//! any derived key reaches it.
//!
//! All routes are for administrators. Exporting the mnemonic is for an owner only,
//! needs the seed's first address typed back, and is recorded, as a key export is.

#![allow(clippy::result_large_err)]

use axum::{
    extract::{Path, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashMap;
use uuid::Uuid;

use super::audit::{self, Actor, Target};
use super::router::{require_admin, require_auth};
use super::wallets::{
    db_err, err, org_of, wallet_conflict, wallet_json, WalletState, LIVE_ADDRESS_INDEX, WALLET_COLS,
};
use crate::auth::Claims;
use crate::wallet::{
    self,
    chain::Chain,
    hd::{self, Seed},
};

/// Most accounts derived when a seed is created.
const MAX_INITIAL_ACCOUNTS: u32 = 20;
/// Most accounts one seed may have.
const MAX_ACCOUNTS_PER_SEED: i64 = 1000;
/// Longest seed name: its accounts are named `{name} #{index}`.
const MAX_NAME: usize = 100;

pub(super) fn seed_router(state: &WalletState) -> Router<WalletState> {
    Router::new()
        .route("/api/v1/wallet-seeds", get(list_seeds).post(create_seed))
        .route(
            "/api/v1/wallet-seeds/:id",
            get(get_seed).delete(archive_seed),
        )
        .route("/api/v1/wallet-seeds/:id/accounts", post(derive_account))
        .route("/api/v1/wallet-seeds/:id/export", post(export_seed))
        .route("/api/v1/wallet-seeds/:id/xpub", post(account_xpub))
        .layer(middleware::from_fn(require_admin))
        .layer(middleware::from_fn_with_state(
            state.native.clone(),
            require_auth,
        ))
}

const SEED_COLS: &str = "id, name, words, passphrase_sealed IS NOT NULL AS has_passphrase,
     first_address, created_at, archived_at";

fn seed_json(r: &sqlx::postgres::PgRow, accounts: Vec<Value>) -> Value {
    let mut chains: Vec<&str> = vec![];
    for a in &accounts {
        if let Some(c) = a["chain"].as_str() {
            if !chains.contains(&c) {
                chains.push(c);
            }
        }
    }
    let chains: Vec<String> = chains.into_iter().map(str::to_owned).collect();
    json!({
        "id": r.get::<Uuid, _>("id"),
        "name": r.get::<String, _>("name"),
        // The chains it has accounts on.
        "chains": chains,
        "words": r.get::<i16, _>("words"),
        "has_passphrase": r.get::<bool, _>("has_passphrase"),
        "first_address": r.get::<String, _>("first_address"),
        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
        "archived_at": r.get::<Option<DateTime<Utc>>, _>("archived_at"),
        "accounts": accounts,
    })
}

/// The derived wallets of the given seeds, in derivation order.
async fn accounts_of(
    s: &WalletState,
    org: Uuid,
    seeds: &[Uuid],
) -> Result<HashMap<Uuid, Vec<Value>>, Response> {
    let rows = sqlx::query(&format!(
        "SELECT {WALLET_COLS} FROM wallets
         WHERE org_id = $1 AND seed_id = ANY($2) ORDER BY created_at, derivation_path"
    ))
    .bind(org)
    .bind(seeds)
    .fetch_all(&s.native.pool)
    .await
    .map_err(db_err)?;
    let mut out: HashMap<Uuid, Vec<Value>> = HashMap::new();
    for r in &rows {
        if let Some(seed) = r.get::<Option<Uuid>, _>("seed_id") {
            out.entry(seed).or_default().push(wallet_json(r));
        }
    }
    Ok(out)
}

/// Run slow, CPU-bound key work (PBKDF2, derivation) off the async workers.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> Result<anyhow::Result<T>, Response> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "key derivation failed"))
}

// ── Create ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSeed {
    pub name: String,
    /// Import these words. A new mnemonic is generated when absent.
    #[serde(default)]
    pub mnemonic: Option<String>,
    /// Words in a generated mnemonic: 12, 15, 18, 21 or 24 (the default).
    #[serde(default)]
    pub words: Option<usize>,
    /// The optional BIP-39 passphrase (the "25th word").
    #[serde(default)]
    pub passphrase: Option<String>,
    /// How many accounts to derive now on each chain, from index 0 on the chain's
    /// default path. Default 1.
    #[serde(default)]
    pub accounts: Option<u32>,
    /// The chains to derive them on. Default `["evm"]`.
    #[serde(default)]
    pub chains: Option<Vec<String>>,
}

/// An account derived when a seed is created, ready to insert.
struct Account {
    wallet_id: Uuid,
    chain: Chain,
    index: u32,
    path: String,
    address: String,
    sealed: Vec<u8>,
}

/// The name of a seed's account on its chain's default path. EVM accounts keep
/// the plain `{seed} #{index}` they have always had.
fn account_name(seed: &str, chain: Chain, index: u32) -> String {
    match chain {
        Chain::Evm => format!("{seed} #{index}"),
        _ => format!("{seed} {chain} #{index}"),
    }
}

async fn create_seed(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Json(body): Json<CreateSeed>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let name = body.name.trim().to_owned();
    if name.is_empty() || name.len() > MAX_NAME {
        return err(
            StatusCode::BAD_REQUEST,
            format!("name must be 1 to {MAX_NAME} characters"),
        );
    }
    let n = body.accounts.unwrap_or(1);
    if !(1..=MAX_INITIAL_ACCOUNTS).contains(&n) {
        return err(
            StatusCode::BAD_REQUEST,
            format!("accounts must be 1 to {MAX_INITIAL_ACCOUNTS}"),
        );
    }
    if body.mnemonic.is_some() && body.words.is_some() {
        return err(
            StatusCode::BAD_REQUEST,
            "words is for a generated mnemonic; an imported one has its own",
        );
    }
    let chains = match body
        .chains
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|c| Chain::parse(c))
        .collect::<anyhow::Result<Vec<_>>>()
    {
        Ok(c) if c.is_empty() && body.chains.is_some() => {
            return err(
                StatusCode::BAD_REQUEST,
                "chains must name at least one chain",
            )
        }
        Ok(c) if c.is_empty() => vec![Chain::Evm],
        Ok(mut c) => {
            let mut seen = vec![];
            c.retain(|x| {
                let new = !seen.contains(x);
                seen.push(*x);
                new
            });
            c
        }
        Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let imported = body.mnemonic.is_some();
    let mnemonic = body.mnemonic.map(zeroize::Zeroizing::new);
    let passphrase = zeroize::Zeroizing::new(body.passphrase.unwrap_or_default());
    let words = body.words.unwrap_or(hd::DEFAULT_WORDS);

    // Ids are chosen here so each sealed blob can be bound to its row.
    let seed_id = Uuid::new_v4();
    let crypto = s.native.crypto.clone();
    let made = blocking(move || {
        let seed = match &mnemonic {
            Some(m) => Seed::import(m, &passphrase)?,
            None => Seed::generate(words, &passphrase)?,
        };
        let wanted = chains
            .iter()
            .flat_map(|c| (0..n).map(move |i| (*c, i)))
            .map(|(c, i)| Ok((c, i, hd::parse_path_for(c, &c.default_path(i))?)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let keys = seed.derive_keys(
            &wanted
                .iter()
                .map(|(c, _, p)| (*c, p.clone()))
                .collect::<Vec<_>>(),
        )?;
        let (phrase_sealed, pass_sealed) = wallet::seal_seed(&crypto, org, seed_id, &seed)?;
        let accounts = wanted
            .iter()
            .zip(&keys)
            .map(|((c, i, p), k)| {
                let wallet_id = Uuid::new_v4();
                Ok(Account {
                    wallet_id,
                    chain: *c,
                    index: *i,
                    path: p.to_string(),
                    address: k.address(*c)?,
                    sealed: wallet::seal_wallet_key(&crypto, org, wallet_id, *c, k)?,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok((
            seed.word_count(),
            seed.has_passphrase(),
            phrase_sealed,
            pass_sealed,
            accounts,
            wallet::seed_first_address(&seed)?.to_string(),
        ))
    })
    .await;
    let (word_count, has_passphrase, phrase_sealed, pass_sealed, accounts, first_address) =
        match made {
            Ok(Ok(v)) => v,
            // Messages from `hd` never repeat the words or the passphrase.
            Ok(Err(e)) => return err(StatusCode::BAD_REQUEST, e.to_string()),
            Err(r) => return r,
        };

    let mut tx = match s.native.pool.begin().await {
        Ok(t) => t,
        Err(e) => return db_err(e),
    };
    let created_by = Uuid::parse_str(&claims.sub).ok();
    let row = sqlx::query(&format!(
        "INSERT INTO wallet_seeds (id, org_id, name, words, mnemonic_sealed, passphrase_sealed,
                                   kek_id, first_address, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING {SEED_COLS}"
    ))
    .bind(seed_id)
    .bind(org)
    .bind(&name)
    .bind(word_count as i16)
    .bind(&phrase_sealed)
    .bind(&pass_sealed)
    .bind(s.native.crypto.kek_id())
    .bind(&first_address)
    .bind(created_by)
    .fetch_one(&mut *tx)
    .await;
    let row = match row {
        Ok(r) => r,
        Err(sqlx::Error::Database(d)) if d.is_unique_violation() => {
            return err(
                StatusCode::CONFLICT,
                if d.constraint() == Some("idx_wallet_seeds_live_first_address") {
                    "this seed (with this passphrase) is already held here"
                } else {
                    "a seed with that name exists"
                },
            )
        }
        Err(e) => return db_err(e),
    };
    let mut wallets = vec![];
    for a in &accounts {
        let wname = account_name(&name, a.chain, a.index);
        let w = sqlx::query(&format!(
            "INSERT INTO wallets (id, org_id, name, chain, address, key_sealed, kek_id,
                                  created_by, seed_id, derivation_path)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             RETURNING {WALLET_COLS}"
        ))
        .bind(a.wallet_id)
        .bind(org)
        .bind(&wname)
        .bind(a.chain.as_str())
        .bind(&a.address)
        .bind(&a.sealed)
        .bind(s.native.crypto.kek_id())
        .bind(created_by)
        .bind(seed_id)
        .bind(&a.path)
        .fetch_one(&mut *tx)
        .await;
        match w {
            Ok(w) => wallets.push(wallet_json(&w)),
            Err(sqlx::Error::Database(d)) if d.is_unique_violation() => {
                return if d.constraint() == Some(LIVE_ADDRESS_INDEX) {
                    wallet_conflict(&*d, &wname)
                } else {
                    err(
                        StatusCode::CONFLICT,
                        format!("a wallet named {wname:?} exists: choose another seed name"),
                    )
                }
            }
            Err(e) => return db_err(e),
        }
    }
    if let Err(e) = tx.commit().await {
        return db_err(e);
    }
    audit::record(
        &s.native.pool,
        Some(org),
        Actor::of(&claims),
        "wallet_seed.create",
        Target {
            kind: "wallet_seed",
            id: Some(seed_id),
            name: Some(&name),
        },
        json!({
            "imported": imported,
            "words": word_count,
            "has_passphrase": has_passphrase,
            "first_address": first_address,
            "accounts": accounts.iter()
                .map(|a| json!({"chain": a.chain.as_str(), "path": a.path, "address": a.address}))
                .collect::<Vec<_>>(),
        }),
    )
    .await;
    // The mnemonic is not returned, even when generated: an owner exports it.
    (StatusCode::CREATED, Json(seed_json(&row, wallets))).into_response()
}

// ── Read ─────────────────────────────────────────────────────────────────────

async fn list_seeds(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match sqlx::query(&format!(
        "SELECT {SEED_COLS} FROM wallet_seeds WHERE org_id = $1 ORDER BY created_at"
    ))
    .bind(org)
    .fetch_all(&s.native.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err(e),
    };
    let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
    let mut accounts = match accounts_of(&s, org, &ids).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let seeds: Vec<Value> = rows
        .iter()
        .map(|r| seed_json(r, accounts.remove(&r.get("id")).unwrap_or_default()))
        .collect();
    Json(json!({ "seeds": seeds })).into_response()
}

/// The seed, if it is in the caller's organization, with its sealed material.
async fn find_seed<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
    org: Uuid,
    id: Uuid,
    lock: bool,
) -> Result<sqlx::postgres::PgRow, Response> {
    sqlx::query(&format!(
        "SELECT {SEED_COLS}, mnemonic_sealed, passphrase_sealed FROM wallet_seeds
         WHERE id = $1 AND org_id = $2{}",
        if lock { " FOR UPDATE" } else { "" }
    ))
    .bind(id)
    .bind(org)
    .fetch_optional(db)
    .await
    .map_err(db_err)?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "seed not found"))
}

async fn get_seed(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path(id): Path<Uuid>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let row = match find_seed(&s.native.pool, org, id, false).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    match accounts_of(&s, org, &[id]).await {
        Ok(mut a) => Json(seed_json(&row, a.remove(&id).unwrap_or_default())).into_response(),
        Err(r) => r,
    }
}

/// Unseal a seed row, checking it against its first address.
fn open_row(s: &WalletState, org: Uuid, row: &sqlx::postgres::PgRow) -> Result<Seed, Response> {
    let id: Uuid = row.get("id");
    wallet::open_seed(
        &s.native.crypto,
        &row.get::<Vec<u8>, _>("mnemonic_sealed"),
        row.get::<Option<Vec<u8>>, _>("passphrase_sealed")
            .as_deref(),
        org,
        id,
        &row.get::<String, _>("first_address"),
    )
    .map_err(|e| {
        tracing::error!("wallet seed {id}: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "cannot open this seed")
    })
}

// ── Derive another account ───────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeriveAccount {
    /// The chain: `evm` (the default), `bitcoin`, `bitcoin-testnet`, `solana`,
    /// `stellar` or `xrpl`.
    #[serde(default)]
    pub chain: Option<String>,
    /// Account index on the chain's default path (for EVM, the BIP-44 path
    /// `m/44'/60'/0'/0/{index}`). Default: one past the highest index already
    /// derived on that path.
    #[serde(default)]
    pub index: Option<u32>,
    /// Or any BIP-32 path, such as Ledger Live's `m/44'/60'/{n}'/0/0` (SLIP-10,
    /// all steps hardened, for Solana and Stellar).
    #[serde(default)]
    pub path: Option<String>,
    /// The wallet's name. Default `{seed name} #{index}` for EVM and
    /// `{seed name} {chain} #{index}` otherwise (or `… {path}` for a custom path).
    #[serde(default)]
    pub name: Option<String>,
}

async fn derive_account(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path(id): Path<Uuid>,
    Json(body): Json<DeriveAccount>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let chain = match Chain::parse(body.chain.as_deref().unwrap_or(wallet::CHAIN_EVM)) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if body.index.is_some() && body.path.is_some() {
        return err(StatusCode::BAD_REQUEST, "give index or path, not both");
    }
    if body.index.is_some_and(|i| i > hd::MAX_INDEX) {
        return err(StatusCode::BAD_REQUEST, "index must be below 2^31");
    }
    let custom = match body.path.as_deref().map(|p| hd::parse_path_for(chain, p)) {
        Some(Ok(p)) => Some(p),
        Some(Err(e)) => return err(StatusCode::BAD_REQUEST, e.to_string()),
        None => None,
    };
    if let Some(n) = &body.name {
        if n.trim().is_empty() || n.trim().len() > 128 {
            return err(StatusCode::BAD_REQUEST, "name must be 1 to 128 characters");
        }
    }

    // Hold the seed row so two requests cannot both pick the same next index.
    let mut tx = match s.native.pool.begin().await {
        Ok(t) => t,
        Err(e) => return db_err(e),
    };
    let row = match find_seed(&mut *tx, org, id, true).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if row.get::<Option<DateTime<Utc>>, _>("archived_at").is_some() {
        return err(StatusCode::CONFLICT, "seed is archived");
    }
    let all: Vec<(String, String)> =
        match sqlx::query_as("SELECT chain, derivation_path FROM wallets WHERE seed_id = $1")
            .bind(id)
            .fetch_all(&mut *tx)
            .await
        {
            Ok(p) => p,
            Err(e) => return db_err(e),
        };
    let paths: Vec<&String> = all
        .iter()
        .filter(|(c, _)| c == chain.as_str())
        .map(|(_, p)| p)
        .collect();
    if all.len() as i64 >= MAX_ACCOUNTS_PER_SEED {
        return err(StatusCode::CONFLICT, "this seed has too many accounts");
    }
    let path = match custom {
        Some(p) => p,
        None => {
            let index = match body.index {
                Some(i) => i,
                None => match paths.iter().filter_map(|p| chain.default_index(p)).max() {
                    None => 0,
                    Some(i) if i >= hd::MAX_INDEX => {
                        return err(StatusCode::CONFLICT, "no account index is left")
                    }
                    Some(i) => i + 1,
                },
            };
            match hd::parse_path_for(chain, &chain.default_path(index)) {
                Ok(p) => p,
                Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
    };
    let path_str = path.to_string();
    if paths.contains(&&path_str) {
        return err(
            StatusCode::CONFLICT,
            format!("account {path_str} is already derived"),
        );
    }
    let seed_name: String = row.get("name");
    let wname = match &body.name {
        Some(n) => n.trim().to_owned(),
        None => match chain.default_index(&path_str) {
            Some(i) => account_name(&seed_name, chain, i),
            None if chain == Chain::Evm => format!("{seed_name} {path_str}"),
            None => format!("{seed_name} {chain} {path_str}"),
        },
    };

    let seed = match open_row(&s, org, &row) {
        Ok(seed) => seed,
        Err(r) => return r,
    };
    let wallet_id = Uuid::new_v4();
    let crypto = s.native.crypto.clone();
    let derived = blocking(move || {
        let key = seed
            .derive_keys(&[(chain, path)])?
            .pop()
            .ok_or_else(|| anyhow::anyhow!("key derivation failed"))?;
        Ok((
            key.address(chain)?,
            wallet::seal_wallet_key(&crypto, org, wallet_id, chain, &key)?,
        ))
    })
    .await;
    let (address, sealed) = match derived {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(r) => return r,
    };

    let w = sqlx::query(&format!(
        "INSERT INTO wallets (id, org_id, name, chain, address, key_sealed, kek_id,
                              created_by, seed_id, derivation_path)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING {WALLET_COLS}"
    ))
    .bind(wallet_id)
    .bind(org)
    .bind(&wname)
    .bind(chain.as_str())
    .bind(&address)
    .bind(&sealed)
    .bind(s.native.crypto.kek_id())
    .bind(Uuid::parse_str(&claims.sub).ok())
    .bind(id)
    .bind(&path_str)
    .fetch_one(&mut *tx)
    .await;
    let w = match w {
        Ok(w) => w,
        Err(sqlx::Error::Database(d)) if d.is_unique_violation() => {
            return wallet_conflict(&*d, &wname)
        }
        Err(e) => return db_err(e),
    };
    if let Err(e) = tx.commit().await {
        return db_err(e);
    }
    audit::record(
        &s.native.pool,
        Some(org),
        Actor::of(&claims),
        "wallet_seed.derive",
        Target {
            kind: "wallet_seed",
            id: Some(id),
            name: Some(&seed_name),
        },
        json!({ "wallet_id": w.get::<Uuid, _>("id"), "chain": chain.as_str(), "path": path_str,
                "address": address }),
    )
    .await;
    (StatusCode::CREATED, Json(wallet_json(&w))).into_response()
}

// ── Extended public keys ─────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XpubRequest {
    /// `evm`, `bitcoin`, `bitcoin-testnet` or `xrpl`: the BIP-32 chains.
    pub chain: String,
    /// The account (the hardened third step of the path). Default 0.
    #[serde(default)]
    pub account: Option<u32>,
}

/// An account's extended public key, for a watch-only wallet (Sparrow, Electrum,
/// Bitcoin Core, BTCPay). It reveals every address of the account but cannot
/// spend. Solana and Stellar keys are ed25519 (SLIP-10), which has none.
///
/// Owner only, like exporting a key: an xpub together with any one exported
/// account key below it (`…/0/i`, a non-hardened child) gives the account's
/// private key, and with it every account key under it.
async fn account_xpub(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path(id): Path<Uuid>,
    Json(body): Json<XpubRequest>,
) -> Response {
    if !super::users::is_owner(&claims) {
        return err(
            StatusCode::FORBIDDEN,
            "only an owner can export an extended public key",
        );
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let chain = match Chain::parse(&body.chain) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let account = body.account.unwrap_or(0);
    if hd::account_path(chain, account).is_none() {
        return err(
            StatusCode::BAD_REQUEST,
            format!("{chain} keys are ed25519 (SLIP-10), which has no extended public keys"),
        );
    }
    let row = match find_seed(&s.native.pool, org, id, false).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let seed = match open_row(&s, org, &row) {
        Ok(seed) => seed,
        Err(r) => return r,
    };
    let made = blocking(move || seed.account_xpub(chain, account)).await;
    let x = match made {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => return err(StatusCode::BAD_REQUEST, e.to_string()),
        Err(r) => return r,
    };
    let fingerprint = wallet::evm::hex_encode(&x.fingerprint);
    let mut out = json!({
        "chain": chain.as_str(),
        "path": x.path,
        "extended_key": x.extended_key,
        "xpub": x.xpub,
        "fingerprint": fingerprint,
    });
    if matches!(chain, Chain::Bitcoin | Chain::BitcoinTestnet) {
        // Output descriptors (receive, change) for Bitcoin Core, Sparrow, BDK.
        let origin = x.path.trim_start_matches("m/").replace('\'', "h");
        out["descriptors"] = json!([
            format!("wpkh([{fingerprint}/{origin}]{}/0/*)", x.xpub),
            format!("wpkh([{fingerprint}/{origin}]{}/1/*)", x.xpub),
        ]);
    }
    let name: String = row.get("name");
    audit::record(
        &s.native.pool,
        Some(org),
        Actor::of(&claims),
        "wallet_seed.xpub",
        Target {
            kind: "wallet_seed",
            id: Some(id),
            name: Some(&name),
        },
        json!({ "chain": chain.as_str(), "path": out["path"] }),
    )
    .await;
    Json(out).into_response()
}

// ── Export ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportSeed {
    /// The seed's first address (account `m/44'/60'/0'/0/0`), typed back.
    pub confirm_address: String,
}

/// The mnemonic and passphrase, for an owner only. Recorded.
async fn export_seed(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path(id): Path<Uuid>,
    Json(body): Json<ExportSeed>,
) -> Response {
    if !super::users::is_owner(&claims) {
        return err(
            StatusCode::FORBIDDEN,
            "only an owner can export a seed phrase",
        );
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let row = match find_seed(&s.native.pool, org, id, false).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let first: String = row.get("first_address");
    let same = wallet::evm::Address::parse(&body.confirm_address)
        .ok()
        .zip(wallet::evm::Address::parse(&first).ok())
        .is_some_and(|(a, b)| a == b);
    if !same {
        return err(
            StatusCode::BAD_REQUEST,
            "confirm_address must be this seed's first address",
        );
    }
    let seed = match open_row(&s, org, &row) {
        Ok(seed) => seed,
        Err(r) => return r,
    };
    let name: String = row.get("name");
    audit::record(
        &s.native.pool,
        Some(org),
        Actor::of(&claims),
        "wallet_seed.export",
        Target {
            kind: "wallet_seed",
            id: Some(id),
            name: Some(&name),
        },
        json!({ "first_address": first }),
    )
    .await;
    let phrase = seed.phrase();
    let mut out = json!({
        "first_address": first,
        "words": seed.word_count(),
        "mnemonic": phrase.as_str(),
    });
    if seed.has_passphrase() {
        out["passphrase"] = Value::String(seed.passphrase().to_owned());
    }
    ([(axum::http::header::CACHE_CONTROL, "no-store")], Json(out)).into_response()
}

// ── Archive ──────────────────────────────────────────────────────────────────

/// Archive the seed and every account derived from it, revoking their grants. The
/// mnemonic is kept, so an owner can still export it.
async fn archive_seed(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    Path(id): Path<Uuid>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mut tx = match s.native.pool.begin().await {
        Ok(t) => t,
        Err(e) => return db_err(e),
    };
    let name: String = match sqlx::query_scalar(
        "UPDATE wallet_seeds SET archived_at = NOW()
         WHERE id = $1 AND org_id = $2 AND archived_at IS NULL RETURNING name",
    )
    .bind(id)
    .bind(org)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(n)) => n,
        Ok(None) => return err(StatusCode::NOT_FOUND, "seed not found or already archived"),
        Err(e) => return db_err(e),
    };
    let revoked = sqlx::query(
        "UPDATE wallet_grants SET revoked_at = NOW()
         WHERE revoked_at IS NULL AND wallet_id IN (SELECT id FROM wallets WHERE seed_id = $1)",
    )
    .bind(id)
    .execute(&mut *tx)
    .await;
    if let Err(e) = revoked {
        return db_err(e);
    }
    let archived = sqlx::query(
        "UPDATE wallets SET archived_at = NOW() WHERE seed_id = $1 AND archived_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await;
    let n = match archived {
        Ok(r) => r.rows_affected(),
        Err(e) => return db_err(e),
    };
    if let Err(e) = tx.commit().await {
        return db_err(e);
    }
    audit::record(
        &s.native.pool,
        Some(org),
        Actor::of(&claims),
        "wallet_seed.archive",
        Target {
            kind: "wallet_seed",
            id: Some(id),
            name: Some(&name),
        },
        json!({ "wallets_archived": n }),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use crate::wallet::chain::Chain;

    fn default_index(p: &str) -> Option<u32> {
        Chain::Evm.default_index(p)
    }

    #[test]
    fn default_path_indices() {
        assert_eq!(default_index("m/44'/60'/0'/0/0"), Some(0));
        assert_eq!(default_index("m/44'/60'/0'/0/17"), Some(17));
        assert_eq!(default_index("m/44'/60'/1'/0/0"), None);
        assert_eq!(default_index("m/44'/60'/0'/0/1/2"), None);
    }
}
