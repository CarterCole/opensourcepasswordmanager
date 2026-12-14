//! /api/v1/wallets — crypto wallets, and grants that let Kith agents sign with them.
//!
//! Two kinds of caller:
//! - **Administrators** (`owner`/`admin`, the usual secretd credentials) create and
//!   archive wallets, and grant or revoke a Kith identity's use of one. Only an
//!   owner can export a wallet's private key.
//! - **Agents** call `/api/v1/agent/wallets/…` with a Kith access token for this
//!   server's audience (`SECRETD_KITH_AGENT_AUDIENCE`). They can list the wallets
//!   granted to them and ask for a transaction or message to be signed. They never
//!   receive the key: secretd checks the grant's limits, signs, and returns only
//!   the signature or signed transaction. Broadcasting it is up to the agent.
//!
//! A wallet is on one chain (see [`Chain`]): EVM, Bitcoin, Solana, Stellar or the
//! XRP Ledger. Its grants' limits, and what an agent sends to have signed, take
//! that chain's shape: EIP-1559 fields and wei for EVM, the chain's own fields and
//! smallest unit for the others.
//!
//! A Lightning wallet is different: it holds a Nostr Wallet Connect connection to
//! a Lightning wallet the owner runs, and an agent asks secretd to *pay* an
//! invoice (secretd checks the grant and sends the request), since a Lightning
//! payment cannot be signed offline and broadcast later.

// Handlers return a ready `Response` as the error of their small helpers.
#![allow(clippy::result_large_err)]

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;

use super::audit::{self, Actor, Target};
use super::router::{require_auth, NativeState};
use crate::auth::kith::{AgentPrincipal, KithAgentVerifier};
use crate::auth::{Claims, KeyScope};
use crate::wallet::{
    self, bolt11,
    chain::{Chain, WalletKey},
    evm::{hex_decode_0x, hex_encode, Address, Eip1559Tx},
    native::{self, NativeTx},
    nwc,
    policy::{parse_amount, Checked, Delegate, GrantLimits, NativeSpend},
};

/// Largest `data` a delegate may have signed (a contract call's calldata).
const MAX_DATA_BYTES: usize = 128 * 1024;
/// Largest message a delegate may have signed.
const MAX_MESSAGE_BYTES: usize = 16 * 1024;
/// How many live grants one wallet may have.
const MAX_GRANTS_PER_WALLET: i64 = 100;

#[derive(Clone)]
pub struct WalletState {
    pub native: NativeState,
    /// Verifies agents' Kith access tokens. `None`: agent access is not configured,
    /// so no grant can be made or used.
    pub agents: Option<Arc<KithAgentVerifier>>,
}

pub fn wallet_router(state: WalletState) -> Router {
    let admin = Router::new()
        .route("/api/v1/wallets", get(list_wallets).post(create_wallet))
        .route(
            "/api/v1/wallets/:id",
            get(get_wallet).delete(archive_wallet),
        )
        .route("/api/v1/wallets/:id/export", post(export_key))
        .route(
            "/api/v1/wallets/:id/grants",
            get(list_grants).post(create_grant),
        )
        .route("/api/v1/wallets/:id/grants/:grant_id", delete(revoke_grant))
        .route("/api/v1/wallets/:id/signatures", get(list_signatures))
        .route("/api/v1/wallets/:id/balance", get(lightning_balance))
        .layer(middleware::from_fn(require_wallet_admin))
        .layer(middleware::from_fn_with_state(
            state.native.clone(),
            require_auth,
        ));

    let agent = Router::new()
        .route("/api/v1/agent/wallets", get(agent_list_wallets))
        .route(
            "/api/v1/agent/wallets/:id/transactions",
            post(agent_sign_transaction),
        )
        .route(
            "/api/v1/agent/wallets/:id/messages",
            post(agent_sign_message),
        )
        .route(
            "/api/v1/agent/wallets/:id/invoices",
            post(agent_make_invoice),
        );

    let seeds = super::wallet_seeds::seed_router(&state);
    admin.merge(agent).merge(seeds).with_state(state)
}

/// Middleware (runs after `require_auth`): an administrator, or an API key scoped
/// to at least one wallet. Each handler then checks the wallet it touches against
/// the key's scopes. Keys, users and seed phrases stay behind
/// `router::require_admin`, which refuses every scoped key.
async fn require_wallet_admin(req: axum::extract::Request, next: middleware::Next) -> Response {
    let wallets_in_scope = req
        .extensions()
        .get::<KeyScope>()
        .is_some_and(KeyScope::may_manage_wallets);
    if !wallets_in_scope {
        return super::router::scoped_key_refused();
    }
    // Either way, the role must be admin-tier.
    let is_admin = req
        .extensions()
        .get::<Claims>()
        .is_some_and(|c| crate::auth::rbac::RbacService::is_admin(&c.roles));
    if !is_admin {
        return err(
            StatusCode::FORBIDDEN,
            "insufficient privileges: admin role required",
        );
    }
    next.run(req).await
}

/// A `{"error": ...}` response. A 5xx says only "internal error", like every other
/// API here: the detail goes to the log (see [`crate::api::client_message`]).
pub(super) fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    let msg = msg.into();
    let msg = crate::api::client_message(status, &msg);
    (status, Json(json!({ "error": msg }))).into_response()
}

/// The unique index that keeps one live wallet per address in an organization.
pub(super) const LIVE_ADDRESS_INDEX: &str = "idx_wallets_live_address";

/// The conflict message for a unique violation on `wallets`.
pub(super) fn wallet_conflict(d: &dyn sqlx::error::DatabaseError, name: &str) -> Response {
    if d.constraint() == Some(LIVE_ADDRESS_INDEX) {
        err(
            StatusCode::CONFLICT,
            "a live wallet here already holds this address",
        )
    } else {
        err(
            StatusCode::CONFLICT,
            format!("a wallet named {name:?} exists"),
        )
    }
}

pub(super) fn db_err(e: impl std::fmt::Display) -> Response {
    tracing::error!("wallets: database error: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "database error")
}

/// Refusal for a scoped API key asking about a wallet it does not name.
fn wallet_out_of_scope() -> Response {
    err(
        StatusCode::FORBIDDEN,
        "insufficient privileges: this API key's scopes do not include that wallet",
    )
}

pub(super) fn org_of(claims: &Claims) -> Result<Uuid, Response> {
    Uuid::parse_str(&claims.org).map_err(|_| err(StatusCode::FORBIDDEN, "no organization"))
}

pub(super) fn wallet_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": r.get::<Uuid, _>("id"),
        "name": r.get::<String, _>("name"),
        "chain": r.get::<String, _>("chain"),
        "address": r.get::<String, _>("address"),
        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
        "archived_at": r.get::<Option<DateTime<Utc>>, _>("archived_at"),
        // Set for an account derived from a seed phrase (see `wallet_seeds`).
        "seed_id": r.get::<Option<Uuid>, _>("seed_id"),
        "derivation_path": r.get::<Option<String>, _>("derivation_path"),
    })
}

/// The chain of a wallet row.
pub(super) fn chain_of(r: &sqlx::postgres::PgRow) -> Result<Chain, Response> {
    let c: String = r.get("chain");
    Chain::parse(&c).map_err(|_| {
        tracing::error!("wallet with unknown chain {c:?}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "unknown chain")
    })
}

pub(super) const WALLET_COLS: &str =
    "id, name, chain, address, created_at, archived_at, seed_id, derivation_path";

// ── Administration ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateWallet {
    pub name: String,
    /// `evm` (the default), `bitcoin`, `bitcoin-testnet`, `solana`, `stellar`,
    /// `xrpl` or `lightning`.
    #[serde(default)]
    pub chain: Option<String>,
    /// For `lightning`, and required there: the Nostr Wallet Connect URI
    /// (`nostr+walletconnect://…`) the Lightning wallet gave for this connection.
    #[serde(default)]
    pub nwc_uri: Option<String>,
    /// Import this key, in the chain's usual export format (see
    /// [`WalletKey::import`]). A new key is generated when absent.
    #[serde(default)]
    pub private_key: Option<String>,
}

async fn create_wallet(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Json(body): Json<CreateWallet>,
) -> Response {
    // A scoped key manages only the wallets it names, so it cannot add one.
    if scope.is_restricted() {
        return super::router::scoped_key_refused();
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 {
        return err(StatusCode::BAD_REQUEST, "name must be 1 to 128 characters");
    }
    let chain = match Chain::parse(body.chain.as_deref().unwrap_or(wallet::CHAIN_EVM)) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    // The id is chosen here so the sealed key can be bound to it.
    let wallet_id = Uuid::new_v4();
    let imported = body.private_key.is_some() || body.nwc_uri.is_some();
    let sealed = if chain == Chain::Lightning {
        seal_connection(&s, org, wallet_id, &body)
    } else if body.nwc_uri.is_some() {
        Err(err(
            StatusCode::BAD_REQUEST,
            "nwc_uri is only for Lightning wallets",
        ))
    } else {
        seal_new_key(&s, org, wallet_id, chain, body.private_key.as_deref())
    };
    let (sealed, address) = match sealed {
        Ok(v) => v,
        Err(r) => return r,
    };

    let row = sqlx::query(&format!(
        "INSERT INTO wallets (id, org_id, name, chain, address, key_sealed, kek_id, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING {WALLET_COLS}"
    ))
    .bind(wallet_id)
    .bind(org)
    .bind(name)
    .bind(chain.as_str())
    .bind(&address)
    .bind(&sealed)
    .bind(s.native.crypto.kek_id())
    .bind(Uuid::parse_str(&claims.sub).ok())
    .fetch_one(&s.native.pool)
    .await;
    match row {
        Ok(r) => {
            let id: Uuid = r.get("id");
            audit::record(
                &s.native.pool,
                Some(org),
                Actor::of(&claims),
                "wallet.create",
                Target {
                    kind: "wallet",
                    id: Some(id),
                    name: Some(name),
                },
                json!({ "chain": chain.as_str(), "address": address, "imported": imported }),
            )
            .await;
            (StatusCode::CREATED, Json(wallet_json(&r))).into_response()
        }
        Err(sqlx::Error::Database(d)) if d.is_unique_violation() => wallet_conflict(&*d, name),
        Err(e) => db_err(e),
    }
}

/// Generate or import a key for a new wallet, and seal it: `(sealed, address)`.
fn seal_new_key(
    s: &WalletState,
    org: Uuid,
    wallet_id: Uuid,
    chain: Chain,
    private_key: Option<&str>,
) -> Result<(Vec<u8>, String), Response> {
    let key = match private_key {
        // Import errors never repeat the key.
        Some(k) => {
            WalletKey::import(chain, k).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?
        }
        None => WalletKey::generate(chain.curve()),
    };
    let address = key
        .address(chain)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let sealed = wallet::seal_wallet_key(&s.native.crypto, org, wallet_id, chain, &key)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((sealed, address))
}

/// Seal a new Lightning wallet's connection: `(sealed, address)`, the address
/// being the connection's client public key.
fn seal_connection(
    s: &WalletState,
    org: Uuid,
    wallet_id: Uuid,
    body: &CreateWallet,
) -> Result<(Vec<u8>, String), Response> {
    if body.private_key.is_some() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "a Lightning wallet takes nwc_uri, not private_key",
        ));
    }
    let uri = body.nwc_uri.as_deref().ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "a Lightning wallet needs nwc_uri: the Nostr Wallet Connect URI from your Lightning wallet",
        )
    })?;
    // Errors never repeat the URI's secret.
    let conn = nwc::Connection::parse(uri)
        .map_err(|e| err(StatusCode::BAD_REQUEST, format!("nwc_uri: {e}")))?;
    let sealed = wallet::seal_nwc(&s.native.crypto, org, wallet_id, &conn)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((sealed, conn.client_pubkey()))
}

async fn list_wallets(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
) -> Response {
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    match sqlx::query(&format!(
        "SELECT {WALLET_COLS} FROM wallets WHERE org_id = $1 ORDER BY created_at"
    ))
    .bind(org)
    .fetch_all(&s.native.pool)
    .await
    {
        // A scoped key sees only the wallets it names.
        Ok(rows) => Json(json!({ "wallets": rows
            .iter()
            .filter(|r| scope.allows_wallet(r.get("id")))
            .map(wallet_json)
            .collect::<Vec<_>>() }))
        .into_response(),
        Err(e) => db_err(e),
    }
}

/// The wallet, if it is in the caller's organization.
async fn find_wallet(
    s: &WalletState,
    org: Uuid,
    id: Uuid,
) -> Result<sqlx::postgres::PgRow, Response> {
    sqlx::query(&format!(
        "SELECT {WALLET_COLS}, key_sealed FROM wallets WHERE id = $1 AND org_id = $2"
    ))
    .bind(id)
    .bind(org)
    .fetch_optional(&s.native.pool)
    .await
    .map_err(db_err)?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "wallet not found"))
}

async fn get_wallet(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Path(id): Path<Uuid>,
) -> Response {
    if !scope.allows_wallet(id) {
        return wallet_out_of_scope();
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    match find_wallet(&s, org, id).await {
        Ok(r) => Json(wallet_json(&r)).into_response(),
        Err(r) => r,
    }
}

/// Archive: no more signing, every grant revoked. The key is kept, so an owner can
/// still export it and move what the wallet holds.
async fn archive_wallet(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Path(id): Path<Uuid>,
) -> Response {
    if !scope.allows_wallet(id) {
        return wallet_out_of_scope();
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mut tx = match s.native.pool.begin().await {
        Ok(t) => t,
        Err(e) => return db_err(e),
    };
    let archived = sqlx::query(
        "UPDATE wallets SET archived_at = NOW()
         WHERE id = $1 AND org_id = $2 AND archived_at IS NULL RETURNING name",
    )
    .bind(id)
    .bind(org)
    .fetch_optional(&mut *tx)
    .await;
    let name: String = match archived {
        Ok(Some(r)) => r.get("name"),
        Ok(None) => {
            return err(
                StatusCode::NOT_FOUND,
                "wallet not found or already archived",
            )
        }
        Err(e) => return db_err(e),
    };
    if let Err(e) = sqlx::query(
        "UPDATE wallet_grants SET revoked_at = NOW() WHERE wallet_id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    {
        return db_err(e);
    }
    if let Err(e) = tx.commit().await {
        return db_err(e);
    }
    audit::record(
        &s.native.pool,
        Some(org),
        Actor::of(&claims),
        "wallet.archive",
        Target {
            kind: "wallet",
            id: Some(id),
            name: Some(&name),
        },
        json!({}),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRequest {
    /// The wallet's address, typed back as confirmation.
    pub confirm_address: String,
}

/// The private key, for an owner only. This is the one way key material leaves
/// secretd; it is recorded.
async fn export_key(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<ExportRequest>,
) -> Response {
    if !scope.allows_wallet(id) {
        return wallet_out_of_scope();
    }
    if !super::users::is_owner(&claims) {
        return err(
            StatusCode::FORBIDDEN,
            "only an owner can export a wallet's key",
        );
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let row = match find_wallet(&s, org, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let address: String = row.get("address");
    let chain = match chain_of(&row) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let same = if chain == Chain::Lightning {
        body.confirm_address.trim().eq_ignore_ascii_case(&address)
    } else {
        chain
            .normalize_address(&body.confirm_address)
            .is_ok_and(|a| a == address)
    };
    if !same {
        return err(
            StatusCode::BAD_REQUEST,
            "confirm_address must be this wallet's address",
        );
    }
    let sealed: Vec<u8> = row.get("key_sealed");
    // A Lightning wallet's "key" is its connection URI.
    let opened = if chain == Chain::Lightning {
        wallet::open_nwc(&s.native.crypto, &sealed, org, id, &address).map(|c| c.to_uri())
    } else {
        wallet::open_wallet_key(&s.native.crypto, &sealed, org, id, chain, &address)
            .and_then(|k| k.export(chain))
    };
    let exported = match opened {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("wallet {id}: {e}");
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot open this wallet's key",
            );
        }
    };
    let name: String = row.get("name");
    audit::record(
        &s.native.pool,
        Some(org),
        Actor::of(&claims),
        "wallet.export",
        Target {
            kind: "wallet",
            id: Some(id),
            name: Some(&name),
        },
        json!({ "address": address }),
    )
    .await;
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(json!({ "address": address, "chain": chain.as_str(),
                     "private_key": exported.as_str() })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGrant {
    pub delegate: Delegate,
    /// In the shape for the wallet's chain: [`wallet::policy::Limits`] for EVM,
    /// [`wallet::policy::NativeLimits`] for the others.
    pub limits: Value,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub note: Option<String>,
}

fn grant_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": r.get::<Uuid, _>("id"),
        "wallet_id": r.get::<Uuid, _>("wallet_id"),
        "issuer": r.get::<String, _>("issuer"),
        "delegate": r.get::<Value, _>("delegate"),
        "limits": r.get::<Value, _>("limits"),
        "note": r.get::<Option<String>, _>("note"),
        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
        "expires_at": r.get::<Option<DateTime<Utc>>, _>("expires_at"),
        "revoked_at": r.get::<Option<DateTime<Utc>>, _>("revoked_at"),
    })
}

const GRANT_COLS: &str =
    "id, wallet_id, issuer, delegate, limits, note, created_at, expires_at, revoked_at";

async fn create_grant(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<CreateGrant>,
) -> Response {
    if !scope.allows_wallet(id) {
        return wallet_out_of_scope();
    }
    let Some(agents) = &s.agents else {
        return err(
            StatusCode::CONFLICT,
            "agent access is not configured: set SECRETD_KITH_AGENT_AUDIENCE (and the Kith issuer)",
        );
    };
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(e) = body.delegate.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string());
    }
    if body.expires_at.is_some_and(|e| e <= Utc::now()) {
        return err(StatusCode::BAD_REQUEST, "expires_at is in the past");
    }
    if body.note.as_deref().is_some_and(|n| n.len() > 1024) {
        return err(StatusCode::BAD_REQUEST, "note is too long");
    }
    let row = match find_wallet(&s, org, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if row.get::<Option<DateTime<Utc>>, _>("archived_at").is_some() {
        return err(StatusCode::CONFLICT, "wallet is archived");
    }
    let chain = match chain_of(&row) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let checked = match GrantLimits::parse(chain, body.limits) {
        Ok(l) => l,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("limits: {e}")),
    };
    let live: i64 = match sqlx::query_scalar(
        "SELECT COUNT(*) FROM wallet_grants WHERE wallet_id = $1 AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(id)
    .fetch_one(&s.native.pool)
    .await
    {
        Ok(n) => n,
        Err(e) => return db_err(e),
    };
    if live >= MAX_GRANTS_PER_WALLET {
        return err(StatusCode::CONFLICT, "this wallet has too many grants");
    }

    let delegate = serde_json::to_value(&body.delegate).unwrap_or(Value::Null);
    let limits = serde_json::to_value(&checked).unwrap_or(Value::Null);
    let inserted = sqlx::query(&format!(
        "INSERT INTO wallet_grants (wallet_id, issuer, subject, delegate, limits, note, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING {GRANT_COLS}"
    ))
    .bind(id)
    .bind(agents.issuer())
    .bind(&body.delegate.subject)
    .bind(&delegate)
    .bind(&limits)
    .bind(&body.note)
    .bind(Uuid::parse_str(&claims.sub).ok())
    .bind(body.expires_at)
    .fetch_one(&s.native.pool)
    .await;
    match inserted {
        Ok(r) => {
            let gid: Uuid = r.get("id");
            let name: String = row.get("name");
            audit::record(
                &s.native.pool,
                Some(org),
                Actor::of(&claims),
                "wallet.grant",
                Target {
                    kind: "wallet",
                    id: Some(id),
                    name: Some(&name),
                },
                json!({ "grant_id": gid, "delegate": delegate, "limits": limits,
                        "expires_at": body.expires_at }),
            )
            .await;
            (StatusCode::CREATED, Json(grant_json(&r))).into_response()
        }
        Err(e) => db_err(e),
    }
}

async fn list_grants(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Path(id): Path<Uuid>,
) -> Response {
    if !scope.allows_wallet(id) {
        return wallet_out_of_scope();
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = find_wallet(&s, org, id).await {
        return r;
    }
    match sqlx::query(&format!(
        "SELECT {GRANT_COLS} FROM wallet_grants WHERE wallet_id = $1 ORDER BY created_at"
    ))
    .bind(id)
    .fetch_all(&s.native.pool)
    .await
    {
        Ok(rows) => Json(json!({ "grants": rows.iter().map(grant_json).collect::<Vec<_>>() }))
            .into_response(),
        Err(e) => db_err(e),
    }
}

async fn revoke_grant(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Path((id, grant_id)): Path<(Uuid, Uuid)>,
) -> Response {
    if !scope.allows_wallet(id) {
        return wallet_out_of_scope();
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let row = match find_wallet(&s, org, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let done = sqlx::query(
        "UPDATE wallet_grants SET revoked_at = NOW()
         WHERE id = $1 AND wallet_id = $2 AND revoked_at IS NULL",
    )
    .bind(grant_id)
    .bind(id)
    .execute(&s.native.pool)
    .await;
    match done {
        Ok(r) if r.rows_affected() == 1 => {
            let name: String = row.get("name");
            audit::record(
                &s.native.pool,
                Some(org),
                Actor::of(&claims),
                "wallet.revoke",
                Target {
                    kind: "wallet",
                    id: Some(id),
                    name: Some(&name),
                },
                json!({ "grant_id": grant_id }),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(_) => err(StatusCode::NOT_FOUND, "grant not found or already revoked"),
        Err(e) => db_err(e),
    }
}

async fn list_signatures(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Path(id): Path<Uuid>,
) -> Response {
    if !scope.allows_wallet(id) {
        return wallet_out_of_scope();
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = find_wallet(&s, org, id).await {
        return r;
    }
    let rows = sqlx::query(
        "SELECT id, grant_id, kind, chain_id, to_address, value_wei::text AS value_wei,
                cost_wei::text AS cost_wei, tx_hash, agent_subject, agent_device,
                agent_instance, created_at, token_contract, token_function, token_to,
                token_amount::text AS token_amount, status, fee::text AS fee
         FROM wallet_signatures WHERE wallet_id = $1 ORDER BY id DESC LIMIT 500",
    )
    .bind(id)
    .fetch_all(&s.native.pool)
    .await;
    match rows {
        Ok(rows) => {
            let list: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "id": r.get::<i64, _>("id"),
                        "grant_id": r.get::<Option<Uuid>, _>("grant_id"),
                        "kind": r.get::<String, _>("kind"),
                        "chain_id": r.get::<Option<i64>, _>("chain_id"),
                        "to": r.get::<Option<String>, _>("to_address"),
                        "value_wei": r.get::<Option<String>, _>("value_wei"),
                        "cost_wei": r.get::<Option<String>, _>("cost_wei"),
                        "tx_hash": r.get::<Option<String>, _>("tx_hash"),
                        // Lightning payments: pending, paid or unknown, and the
                        // routing fee (msat) once paid.
                        "status": r.get::<Option<String>, _>("status"),
                        "fee": r.get::<Option<String>, _>("fee"),
                        "token": r.get::<Option<String>, _>("token_contract").map(|c| json!({
                            "contract": c,
                            "function": r.get::<Option<String>, _>("token_function"),
                            "to": r.get::<Option<String>, _>("token_to"),
                            "amount": r.get::<Option<String>, _>("token_amount"),
                        })),
                        "agent": {
                            "subject": r.get::<String, _>("agent_subject"),
                            "device": r.get::<Option<String>, _>("agent_device"),
                            "instance": r.get::<Option<String>, _>("agent_instance"),
                        },
                        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(json!({ "signatures": list })).into_response()
        }
        Err(e) => db_err(e),
    }
}

// ── Agents ───────────────────────────────────────────────────────────────────

/// Verify the caller's Kith access token.
async fn agent(s: &WalletState, headers: &HeaderMap) -> Result<AgentPrincipal, Response> {
    let Some(agents) = &s.agents else {
        return Err(err(StatusCode::NOT_FOUND, "agent access is not configured"));
    };
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing Kith access token"))?;
    agents.verify(token).await.map_err(|e| {
        tracing::debug!("agent token refused: {e}");
        err(StatusCode::UNAUTHORIZED, "invalid Kith access token")
    })
}

/// A live grant on a live wallet.
struct GrantRow {
    id: Uuid,
    wallet_id: Uuid,
    org_id: Uuid,
    wallet_name: String,
    chain: Chain,
    address: String,
    key_sealed: Vec<u8>,
    delegate: Delegate,
    limits: GrantLimits,
    expires_at: Option<DateTime<Utc>>,
}

fn parse_grant(r: &sqlx::postgres::PgRow) -> Option<GrantRow> {
    // A grant that no longer parses (a format change) grants nothing.
    let delegate: Delegate = serde_json::from_value(r.get("delegate")).ok()?;
    let chain = Chain::parse(r.get("chain")).ok()?;
    let limits = GrantLimits::stored(chain, r.get("limits"))?;
    Some(GrantRow {
        id: r.get("id"),
        wallet_id: r.get("wallet_id"),
        org_id: r.get("org_id"),
        wallet_name: r.get("name"),
        chain,
        address: r.get("address"),
        key_sealed: r.get("key_sealed"),
        delegate,
        limits,
        expires_at: r.get("expires_at"),
    })
}

const LIVE_GRANTS: &str = "SELECT g.id, g.wallet_id, g.delegate, g.limits, g.expires_at,
            w.org_id, w.name, w.chain, w.address, w.key_sealed
     FROM wallet_grants g JOIN wallets w ON w.id = g.wallet_id
     WHERE g.issuer = $1 AND g.subject = $2
       AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > NOW())
       AND w.archived_at IS NULL";

async fn agent_list_wallets(State(s): State<WalletState>, headers: HeaderMap) -> Response {
    let p = match agent(&s, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let rows = sqlx::query(&format!("{LIVE_GRANTS} ORDER BY g.created_at"))
        .bind(&p.issuer)
        .bind(&p.subject)
        .fetch_all(&s.native.pool)
        .await;
    match rows {
        Ok(rows) => {
            let list: Vec<Value> = rows
                .iter()
                .filter_map(parse_grant)
                .filter(|g| g.delegate.matches(&p))
                .map(|g| {
                    json!({
                        "id": g.wallet_id,
                        "name": g.wallet_name,
                        "chain": g.chain.as_str(),
                        "address": g.address,
                        "grant": { "id": g.id, "limits": g.limits, "expires_at": g.expires_at },
                    })
                })
                .collect();
            Json(json!({ "wallets": list })).into_response()
        }
        Err(e) => db_err(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignTransaction {
    pub chain_id: u64,
    pub nonce: Value,
    pub to: String,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub data: Option<String>,
    pub gas_limit: Value,
    pub max_fee_per_gas: Value,
    pub max_priority_fee_per_gas: Value,
}

impl SignTransaction {
    fn into_tx(self) -> anyhow::Result<Eip1559Tx> {
        let small = |v: &Value, n: &str| -> anyhow::Result<u64> {
            u64::try_from(parse_amount(v)?).map_err(|_| anyhow::anyhow!("{n} is out of range"))
        };
        let data = match self.data.as_deref() {
            None | Some("") | Some("0x") => vec![],
            Some(d) => hex_decode_0x(d).map_err(|_| anyhow::anyhow!("data must be hex"))?,
        };
        if data.len() > MAX_DATA_BYTES {
            anyhow::bail!("data is too long");
        }
        Ok(Eip1559Tx {
            chain_id: self.chain_id,
            nonce: small(&self.nonce, "nonce")?,
            max_priority_fee_per_gas: parse_amount(&self.max_priority_fee_per_gas)?,
            max_fee_per_gas: parse_amount(&self.max_fee_per_gas)?,
            gas_limit: small(&self.gas_limit, "gas_limit")?,
            to: Address::parse(&self.to)?,
            value: self
                .value
                .as_ref()
                .map(parse_amount)
                .transpose()?
                .unwrap_or(0),
            data,
        })
    }
}

/// What an agent wants signed: a transaction (in the shape for the wallet's
/// chain, parsed once the wallet is known) or a message.
enum Request {
    Tx(Value),
    Message(Vec<u8>),
}

/// A request parsed for the wallet's chain.
enum Parsed {
    Evm(Eip1559Tx),
    Native(NativeTx, NativeSpend),
    Lightning(LnPayment, NativeSpend),
    Message(Vec<u8>),
}

fn parse_request(chain: Chain, own: &str, req: Request) -> anyhow::Result<Parsed> {
    Ok(match req {
        Request::Message(m) => {
            native::check_message(chain, &m)?;
            Parsed::Message(m)
        }
        Request::Tx(v) if chain == Chain::Lightning => {
            let (pay, spend) = parse_payment(v)?;
            Parsed::Lightning(pay, spend)
        }
        Request::Tx(v) if chain == Chain::Evm => {
            Parsed::Evm(serde_json::from_value::<SignTransaction>(v)?.into_tx()?)
        }
        Request::Tx(v) => {
            let t = NativeTx::parse(chain, own, v)?;
            let spend = t.spend(own);
            Parsed::Native(t, spend)
        }
    })
}

const MISMATCH: &str = "this grant's limits are not for this wallet's chain";

/// Pick the caller's grant on the wallet, check it allows `req`, sign, and record
/// it. Runs in one database transaction holding the grant rows, so two requests
/// at once cannot both spend the same 24-hour allowance.
async fn sign_for_agent(
    s: &WalletState,
    p: &AgentPrincipal,
    wallet_id: Uuid,
    req: Request,
) -> Response {
    let mut tx = match s.native.pool.begin().await {
        Ok(t) => t,
        Err(e) => return db_err(e),
    };
    let rows = sqlx::query(&format!(
        "{LIVE_GRANTS} AND g.wallet_id = $3 ORDER BY g.created_at FOR UPDATE OF g, w"
    ))
    .bind(&p.issuer)
    .bind(&p.subject)
    .bind(wallet_id)
    .fetch_all(&mut *tx)
    .await;
    let grants: Vec<GrantRow> = match rows {
        Ok(rows) => rows
            .iter()
            .filter_map(parse_grant)
            .filter(|g| g.delegate.matches(p))
            .collect(),
        Err(e) => return db_err(e),
    };
    // Not found, whether the wallet is missing or just not granted to this caller.
    if grants.is_empty() {
        return err(
            StatusCode::NOT_FOUND,
            "no wallet granted to you with that id",
        );
    }
    // Every grant here is on the one wallet, so on one chain.
    let chain = grants[0].chain;
    let own = grants[0].address.clone();
    let req = match parse_request(chain, &own, req) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    // The first grant that allows it.
    let mut refusal = String::new();
    let mut chosen: Option<(&GrantRow, Checked)> = None;
    for g in &grants {
        let verdict = match (&req, &g.limits) {
            (Parsed::Evm(t), GrantLimits::Evm(limits)) => {
                // The grant rows are locked above, so these sums cannot go stale
                // before this request's row is written.
                let spent = match sum_24h(
                    &mut tx,
                    "SELECT COALESCE(SUM(cost_wei), 0)::text FROM wallet_signatures
                     WHERE grant_id = $1 AND created_at > NOW() - INTERVAL '24 hours'",
                    g.id,
                    None,
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => return db_err(e),
                };
                let token_spent = match limits.token_for(t) {
                    None => 0,
                    Some(tok) => match sum_24h(
                        &mut tx,
                        "SELECT COALESCE(SUM(token_amount), 0)::text FROM wallet_signatures
                         WHERE grant_id = $1 AND chain_id = $2 AND token_contract = $3
                           AND created_at > NOW() - INTERVAL '24 hours'",
                        g.id,
                        Some((tok.chain_id as i64, tok.contract.to_string())),
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return db_err(e),
                    },
                };
                limits.check_tx(t, spent, token_spent)
            }
            (Parsed::Native(_, spend), GrantLimits::Native(limits))
            | (Parsed::Lightning(_, spend), GrantLimits::Native(limits)) => {
                let spent = match sum_24h(
                    &mut tx,
                    "SELECT COALESCE(SUM(cost_wei), 0)::text FROM wallet_signatures
                     WHERE grant_id = $1 AND created_at > NOW() - INTERVAL '24 hours'",
                    g.id,
                    None,
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => return db_err(e),
                };
                limits.check(spend, spent).map(|_| Checked {
                    cost_wei: spend.cost,
                    token: None,
                })
            }
            (Parsed::Message(_), limits) => limits.check_message().map(|_| Checked {
                cost_wei: 0,
                token: None,
            }),
            _ => Err(wallet::policy::Denied(MISMATCH.into())),
        };
        match verdict {
            Ok(c) => {
                chosen = Some((g, c));
                break;
            }
            Err(d) => refusal = d.0,
        }
    }
    let actor = Actor {
        id: None,
        kind: "kith_agent",
        email: None,
    };
    let who = json!({ "subject": p.subject, "device": p.device, "instance": p.instance,
                      "jti": p.jti, "issuer": p.issuer });
    let Some((g, checked)) = chosen else {
        drop(tx);
        let g = &grants[0];
        audit::record(
            &s.native.pool,
            Some(g.org_id),
            actor,
            "wallet.sign_denied",
            Target {
                kind: "wallet",
                id: Some(wallet_id),
                name: Some(&g.wallet_name),
            },
            json!({ "agent": who, "reason": refusal }),
        )
        .await;
        return err(StatusCode::FORBIDDEN, refusal);
    };
    if let Parsed::Lightning(pay, _) = &req {
        return pay_for_agent(s, tx, g, pay, p, who).await;
    }

    let key = match wallet::open_wallet_key(
        &s.native.crypto,
        &g.key_sealed,
        g.org_id,
        g.wallet_id,
        chain,
        &g.address,
    ) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("wallet {wallet_id}: {e}");
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot open this wallet's key",
            );
        }
    };

    let cost = checked.cost_wei;
    let token = checked.token.as_ref().map(|u| {
        json!({
            "contract": u.contract.to_string(),
            "function": u.call.function(),
            "to": u.call.counterparty().to_string(),
            "amount": u.counted.to_string(),
        })
    });
    let signed = sign_parsed(&key, chain, g, &req, cost);
    drop(key);
    let (kind, mut body, record) = match signed {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Some(t) = &token {
        body["token"] = t.clone();
    }

    let (chain_id, to, value, hash) = record;
    let tu = checked.token.as_ref();
    let inserted = sqlx::query(
        "INSERT INTO wallet_signatures
            (wallet_id, grant_id, kind, chain_id, to_address, value_wei, cost_wei, tx_hash,
             agent_subject, agent_device, agent_instance, token_jti,
             token_contract, token_function, token_to, token_amount)
         VALUES ($1, $2, $3, $4, $5, $6::numeric, $7::numeric, $8, $9, $10, $11, $12,
                 $13, $14, $15, $16::numeric)",
    )
    .bind(wallet_id)
    .bind(g.id)
    .bind(kind)
    .bind(chain_id)
    .bind(&to)
    .bind(&value)
    .bind(cost.to_string())
    .bind(&hash)
    .bind(&p.subject)
    .bind(&p.device)
    .bind(&p.instance)
    .bind(&p.jti)
    .bind(tu.map(|u| u.contract.to_string()))
    .bind(tu.map(|u| u.call.function()))
    .bind(tu.map(|u| u.call.counterparty().to_string()))
    .bind(tu.map(|u| u.counted.to_string()))
    .execute(&mut *tx)
    .await;
    // Not recorded, not returned: the record is what the daily limit counts.
    if let Err(e) = inserted {
        return db_err(e);
    }
    if let Err(e) = tx.commit().await {
        return db_err(e);
    }
    let network = match &req {
        Parsed::Native(_, spend) => spend.network,
        _ => None,
    };
    audit::record(
        &s.native.pool,
        Some(g.org_id),
        actor,
        if kind == "transaction" {
            "wallet.sign_transaction"
        } else {
            "wallet.sign_message"
        },
        Target {
            kind: "wallet",
            id: Some(wallet_id),
            name: Some(&g.wallet_name),
        },
        json!({ "agent": who, "grant_id": g.id, "chain": chain.as_str(), "network": network,
                "chain_id": chain_id, "to": to, "value_wei": value,
                "cost_wei": cost.to_string(), "tx_hash": hash,
                "token": token, "grant_expires_at": g.expires_at }),
    )
    .await;
    (StatusCode::OK, Json(body)).into_response()
}

/// What [`sign_parsed`] gives: the record's kind, the response body, and the
/// record's `(chain_id, to, value, hash)`.
type SignedParts = (
    &'static str,
    Value,
    (Option<i64>, Option<String>, Option<String>, Option<String>),
);

/// Sign a checked request with the wallet's key.
fn sign_parsed(
    key: &WalletKey,
    chain: Chain,
    g: &GrantRow,
    req: &Parsed,
    cost: u128,
) -> anyhow::Result<SignedParts> {
    Ok(match req {
        Parsed::Evm(t) => {
            let signed = key.secp()?.sign_eip1559(t)?;
            let hash = format!("0x{}", hex_encode(&signed.hash));
            (
                "transaction",
                json!({
                    "raw_transaction": format!("0x{}", hex_encode(&signed.raw)),
                    "hash": hash,
                    "from": g.address,
                    "cost_wei": cost.to_string(),
                    "grant_id": g.id,
                }),
                (
                    Some(t.chain_id as i64),
                    Some(t.to.to_string()),
                    Some(t.value.to_string()),
                    Some(hash),
                ),
            )
        }
        Parsed::Native(t, spend) => {
            let signed = t.sign(key)?;
            let mut body = signed.body;
            body["chain"] = json!(chain.as_str());
            body["from"] = json!(g.address);
            body["cost"] = json!(cost.to_string());
            body["unit"] = json!(chain.unit());
            body["grant_id"] = json!(g.id);
            (
                "transaction",
                body,
                (
                    None,
                    Some(spend.recipients.join(",")),
                    Some(spend.value.to_string()),
                    Some(signed.hash),
                ),
            )
        }
        Parsed::Lightning(..) => anyhow::bail!("a Lightning payment is not signed"),
        Parsed::Message(m) => {
            let signature = match chain {
                Chain::Evm => format!("0x{}", hex_encode(&key.secp()?.sign_message(m)?)),
                _ => native::sign_message(chain, key, m)?,
            };
            (
                "message",
                json!({
                    "signature": signature,
                    "address": g.address,
                    "chain": chain.as_str(),
                    "grant_id": g.id,
                }),
                (None, None, None, None),
            )
        }
    })
}

// ── Lightning ────────────────────────────────────────────────────────────────

/// What an agent sends to pay an invoice from a Lightning wallet.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayInvoice {
    /// A BOLT 11 invoice (`lnbc…`; a `lightning:` prefix is fine).
    pub invoice: String,
    /// What to pay, in millisatoshis: required for an invoice that names no
    /// amount, and must equal the amount of one that does.
    #[serde(default)]
    pub amount_msat: Option<Value>,
}

/// A checked request to pay an invoice.
struct LnPayment {
    /// The invoice as the wallet gets it: no prefix, lower case.
    invoice: String,
    decoded: bolt11::Invoice,
    amount_msat: u64,
}

fn parse_payment(v: Value) -> anyhow::Result<(LnPayment, NativeSpend)> {
    let req: PayInvoice = serde_json::from_value(v)?;
    let decoded = bolt11::decode(&req.invoice)?;
    let asked = req.amount_msat.as_ref().map(parse_amount).transpose()?;
    let amount_msat = match (decoded.amount_msat, asked) {
        (Some(a), None) => a,
        (Some(a), Some(b)) if u128::from(a) == b => a,
        (Some(_), Some(_)) => anyhow::bail!("amount_msat differs from the invoice's amount"),
        (None, Some(b)) => {
            u64::try_from(b).map_err(|_| anyhow::anyhow!("amount_msat is out of range"))?
        }
        (None, None) => anyhow::bail!("this invoice names no amount: give amount_msat"),
    };
    if amount_msat == 0 {
        anyhow::bail!("amount_msat must be above zero");
    }
    if decoded.expires_at() <= Utc::now().timestamp().max(0) as u64 {
        anyhow::bail!("this invoice has expired");
    }
    let invoice = req.invoice.trim().to_ascii_lowercase();
    let invoice = invoice
        .strip_prefix("lightning:")
        .unwrap_or(&invoice)
        .to_string();
    let spend = NativeSpend {
        network: Some(decoded.network),
        recipients: vec![decoded.payee_hex()],
        value: amount_msat.into(),
        // Routing fees are known only once paid; they are added to the record then.
        cost: amount_msat.into(),
    };
    Ok((
        LnPayment {
            invoice,
            decoded,
            amount_msat,
        },
        spend,
    ))
}

/// How long to wait for a wallet service's answer: `SECRETD_NWC_TIMEOUT_SECS`,
/// 60 by default, between 5 and 300.
fn nwc_timeout() -> std::time::Duration {
    static SECS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let secs = *SECS.get_or_init(|| {
        std::env::var("SECRETD_NWC_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60)
            .clamp(5, 300)
    });
    std::time::Duration::from_secs(secs)
}

/// Pay a checked invoice through the wallet's connection. The payment is recorded
/// (as pending, at its full amount) and committed before the wallet is asked, so
/// the grant's 24-hour limit counts it while it is in flight; a refused payment
/// is taken off the record, and one with no answer stays on it.
async fn pay_for_agent(
    s: &WalletState,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    g: &GrantRow,
    pay: &LnPayment,
    p: &AgentPrincipal,
    who: Value,
) -> Response {
    let conn = match wallet::open_nwc(
        &s.native.crypto,
        &g.key_sealed,
        g.org_id,
        g.wallet_id,
        &g.address,
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("wallet {}: {e}", g.wallet_id);
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot open this wallet's connection",
            );
        }
    };
    let hash = pay.decoded.payment_hash_hex();
    let payee = pay.decoded.payee_hex();
    let amount = pay.amount_msat.to_string();
    let record: i64 = match sqlx::query_scalar(
        "INSERT INTO wallet_signatures
            (wallet_id, grant_id, kind, to_address, value_wei, cost_wei, tx_hash, status,
             agent_subject, agent_device, agent_instance, token_jti)
         VALUES ($1, $2, 'payment', $3, $4::numeric, $4::numeric, $5, 'pending', $6, $7, $8, $9)
         RETURNING id",
    )
    .bind(g.wallet_id)
    .bind(g.id)
    .bind(&payee)
    .bind(&amount)
    .bind(&hash)
    .bind(&p.subject)
    .bind(&p.device)
    .bind(&p.instance)
    .bind(&p.jti)
    .fetch_one(&mut *tx)
    .await
    {
        Ok(id) => id,
        Err(e) => return db_err(e),
    };
    if let Err(e) = tx.commit().await {
        return db_err(e);
    }

    // An invoice without an amount is paid the amount the agent named.
    let mut params = json!({ "invoice": pay.invoice });
    if pay.decoded.amount_msat.is_none() {
        params["amount"] = json!(pay.amount_msat);
    }
    let outcome = nwc::Client::new(&conn, nwc_timeout())
        .request("pay_invoice", params)
        .await;
    drop(conn);

    let pool = &s.native.pool;
    let actor = || Actor {
        id: None,
        kind: "kith_agent",
        email: None,
    };
    let target = Target {
        kind: "wallet",
        id: Some(g.wallet_id),
        name: Some(&g.wallet_name),
    };
    let detail = json!({ "agent": who, "grant_id": g.id, "chain": "lightning",
                         "network": pay.decoded.network, "payee": payee,
                         "amount_msat": amount, "payment_hash": hash,
                         "grant_expires_at": g.expires_at });
    let with = |extra: Value| {
        let mut d = detail.clone();
        if let (Some(d), Value::Object(x)) = (d.as_object_mut(), extra) {
            d.extend(x);
        }
        d
    };
    match outcome {
        Ok(result) => {
            let preimage = result
                .get("preimage")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let fee = result.get("fees_paid").and_then(Value::as_u64).unwrap_or(0);
            // A preimage that does not hash to the payment hash is no proof of
            // payment; it is still counted as paid.
            let proven = wallet::evm::hex_decode(&preimage)
                .is_ok_and(|b| hex_encode(&wallet::chain::sha256(&b)) == hash);
            if !proven {
                tracing::warn!(
                    "wallet {}: the wallet's preimage does not match payment {hash}",
                    g.wallet_id
                );
            }
            let cost = u128::from(pay.amount_msat) + u128::from(fee);
            if let Err(e) = sqlx::query(
                "UPDATE wallet_signatures SET status = 'paid', fee = $2::numeric,
                        cost_wei = $3::numeric WHERE id = $1",
            )
            .bind(record)
            .bind(fee.to_string())
            .bind(cost.to_string())
            .execute(pool)
            .await
            {
                // Still 'pending', so still counted at its amount.
                tracing::error!("payment {record}: cannot record its outcome: {e}");
            }
            audit::record(
                pool,
                Some(g.org_id),
                actor(),
                "wallet.pay",
                target,
                with(
                    json!({ "fee_msat": fee.to_string(), "cost": cost.to_string(),
                             "proven": proven }),
                ),
            )
            .await;
            (
                StatusCode::OK,
                Json(json!({
                    "status": "paid",
                    "preimage": preimage,
                    "proven": proven,
                    "payment_hash": hash,
                    "amount_msat": amount,
                    "fees_paid_msat": fee.to_string(),
                    "cost": cost.to_string(),
                    "unit": "msat",
                    "chain": "lightning",
                    "from": g.address,
                    "grant_id": g.id,
                })),
            )
                .into_response()
        }
        Err(e @ (nwc::NwcError::Wallet { .. } | nwc::NwcError::NotSent(_))) => {
            // Nothing was paid: take it off the record.
            if let Err(e) = sqlx::query("DELETE FROM wallet_signatures WHERE id = $1")
                .bind(record)
                .execute(pool)
                .await
            {
                tracing::error!("payment {record}: cannot take it off the record: {e}");
            }
            let (message, code) = match &e {
                nwc::NwcError::Wallet { code, message } => (
                    format!("the wallet did not pay: {code}: {message}"),
                    Some(code.clone()),
                ),
                _ => {
                    tracing::warn!("wallet {}: {e}", g.wallet_id);
                    (
                        "could not reach the wallet's relay; nothing was paid".to_string(),
                        None,
                    )
                }
            };
            audit::record(
                pool,
                Some(g.org_id),
                actor(),
                "wallet.pay_failed",
                target,
                with(json!({ "reason": message })),
            )
            .await;
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": message, "status": "failed", "code": code,
                             "payment_hash": hash })),
            )
                .into_response()
        }
        Err(nwc::NwcError::Unknown(m)) => {
            tracing::warn!("wallet {}: payment {hash}: {m}", g.wallet_id);
            if let Err(e) =
                sqlx::query("UPDATE wallet_signatures SET status = 'unknown' WHERE id = $1")
                    .bind(record)
                    .execute(pool)
                    .await
            {
                tracing::error!("payment {record}: cannot record its outcome: {e}");
            }
            audit::record(
                pool,
                Some(g.org_id),
                actor(),
                "wallet.pay_unknown",
                target,
                with(json!({ "reason": m })),
            )
            .await;
            (
                StatusCode::GATEWAY_TIMEOUT,
                Json(json!({
                    "error": "no answer from the wallet: the payment may or may not have \
                              been made, and counts against this grant's limits",
                    "status": "unknown",
                    "payment_hash": hash,
                })),
            )
                .into_response()
        }
    }
}

/// The answer to a request a wallet service refused or did not answer, for an
/// administrator or agent. Nothing here was paid.
fn nwc_failure(wallet_id: Uuid, e: nwc::NwcError) -> Response {
    let message = match &e {
        nwc::NwcError::Wallet { code, message } => format!("the wallet refused: {code}: {message}"),
        nwc::NwcError::Unknown(_) => "no answer from the wallet in time".to_string(),
        nwc::NwcError::NotSent(_) => "could not reach the wallet's relay".to_string(),
    };
    tracing::warn!("wallet {wallet_id}: {e}");
    (StatusCode::BAD_GATEWAY, Json(json!({ "error": message }))).into_response()
}

/// A Lightning wallet's balance and what its wallet service says about itself,
/// asked live over its connection.
async fn lightning_balance(
    State(s): State<WalletState>,
    axum::Extension(claims): axum::Extension<Claims>,
    axum::Extension(scope): axum::Extension<KeyScope>,
    Path(id): Path<Uuid>,
) -> Response {
    if !scope.allows_wallet(id) {
        return wallet_out_of_scope();
    }
    let org = match org_of(&claims) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let row = match find_wallet(&s, org, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if chain_of(&row).ok() != Some(Chain::Lightning) {
        return err(
            StatusCode::BAD_REQUEST,
            "secretd asks for balances only of Lightning wallets; look on-chain ones up on the chain",
        );
    }
    let address: String = row.get("address");
    let conn = match wallet::open_nwc(
        &s.native.crypto,
        &row.get::<Vec<u8>, _>("key_sealed"),
        org,
        id,
        &address,
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("wallet {id}: {e}");
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot open this wallet's connection",
            );
        }
    };
    let client = nwc::Client::new(&conn, nwc_timeout().min(std::time::Duration::from_secs(20)));
    let balance = match client.request("get_balance", json!({})).await {
        Ok(v) => v,
        Err(e) => return nwc_failure(id, e),
    };
    // Optional in NIP-47: a wallet may not allow it for this connection.
    let info = client.request("get_info", json!({})).await.ok();
    Json(json!({
        "balance_msat": balance.get("balance").and_then(Value::as_u64),
        "info": info.map(|i| json!({
            "alias": i.get("alias"),
            "network": i.get("network"),
            "pubkey": i.get("pubkey"),
            "methods": i.get("methods"),
        })),
        "wallet_pubkey": conn.wallet,
        "relays": conn.relays,
    }))
    .into_response()
}

/// What an agent sends to have its Lightning wallet make an invoice.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakeInvoice {
    pub amount_msat: Value,
    #[serde(default)]
    pub description: Option<String>,
    /// Seconds until it expires.
    #[serde(default)]
    pub expiry: Option<u32>,
}

/// Have a Lightning wallet make an invoice, so the agent can be paid. Receiving
/// spends nothing, so any live grant on the wallet allows it.
async fn agent_make_invoice(
    State(s): State<WalletState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<MakeInvoice>,
) -> Response {
    let p = match agent(&s, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let rows = sqlx::query(&format!(
        "{LIVE_GRANTS} AND g.wallet_id = $3 ORDER BY g.created_at"
    ))
    .bind(&p.issuer)
    .bind(&p.subject)
    .bind(id)
    .fetch_all(&s.native.pool)
    .await;
    let g = match rows {
        Ok(rows) => rows
            .iter()
            .filter_map(parse_grant)
            .find(|g| g.delegate.matches(&p)),
        Err(e) => return db_err(e),
    };
    let Some(g) = g else {
        return err(
            StatusCode::NOT_FOUND,
            "no wallet granted to you with that id",
        );
    };
    if g.chain != Chain::Lightning {
        return err(
            StatusCode::BAD_REQUEST,
            "only a Lightning wallet makes invoices",
        );
    }
    let amount = match parse_amount(&body.amount_msat)
        .ok()
        .and_then(|a| u64::try_from(a).ok())
        .filter(|a| *a > 0)
    {
        Some(a) => a,
        None => {
            return err(
                StatusCode::BAD_REQUEST,
                "amount_msat must be a whole number above zero",
            )
        }
    };
    let description = body.description.unwrap_or_default();
    if description.len() > 639 {
        return err(StatusCode::BAD_REQUEST, "description is too long");
    }
    let conn = match wallet::open_nwc(
        &s.native.crypto,
        &g.key_sealed,
        g.org_id,
        g.wallet_id,
        &g.address,
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("wallet {id}: {e}");
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot open this wallet's connection",
            );
        }
    };
    let mut params = json!({ "amount": amount, "description": description });
    if let Some(x) = body.expiry {
        params["expiry"] = json!(x);
    }
    let made = nwc::Client::new(&conn, nwc_timeout())
        .request("make_invoice", params)
        .await;
    let made = match made {
        Ok(v) => v,
        Err(e) => return nwc_failure(id, e),
    };
    let invoice = made.get("invoice").and_then(Value::as_str).unwrap_or("");
    audit::record(
        &s.native.pool,
        Some(g.org_id),
        Actor {
            id: None,
            kind: "kith_agent",
            email: None,
        },
        "wallet.make_invoice",
        Target {
            kind: "wallet",
            id: Some(id),
            name: Some(&g.wallet_name),
        },
        json!({ "agent": { "subject": p.subject, "device": p.device, "instance": p.instance,
                           "jti": p.jti, "issuer": p.issuer },
                "grant_id": g.id, "amount_msat": amount.to_string(),
                "payment_hash": made.get("payment_hash") }),
    )
    .await;
    Json(json!({
        "invoice": invoice,
        "payment_hash": made.get("payment_hash"),
        "amount_msat": amount.to_string(),
        "expires_at": made.get("expires_at"),
        "grant_id": g.id,
    }))
    .into_response()
}

/// A 24-hour total from `wallet_signatures`, as a `u128`. A total that does not fit
/// counts as everything, so it refuses rather than wraps.
async fn sum_24h(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sql: &str,
    grant: Uuid,
    token: Option<(i64, String)>,
) -> Result<u128, sqlx::Error> {
    let mut q = sqlx::query_scalar::<_, Option<String>>(sql).bind(grant);
    if let Some((chain, contract)) = token {
        q = q.bind(chain).bind(contract);
    }
    let v = q.fetch_one(&mut **tx).await?;
    Ok(v.and_then(|v| v.parse::<u128>().ok()).unwrap_or(u128::MAX))
}

async fn agent_sign_transaction(
    State(s): State<WalletState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<Value>,
) -> Response {
    let p = match agent(&s, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    sign_for_agent(&s, &p, id, Request::Tx(body)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignMessage {
    /// UTF-8 text.
    #[serde(default)]
    pub message: Option<String>,
    /// Or bytes, as hex.
    #[serde(default)]
    pub message_hex: Option<String>,
}

async fn agent_sign_message(
    State(s): State<WalletState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<SignMessage>,
) -> Response {
    let p = match agent(&s, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let msg = match (body.message, body.message_hex) {
        (Some(m), None) => m.into_bytes(),
        (None, Some(h)) => match hex_decode_0x(&h) {
            Ok(b) => b,
            Err(_) => return err(StatusCode::BAD_REQUEST, "message_hex must be hex"),
        },
        _ => {
            return err(
                StatusCode::BAD_REQUEST,
                "give exactly one of message, message_hex",
            )
        }
    };
    if msg.len() > MAX_MESSAGE_BYTES {
        return err(StatusCode::BAD_REQUEST, "message is too long");
    }
    sign_for_agent(&s, &p, id, Request::Message(msg)).await
}
