//! Rate limiter for authentication endpoints, shared by every instance.
//!
//! Fixed-window attempt counter with lockout, keyed by an identifier (e.g. the
//! login email). State lives in Postgres (`auth_throttle`), so replicas behind a
//! load balancer share one budget per key: an attacker gets no extra guesses by
//! spreading attempts over instances. Each attempt is one atomic upsert using the
//! database's clock, so concurrent attempts, on one instance or many, are counted
//! exactly and server clock skew does not matter.

use axum::{http::StatusCode, response::IntoResponse, Json};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::Duration;

/// Failed attempts allowed within `WINDOW` before a lockout kicks in.
pub const MAX_ATTEMPTS: u32 = 5;
/// Window in which attempts are counted.
pub const WINDOW: Duration = Duration::from_secs(60);
/// How long a key is locked out once it exceeds `MAX_ATTEMPTS`.
pub const LOCKOUT: Duration = Duration::from_secs(300);
/// How often each instance deletes rows that no longer matter.
const PURGE_EVERY: Duration = Duration::from_secs(60);

/// Keys are stored hashed: attacker-supplied identifiers get a fixed size, and
/// login addresses are not kept in the clear.
fn key_hash(key: &str) -> Vec<u8> {
    Sha256::digest(key.as_bytes()).to_vec()
}

/// Record an attempt for `key`. Returns `Ok(Err(retry_after_secs))` when the key
/// is currently rate-limited and the attempt should be rejected.
pub async fn check_and_record(pool: &PgPool, key: &str) -> Result<Result<(), u64>, sqlx::Error> {
    // In `DO UPDATE`, `t.*` is the row as it was, so every expression sees the
    // old state. A row is:
    //   locked  while locked_until is in the future: the attempt is refused and
    //           not counted;
    //   stale   once its lock has ended, or with no lock once its window has
    //           passed: counting starts again at 1 in a new window;
    //   live    otherwise: the attempt is counted.
    // The row ends up with locked_until set exactly when the attempt is refused.
    let row: (Option<f64>,) = sqlx::query_as(
        r#"
        WITH p AS (
            SELECT make_interval(secs => $2) AS win,
                   make_interval(secs => $3) AS lockout,
                   $4::int                   AS max
        )
        INSERT INTO auth_throttle AS t (key_hash, attempts, window_start, locked_until, expires_at)
        SELECT $1, 1, now(), NULL, now() + p.win FROM p
        ON CONFLICT (key_hash) DO UPDATE SET
            attempts = CASE
                WHEN t.locked_until > now() THEN t.attempts
                WHEN t.locked_until IS NOT NULL
                  OR t.window_start + (SELECT win FROM p) <= now() THEN 1
                ELSE t.attempts + 1
            END,
            window_start = CASE
                WHEN t.locked_until > now() THEN t.window_start
                WHEN t.locked_until IS NOT NULL
                  OR t.window_start + (SELECT win FROM p) <= now() THEN now()
                ELSE t.window_start
            END,
            locked_until = CASE
                WHEN t.locked_until > now() THEN t.locked_until
                WHEN t.locked_until IS NOT NULL
                  OR t.window_start + (SELECT win FROM p) <= now() THEN NULL
                WHEN t.attempts + 1 > (SELECT max FROM p) THEN now() + (SELECT lockout FROM p)
                ELSE NULL
            END,
            expires_at = CASE
                WHEN t.locked_until > now() THEN t.expires_at
                WHEN t.locked_until IS NOT NULL
                  OR t.window_start + (SELECT win FROM p) <= now() THEN now() + (SELECT win FROM p)
                WHEN t.attempts + 1 > (SELECT max FROM p)
                    THEN GREATEST(t.window_start + (SELECT win FROM p), now() + (SELECT lockout FROM p))
                ELSE t.window_start + (SELECT win FROM p)
            END
        RETURNING EXTRACT(EPOCH FROM (t.locked_until - now()))::float8
        "#,
    )
    .bind(key_hash(key))
    .bind(WINDOW.as_secs_f64())
    .bind(LOCKOUT.as_secs_f64())
    .bind(MAX_ATTEMPTS as i32)
    .fetch_one(pool)
    .await?;

    Ok(match row.0 {
        // Round up, so a client that waits Retry-After seconds is let in.
        Some(secs) => Err((secs.max(0.0).ceil() as u64).max(1)),
        None => Ok(()),
    })
}

/// Record an attempt for `key`, or answer for the handler: `429` with
/// `Retry-After` while the key is limited, `500` if the database failed. A
/// throttle that cannot be checked refuses rather than lets the attempt through.
#[allow(clippy::result_large_err)]
pub async fn gate(pool: &PgPool, key: &str) -> Result<(), axum::response::Response> {
    match check_and_record(pool, key).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(retry)) => Err((
            StatusCode::TOO_MANY_REQUESTS,
            [("Retry-After", retry.to_string())],
            Json(json!({"error": "too many attempts; try again later"})),
        )
            .into_response()),
        Err(e) => Err(crate::api::internal_error(format!("auth throttle: {e}"))),
    }
}

/// Clear a key's counter after a successful authentication. A failure is only
/// logged: the counter then expires on its own.
pub async fn reset(pool: &PgPool, key: &str) {
    if let Err(e) = sqlx::query("DELETE FROM auth_throttle WHERE key_hash = $1")
        .bind(key_hash(key))
        .execute(pool)
        .await
    {
        tracing::warn!("auth throttle reset failed: {e}");
    }
}

/// Delete rows whose window has passed and whose lockout, if any, has ended.
/// Returns how many were removed.
pub async fn purge_expired(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(
        sqlx::query("DELETE FROM auth_throttle WHERE expires_at <= now()")
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

/// Purge expired rows every minute for the life of the process. Every instance
/// may run this; deleting an already-deleted row is harmless.
pub fn spawn_purge(pool: PgPool) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(PURGE_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match purge_expired(&pool).await {
                Ok(0) => {}
                Ok(n) => tracing::debug!("purged {n} expired auth throttle rows"),
                Err(e) => tracing::warn!("auth throttle purge failed: {e}"),
            }
        }
    })
}
