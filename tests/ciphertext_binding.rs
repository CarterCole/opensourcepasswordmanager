//! Stored ciphertext is bound to its record, and the startup pass re-encrypts
//! rows written before that, safely and only once.
//!
//! SQLite always runs. PostgreSQL runs when `SECRETD_TEST_DATABASE_URL` is set.
mod common;

use std::sync::Arc;

use sqlx::Row;
use uuid::Uuid;

use opensourcepasswordmanager::{
    auth::totp::{open_seed, seal_seed},
    core::{rebind, CryptoEngine},
    db::{
        postgres::PostgresBackend, sqlite::SqliteBackend, SecretBackend, SecretBinding,
        StoredValue, WriteSecret, AAD_LEGACY, AAD_V1,
    },
};

fn crypto() -> Arc<CryptoEngine> {
    common::test_kek_env();
    Arc::new(CryptoEngine::from_env().unwrap())
}

fn write(env: Uuid, path: &str, name: &str, value: &str) -> WriteSecret {
    WriteSecret {
        environment_id: env,
        name: name.into(),
        path: path.into(),
        plaintext: value.as_bytes().to_vec(),
        value_type: "string".into(),
        description: None,
        tags: None,
        actor_id: None,
    }
}

async fn read(db: &dyn SecretBackend, env: Uuid, path: &str, name: &str) -> Option<String> {
    db.get_secret(env, path, name, None)
        .await
        .ok()
        .map(|v| String::from_utf8(v.plaintext).unwrap())
}

// ── PostgreSQL ───────────────────────────────────────────────────────────────

async fn pg_setup() -> Option<(sqlx::PgPool, Uuid, Uuid)> {
    let Ok(url) = std::env::var("SECRETD_TEST_DATABASE_URL") else {
        eprintln!("skipped: SECRETD_TEST_DATABASE_URL is not set");
        return None;
    };
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let slug = format!("bind-{}", Uuid::new_v4());
    let org: Uuid =
        sqlx::query("INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id")
            .bind(&slug)
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("id");
    let env: Uuid = sqlx::query(
        "WITH p AS (INSERT INTO projects (org_id, name, slug) VALUES ($1, 't', 't') RETURNING id)
         INSERT INTO environments (project_id, name, slug) SELECT id, 't', 't' FROM p RETURNING id",
    )
    .bind(org)
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("id");
    Some((pool, org, env))
}

fn pg_backend(pool: &sqlx::PgPool, crypto: &Arc<CryptoEngine>) -> PostgresBackend {
    let (enc, dec) = (crypto.clone(), crypto.clone());
    PostgresBackend::new(
        pool.clone(),
        move |pt: &[u8], b: &SecretBinding| enc.encrypt(pt, b),
        move |v: &StoredValue<'_>, b: &SecretBinding| dec.decrypt(v, b),
    )
}

/// Write a secret the way a release before binding did: no associated data,
/// aad_version 0.
async fn pg_legacy_secret(
    pool: &sqlx::PgPool,
    crypto: &CryptoEngine,
    env: Uuid,
    name: &str,
    versions: &[&str],
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO secrets (environment_id, name, path) VALUES ($1, $2, '/old/') RETURNING id",
    )
    .bind(env)
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap();
    for (i, v) in versions.iter().enumerate() {
        let enc = crypto.encrypt_legacy(v.as_bytes()).unwrap();
        sqlx::query(
            "INSERT INTO kek_versions (id, provider) VALUES ($1, 'local') ON CONFLICT DO NOTHING",
        )
        .bind(enc.kek_version_id)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO data_encryption_keys (id, kek_version_id, encrypted_dek) VALUES ($1, $2, $3)",
        )
        .bind(enc.dek_id)
        .bind(enc.kek_version_id)
        .bind(&enc.encrypted_dek)
        .execute(pool)
        .await
        .unwrap();
        // No aad_version: the column default, as an older binary would leave it.
        sqlx::query(
            "INSERT INTO secret_versions (secret_id, version_num, dek_id, encrypted_value, nonce)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(i as i32 + 1)
        .bind(enc.dek_id)
        .bind(&enc.ciphertext)
        .bind(&enc.nonce)
        .execute(pool)
        .await
        .unwrap();
    }
    id
}

async fn pg_versions(pool: &sqlx::PgPool, secret: Uuid) -> Vec<(i32, i16, Uuid)> {
    sqlx::query(
        "SELECT version_num, aad_version, dek_id FROM secret_versions
         WHERE secret_id = $1 ORDER BY version_num",
    )
    .bind(secret)
    .fetch_all(pool)
    .await
    .unwrap()
    .iter()
    .map(|r| (r.get(0), r.get(1), r.get(2)))
    .collect()
}

#[tokio::test]
async fn postgres_values_cannot_move_between_records() {
    let Some((pool, _org, env)) = pg_setup().await else {
        return;
    };
    let crypto = crypto();
    let db = pg_backend(&pool, &crypto);
    let a = db
        .create_secret(write(env, "/app/", "a", "alpha"))
        .await
        .unwrap();
    let b = db
        .create_secret(write(env, "/app/", "b", "bravo"))
        .await
        .unwrap();
    db.update_secret(b.secret.id, write(env, "/app/", "b", "bravo-2"))
        .await
        .unwrap();
    assert_eq!(read(&db, env, "/app/", "a").await.as_deref(), Some("alpha"));
    assert_eq!(pg_versions(&pool, a.secret.id).await[0].1, AAD_V1);

    // Copy B's latest ciphertext, nonce and DEK into A's version row.
    sqlx::query(
        "UPDATE secret_versions dst
         SET encrypted_value = src.encrypted_value, nonce = src.nonce, dek_id = src.dek_id
         FROM secret_versions src
         WHERE dst.secret_id = $1 AND src.secret_id = $2 AND src.version_num = 2",
    )
    .bind(a.secret.id)
    .bind(b.secret.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        read(&db, env, "/app/", "a").await,
        None,
        "B's value served as A"
    );

    // B's own older version, relabelled as its newest, is not served either.
    sqlx::query(
        "UPDATE secret_versions SET version_num = 3 WHERE secret_id = $1 AND version_num = 1",
    )
    .bind(b.secret.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(read(&db, env, "/app/", "b").await, None);

    // Nor does B's whole row answer at another path.
    sqlx::query("UPDATE secrets SET path = '/elsewhere/' WHERE id = $1")
        .bind(b.secret.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(read(&db, env, "/elsewhere/", "b").await, None);

    // And relabelling a bound row as legacy does not get around it.
    sqlx::query("UPDATE secret_versions SET aad_version = 0 WHERE secret_id = $1")
        .bind(a.secret.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(read(&db, env, "/app/", "a").await, None);
}

#[tokio::test]
async fn postgres_upgrade_pass_rebinds_legacy_rows_once() {
    let Some((pool, org, env)) = pg_setup().await else {
        return;
    };
    let crypto = crypto();
    let db = pg_backend(&pool, &crypto);
    let tag = Uuid::new_v4().simple().to_string();

    // A mix: legacy secrets with history, a bound one, and a legacy row that does
    // not decrypt (written under another key).
    let mut legacy = Vec::new();
    for i in 0..5 {
        let name = format!("{tag}-{i}");
        let id = pg_legacy_secret(&pool, &crypto, env, &name, &["v1", "v2"]).await;
        legacy.push((id, name));
    }
    db.create_secret(write(env, "/new/", &tag, "fresh"))
        .await
        .unwrap();
    let broken = pg_legacy_secret(&pool, &crypto, env, &format!("{tag}-broken"), &["x"]).await;
    sqlx::query("UPDATE secret_versions SET encrypted_value = '\\x00'::bytea WHERE secret_id = $1")
        .bind(broken)
        .execute(&pool)
        .await
        .unwrap();
    let old_deks: Vec<Uuid> =
        sqlx::query_scalar("SELECT dek_id FROM secret_versions WHERE secret_id = ANY($1)")
            .bind(legacy.iter().map(|(id, _)| *id).collect::<Vec<_>>())
            .fetch_all(&pool)
            .await
            .unwrap();

    // Legacy rows are read as they are before the pass (the default policy).
    for (_, name) in &legacy {
        assert_eq!(read(&db, env, "/old/", name).await.as_deref(), Some("v2"));
    }

    // A user whose TOTP seed was sealed before binding.
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO users (org_id, email, totp_secret_encrypted) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(org)
    .bind(format!("{tag}@example.com"))
    .bind(crypto.seal(b"JBSWY3DPEHPK3PXP").unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();

    // Two passes at once, as two instances starting together would run them.
    let (r1, r2) = tokio::join!(
        rebind::run_postgres(&pool, &crypto),
        rebind::run_postgres(&pool, &crypto)
    );
    let (r1, r2) = (r1.unwrap(), r2.unwrap());
    assert!(r1.versions + r2.versions >= 10, "{r1:?} {r2:?}");
    assert!(r1.failed + r2.failed >= 1);

    for (id, name) in &legacy {
        let versions = pg_versions(&pool, *id).await;
        assert!(
            versions.iter().all(|(_, aad, _)| *aad == AAD_V1),
            "{versions:?}"
        );
        assert_eq!(read(&db, env, "/old/", name).await.as_deref(), Some("v2"));
        let v1 = db.get_secret(env, "/old/", name, Some(1)).await.unwrap();
        assert_eq!(v1.plaintext, b"v1");
    }
    // The old data keys are gone; the new ones are in place.
    let left: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM data_encryption_keys WHERE id = ANY($1)")
            .bind(&old_deks)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
    // The bound secret was not touched; the broken row was left as it was.
    assert_eq!(
        read(&db, env, "/new/", &tag).await.as_deref(),
        Some("fresh")
    );
    assert_eq!(pg_versions(&pool, broken).await[0].1, AAD_LEGACY);

    // The seed is bound to its user now.
    let row = sqlx::query(
        "SELECT totp_secret_encrypted, totp_secret_aad_version FROM users WHERE id = $1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (sealed, aad): (Vec<u8>, i16) = (row.get(0), row.get(1));
    assert_eq!(aad, AAD_V1);
    assert_eq!(
        open_seed(&crypto, user, &sealed, aad).unwrap(),
        "JBSWY3DPEHPK3PXP"
    );
    assert!(open_seed(&crypto, Uuid::new_v4(), &sealed, aad).is_err());
    let fresh = seal_seed(&crypto, user, "ABC").unwrap();
    assert_eq!(open_seed(&crypto, user, &fresh, AAD_V1).unwrap(), "ABC");

    // Running it again changes nothing of ours.
    let before = pg_versions(&pool, legacy[0].0).await;
    let again = rebind::run_postgres(&pool, &crypto).await.unwrap();
    assert_eq!(pg_versions(&pool, legacy[0].0).await, before);
    assert_eq!(again.versions, 0, "{again:?}");

    // Tidy the undecryptable row so it does not linger in a shared test database.
    sqlx::query("DELETE FROM secrets WHERE id = $1")
        .bind(broken)
        .execute(&pool)
        .await
        .unwrap();
}

// ── SQLite ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn sqlite_binding_and_upgrade_pass() {
    let file = std::env::temp_dir().join(format!("secretd-bind-{}.db", Uuid::new_v4()));
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&file)
        .create_if_missing(true);
    let pool = sqlx::SqlitePool::connect_with(opts).await.unwrap();
    sqlx::migrate!("./migrations/sqlite")
        .run(&pool)
        .await
        .unwrap();
    let (org, project, env) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    for (sql, ids) in [
        (
            "INSERT INTO organizations (id, name, slug) VALUES (?, 't', 't')",
            vec![org],
        ),
        (
            "INSERT INTO projects (id, org_id, name, slug) VALUES (?, ?, 't', 't')",
            vec![project, org],
        ),
        (
            "INSERT INTO environments (id, project_id, name, slug) VALUES (?, ?, 't', 't')",
            vec![env, project],
        ),
    ] {
        let mut q = sqlx::query(sql);
        for id in ids {
            q = q.bind(id.to_string());
        }
        q.execute(&pool).await.unwrap();
    }

    let crypto = crypto();
    let (enc, dec) = (crypto.clone(), crypto.clone());
    let db = SqliteBackend::new(
        pool.clone(),
        move |pt: &[u8], b: &SecretBinding| enc.encrypt(pt, b),
        move |v: &StoredValue<'_>, b: &SecretBinding| dec.decrypt(v, b),
    );

    // Bound writes, and a swap between them fails.
    let a = db
        .create_secret(write(env, "/", "a", "alpha"))
        .await
        .unwrap();
    let b = db
        .create_secret(write(env, "/", "b", "bravo"))
        .await
        .unwrap();
    db.update_secret(a.secret.id, write(env, "/", "a", "alpha-2"))
        .await
        .unwrap();
    assert_eq!(read(&db, env, "/", "a").await.as_deref(), Some("alpha-2"));
    sqlx::query(
        "UPDATE secret_versions SET
           encrypted_value = (SELECT encrypted_value FROM secret_versions WHERE secret_id = ?1),
           nonce = (SELECT nonce FROM secret_versions WHERE secret_id = ?1),
           dek_id = (SELECT dek_id FROM secret_versions WHERE secret_id = ?1)
         WHERE secret_id = ?2 AND version_num = 2",
    )
    .bind(b.secret.id.to_string())
    .bind(a.secret.id.to_string())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(read(&db, env, "/", "a").await, None);

    // A legacy secret, as an older release wrote it.
    let legacy_id = Uuid::new_v4();
    sqlx::query("INSERT INTO secrets (id, environment_id, name, path) VALUES (?, ?, 'old', '/')")
        .bind(legacy_id.to_string())
        .bind(env.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let kek: String = sqlx::query_scalar("SELECT id FROM kek_versions LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let e = crypto.encrypt_legacy(b"legacy value").unwrap();
    sqlx::query(
        "INSERT INTO data_encryption_keys (id, kek_version_id, encrypted_dek) VALUES (?, ?, ?)",
    )
    .bind(e.dek_id.to_string())
    .bind(&kek)
    .bind(&e.encrypted_dek)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO secret_versions (id, secret_id, version_num, dek_id, encrypted_value, nonce)
         VALUES (?, ?, 1, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(legacy_id.to_string())
    .bind(e.dek_id.to_string())
    .bind(&e.ciphertext)
    .bind(&e.nonce)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        read(&db, env, "/", "old").await.as_deref(),
        Some("legacy value")
    );

    let report = rebind::run_sqlite(&pool, &crypto).await.unwrap();
    assert_eq!(report.versions, 1, "{report:?}");
    let aad: i64 =
        sqlx::query_scalar("SELECT aad_version FROM secret_versions WHERE secret_id = ?")
            .bind(legacy_id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(aad, AAD_V1 as i64);
    assert_eq!(
        read(&db, env, "/", "old").await.as_deref(),
        Some("legacy value")
    );
    let gone: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM data_encryption_keys WHERE id = ?")
        .bind(e.dek_id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(gone, 0);
    assert_eq!(
        rebind::run_sqlite(&pool, &crypto).await.unwrap().versions,
        0
    );

    pool.close().await;
    let _ = std::fs::remove_file(file);
}
