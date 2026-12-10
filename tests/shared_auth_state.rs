//! The sign-in throttle and TOTP replay record are shared by every instance.
//!
//! Each test opens two connection pools to one database, standing in for two
//! servers behind a load balancer, and checks that attempts and used codes on one
//! count on the other, including when requests race.
//!
//! Needs a scratch Postgres: set `TEST_DATABASE_URL` (the tests skip without it).
use opensourcepasswordmanager::{api::native::ratelimit, auth::TotpService};
use sqlx::PgPool;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

/// Two pools to the scratch database, migrated; `None` to skip.
async fn two_servers() -> Option<(PgPool, PgPool)> {
    let Ok(db) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping the shared auth state test");
        return None;
    };
    let a = PgPool::connect(&db).await.unwrap();
    sqlx::migrate!("./migrations").run(&a).await.unwrap();
    let b = PgPool::connect(&db).await.unwrap();
    Some((a, b))
}

fn unique_key(what: &str) -> String {
    format!("test:{what}:{}", Uuid::new_v4())
}

#[tokio::test]
async fn attempts_on_one_server_count_on_the_other() {
    let Some((a, b)) = two_servers().await else {
        return;
    };
    let key = unique_key("spread");
    // Alternate servers: the budget is one budget, not one per server.
    for i in 0..ratelimit::MAX_ATTEMPTS {
        let pool = if i % 2 == 0 { &a } else { &b };
        assert_eq!(
            ratelimit::check_and_record(pool, &key).await.unwrap(),
            Ok(())
        );
    }
    for pool in [&a, &b] {
        let retry = ratelimit::check_and_record(pool, &key)
            .await
            .unwrap()
            .expect_err("locked out on both servers");
        assert!(
            retry > ratelimit::LOCKOUT.as_secs() - 5 && retry <= ratelimit::LOCKOUT.as_secs(),
            "Retry-After {retry}"
        );
    }

    // A success on one server clears the key for both.
    ratelimit::reset(&a, &key).await;
    assert_eq!(ratelimit::check_and_record(&b, &key).await.unwrap(), Ok(()));
    ratelimit::reset(&b, &key).await;
}

#[tokio::test]
async fn racing_attempts_are_each_counted() {
    let Some((a, b)) = two_servers().await else {
        return;
    };
    let key = unique_key("race");
    let tries: Vec<_> = (0..40)
        .map(|i| {
            let pool = if i % 2 == 0 { a.clone() } else { b.clone() };
            let key = key.clone();
            tokio::spawn(async move { ratelimit::check_and_record(&pool, &key).await.unwrap() })
        })
        .collect();
    let mut allowed = 0;
    for t in tries {
        if t.await.unwrap().is_ok() {
            allowed += 1;
        }
    }
    assert_eq!(
        allowed,
        ratelimit::MAX_ATTEMPTS,
        "exactly the budget gets through"
    );
    ratelimit::reset(&a, &key).await;
}

#[tokio::test]
async fn windows_and_lockouts_end_and_stale_rows_are_purged() {
    let Some((a, b)) = two_servers().await else {
        return;
    };
    let hash = |k: &str| {
        use sha2::Digest;
        sha2::Sha256::digest(k.as_bytes()).to_vec()
    };

    // A full window that has passed: counting starts again.
    let old = unique_key("old-window");
    for _ in 0..ratelimit::MAX_ATTEMPTS {
        ratelimit::check_and_record(&a, &old)
            .await
            .unwrap()
            .unwrap();
    }
    sqlx::query(
        "UPDATE auth_throttle SET window_start = window_start - interval '2 minutes',
                expires_at = expires_at - interval '2 minutes' WHERE key_hash = $1",
    )
    .bind(hash(&old))
    .execute(&a)
    .await
    .unwrap();
    assert_eq!(ratelimit::check_and_record(&b, &old).await.unwrap(), Ok(()));
    let attempts: i32 =
        sqlx::query_scalar("SELECT attempts FROM auth_throttle WHERE key_hash = $1")
            .bind(hash(&old))
            .fetch_one(&a)
            .await
            .unwrap();
    assert_eq!(attempts, 1);

    // A lockout that has ended: let in, with a fresh count.
    let locked = unique_key("ended-lock");
    for _ in 0..=ratelimit::MAX_ATTEMPTS {
        let _ = ratelimit::check_and_record(&a, &locked).await.unwrap();
    }
    assert!(ratelimit::check_and_record(&b, &locked)
        .await
        .unwrap()
        .is_err());
    sqlx::query(
        "UPDATE auth_throttle SET window_start = now() - interval '10 minutes',
                locked_until = now() - interval '1 second',
                expires_at = now() - interval '1 second' WHERE key_hash = $1",
    )
    .bind(hash(&locked))
    .execute(&a)
    .await
    .unwrap();
    assert_eq!(
        ratelimit::check_and_record(&b, &locked).await.unwrap(),
        Ok(())
    );

    // Purge: a row past its expiry goes, a live one and a locked one stay.
    let stale = unique_key("stale");
    let live = unique_key("live");
    let held = unique_key("held");
    ratelimit::check_and_record(&a, &stale)
        .await
        .unwrap()
        .unwrap();
    ratelimit::check_and_record(&a, &live)
        .await
        .unwrap()
        .unwrap();
    for _ in 0..=ratelimit::MAX_ATTEMPTS {
        let _ = ratelimit::check_and_record(&a, &held).await.unwrap();
    }
    // The lock outlasts the window it was set in.
    sqlx::query(
        "UPDATE auth_throttle SET window_start = window_start - interval '2 minutes'
         WHERE key_hash = $1",
    )
    .bind(hash(&held))
    .execute(&a)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE auth_throttle SET window_start = now() - interval '2 minutes',
                expires_at = now() - interval '1 minute' WHERE key_hash = $1",
    )
    .bind(hash(&stale))
    .execute(&a)
    .await
    .unwrap();
    assert!(ratelimit::purge_expired(&b).await.unwrap() >= 1);
    let left: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT key_hash FROM auth_throttle WHERE key_hash = ANY($1)")
            .bind(vec![hash(&stale), hash(&live), hash(&held)])
            .fetch_all(&a)
            .await
            .unwrap();
    assert!(!left.contains(&hash(&stale)), "stale row purged");
    assert!(left.contains(&hash(&live)), "live row kept");
    assert!(left.contains(&hash(&held)), "locked row kept");
    assert!(ratelimit::check_and_record(&b, &held)
        .await
        .unwrap()
        .is_err());

    for k in [&old, &locked, &live, &held] {
        ratelimit::reset(&a, k).await;
    }
}

async fn make_user(pool: &PgPool) -> Uuid {
    let org: Uuid = sqlx::query_scalar(
        "INSERT INTO organizations (name, slug) VALUES ('default', 'default')
         ON CONFLICT (slug) DO UPDATE SET name = 'default' RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query_scalar("INSERT INTO users (org_id, email) VALUES ($1, $2) RETURNING id")
        .bind(org)
        .bind(format!("{}@replay.test", Uuid::new_v4()))
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_totp_code_works_once_across_servers() {
    let Some((a, b)) = two_servers().await else {
        return;
    };
    let (alice, bob) = (make_user(&a).await, make_user(&a).await);
    let secret = TotpService::generate_secret();
    let t = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        Secret::Encoded(secret.clone()).to_bytes().unwrap(),
        None,
        "me".into(),
    )
    .unwrap();
    let now = t.generate_current().unwrap();
    let earlier = t.generate(t.next_step_current().unwrap() - 2 * 30);

    // The same code sent to both servers at once, many times over: one use only.
    let tries: Vec<_> = (0..20)
        .map(|i| {
            let pool = if i % 2 == 0 { a.clone() } else { b.clone() };
            let (secret, code) = (secret.clone(), now.clone());
            tokio::spawn(async move {
                TotpService::verify_once(&pool, alice, &secret, &code, "me")
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut accepted = 0;
    for t in tries {
        if t.await.unwrap() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 1, "a code is accepted exactly once");

    // An older code is no good once a newer one has been used, on either server...
    for pool in [&a, &b] {
        assert!(
            !TotpService::verify_once(pool, alice, &secret, &earlier, "me")
                .await
                .unwrap()
        );
    }
    // ...but someone else's use does not spend it.
    assert!(TotpService::verify_once(&b, bob, &secret, &now, "me")
        .await
        .unwrap());
}
