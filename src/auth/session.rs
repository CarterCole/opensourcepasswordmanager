//! JWT session tokens.
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String, // user UUID
    pub org: String, // org UUID
    pub email: String,
    pub roles: Vec<String>,
    pub exp: usize,
    pub iat: usize,
    /// true if 2FA has been satisfied (or not enrolled)
    pub two_fa_verified: bool,
    /// Namespace the token was issued in ("" = root). Grants access to that
    /// namespace and its descendants only.
    #[serde(default)]
    pub ns: String,
}

pub struct SessionService {
    encoding: EncodingKey,
    decoding: DecodingKey,
}

impl SessionService {
    pub fn from_secret(secret: &str) -> Self {
        Self {
            encoding: EncodingKey::from_secret(secret.as_bytes()),
            decoding: DecodingKey::from_secret(secret.as_bytes()),
        }
    }

    pub fn issue(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        email: &str,
        roles: Vec<String>,
        two_fa_verified: bool,
        ttl_seconds: i64,
    ) -> Result<String> {
        self.issue_in_namespace(
            user_id,
            org_id,
            email,
            roles,
            two_fa_verified,
            ttl_seconds,
            "",
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_in_namespace(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        email: &str,
        roles: Vec<String>,
        two_fa_verified: bool,
        ttl_seconds: i64,
        namespace: &str,
    ) -> Result<String> {
        let now = Utc::now();
        let claims = Claims {
            sub: user_id.to_string(),
            org: org_id.to_string(),
            email: email.to_string(),
            roles,
            iat: now.timestamp() as usize,
            exp: (now + Duration::seconds(ttl_seconds)).timestamp() as usize,
            two_fa_verified,
            ns: namespace.to_string(),
        };
        let token = encode(&Header::default(), &claims, &self.encoding)?;
        Ok(token)
    }

    pub fn validate(&self, token: &str) -> Result<Claims> {
        let data = decode::<Claims>(token, &self.decoding, &Validation::default())?;
        Ok(data.claims)
    }
}

/// True if a session or token issued at `issued_at` (seconds since the epoch) was made
/// no later than `cut_off`, so the cut-off ends it. A session made in the very second
/// of a cut-off is ended too: its person just signs in again.
pub fn issued_before(issued_at: usize, cut_off: DateTime<Utc>) -> bool {
    i64::try_from(issued_at).map_or(true, |t| t <= cut_off.timestamp())
}

/// Whether the principal behind a session or created token may still act.
///
/// A JWT is self-contained, so by itself it would keep working until it expired,
/// even after its user was deactivated or the API key that made it was revoked.
/// `sub` is the user who signed in, or the user or API key that created the token.
/// When it names one of those, that one must still be active (for a key: neither
/// revoked nor expired). A `sub` that names neither (a token made with the dev root
/// token) has nothing to revoke and passes. A user whose folder grants changed has a
/// cut-off, and any session or token issued before it is refused. `issued_at` is the
/// token's `iat`. Anything we cannot check fails closed.
pub async fn subject_is_live(pool: &sqlx::PgPool, sub: &str, issued_at: usize) -> bool {
    use sqlx::Row;
    let Ok(id) = Uuid::parse_str(sub) else {
        return false;
    };
    let row = sqlx::query(
        "SELECT (SELECT is_active FROM users WHERE id = $1) AS user_active,
                (SELECT revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())
                   FROM api_keys WHERE id = $1) AS key_live,
                (SELECT valid_after FROM session_cutoffs WHERE user_id = $1) AS valid_after",
    )
    .bind(id)
    .fetch_one(pool)
    .await;
    match row {
        Ok(r) => {
            let user_active: Option<bool> = r.try_get("user_active").unwrap_or(Some(false));
            let key_live: Option<bool> = r.try_get("key_live").unwrap_or(Some(false));
            let Ok(valid_after) = r.try_get::<Option<DateTime<Utc>>, _>("valid_after") else {
                return false;
            };
            let cut_off = valid_after.is_some_and(|t| issued_before(issued_at, t));
            user_active != Some(false) && key_live != Some(false) && !cut_off
        }
        Err(e) => {
            tracing::error!("cannot check whether token subject {id} is still active: {e}");
            false
        }
    }
}

#[cfg(test)]
mod cut_off_tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn sessions_issued_up_to_a_cut_off_end_and_later_ones_do_not() {
        let cut = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        assert!(issued_before(1_699_999_999, cut));
        assert!(issued_before(1_700_000_000, cut));
        assert!(!issued_before(1_700_000_001, cut));
        // A value too large to be a timestamp is treated as ended, not kept.
        assert!(issued_before(usize::MAX, cut));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn test_service() -> SessionService {
        SessionService::from_secret("super-secret-test-key")
    }

    fn sample_claims(ttl: i64) -> (Uuid, Uuid, String, Vec<String>, bool, i64) {
        let user_id = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let org_id = Uuid::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        (
            user_id,
            org_id,
            "test@example.com".into(),
            vec!["admin".into()],
            true,
            ttl,
        )
    }

    #[test]
    fn issue_and_validate_roundtrip() {
        let svc = test_service();
        let (uid, oid, email, roles, tfa, ttl) = sample_claims(3600);
        let token = svc
            .issue(uid, oid, &email, roles.clone(), tfa, ttl)
            .unwrap();
        let claims = svc.validate(&token).unwrap();
        assert_eq!(claims.sub, uid.to_string());
        assert_eq!(claims.org, oid.to_string());
        assert_eq!(claims.email, email);
        assert_eq!(claims.roles, roles);
        assert!(claims.two_fa_verified);
    }

    #[test]
    fn tampered_token_fails_validate() {
        let svc = test_service();
        let (uid, oid, email, roles, tfa, ttl) = sample_claims(3600);
        let mut token = svc.issue(uid, oid, &email, roles, tfa, ttl).unwrap();
        // Corrupt the signature portion (last segment)
        token.push_str("TAMPERED");
        assert!(svc.validate(&token).is_err(), "tampered token should fail");
    }

    #[test]
    fn expired_token_fails_validate() {
        let svc = test_service();
        let (uid, oid, email, roles, tfa, _) = sample_claims(0);
        // Use a large negative TTL (well past the 60-second leeway jsonwebtoken applies)
        let token = svc.issue(uid, oid, &email, roles, tfa, -7200).unwrap();
        assert!(svc.validate(&token).is_err(), "expired token should fail");
    }

    #[test]
    fn wrong_secret_fails_validate() {
        let svc1 = test_service();
        let svc2 = SessionService::from_secret("completely-different-secret");
        let (uid, oid, email, roles, tfa, ttl) = sample_claims(3600);
        let token = svc1.issue(uid, oid, &email, roles, tfa, ttl).unwrap();
        assert!(
            svc2.validate(&token).is_err(),
            "token signed with different secret should fail"
        );
    }
}
