-- Email addresses sign in without regard to case (src/auth/email.rs,
-- find_login_account), so two accounts must not differ only in case.
--
-- A database made before this change may already hold such pairs. Refusing to
-- migrate would keep the server from starting, and merging or renaming accounts
-- here would guess which one is the real owner. So when pairs exist the index is
-- made non-unique (logins by either spelling are still served by an exact match,
-- and an ambiguous case-insensitive match is refused), the server logs a warning
-- at every start, and once an administrator has renamed or deactivated the
-- duplicates the next start makes the index unique (src/auth/email.rs,
-- enforce_unique_emails).
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM users GROUP BY lower(email) HAVING COUNT(*) > 1
    ) THEN
        RAISE WARNING 'users: some email addresses differ only in case; '
            'the lower(email) index is not unique until they are resolved';
        CREATE INDEX idx_users_email_lower ON users (lower(email));
    ELSE
        CREATE UNIQUE INDEX idx_users_email_lower ON users (lower(email));
    END IF;
END $$;
