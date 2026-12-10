-- See migrations/0011_email_case_insensitive.sql. Lookups by lower(email); not
-- unique here, since SQLite cannot pick at migration time and its demo database
-- holds no logins.
CREATE INDEX idx_users_email_lower ON users (lower(email));
