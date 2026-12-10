-- Mirrors migrations/0010_api_key_scopes.sql (API keys are Postgres-only today).
ALTER TABLE api_keys ADD COLUMN scoped INTEGER NOT NULL DEFAULT 0;
