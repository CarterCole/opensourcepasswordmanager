-- API key scopes are enforced for keys created from now on.
--
-- api_keys.scopes has existed since 0001, but nothing read it, so a key may hold
-- strings (such as "secrets:read") that never limited it. Enforcing them now would
-- take access away from working keys, so only keys created with enforced scopes
-- are marked; every existing key keeps behaving as its role says.
ALTER TABLE api_keys ADD COLUMN scoped BOOLEAN NOT NULL DEFAULT FALSE;
