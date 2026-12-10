-- Bind stored ciphertext to the record it belongs to. See
-- migrations/0005_bind_ciphertext.sql: 0 = written before (no associated data),
-- 1 = bound to its record. Existing rows are re-encrypted at startup.
ALTER TABLE secret_versions ADD COLUMN aad_version INTEGER NOT NULL DEFAULT 0;
