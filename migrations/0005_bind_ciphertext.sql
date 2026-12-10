-- Bind stored ciphertext to the record it belongs to.
--
-- New values are encrypted with the record's identity as AES-GCM associated data
-- (see src/core/crypto.rs), so ciphertext copied into another row no longer
-- decrypts. aad_version says which format a row is in:
--   0  written before this change: no associated data (the default, so rows that an
--      older instance writes during a rolling upgrade are read correctly)
--   1  bound to its record
-- Existing rows are re-encrypted by the server at startup (src/core/rebind.rs), one
-- batch per transaction, so an interrupted pass leaves every row readable in one
-- format or the other, and the next start carries on.
ALTER TABLE secret_versions ADD COLUMN aad_version SMALLINT NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_secret_aad_version SMALLINT NOT NULL DEFAULT 0;

CREATE INDEX idx_versions_legacy_aad ON secret_versions(id) WHERE aad_version = 0;
