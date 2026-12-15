-- Vault settings without a verifier cannot be unlocked by the new client flow.
-- Remove existing encrypted vault data so each account can create a fresh vault.
DELETE FROM records;
DELETE FROM vault_settings;

ALTER TABLE vault_settings
    ADD COLUMN verifier_ciphertext_base64 TEXT NOT NULL,
    ADD COLUMN verifier_nonce_base64 TEXT NOT NULL,
    ADD COLUMN verifier_format_version SMALLINT NOT NULL;
