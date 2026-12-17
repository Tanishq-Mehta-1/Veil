DROP TABLE records;
DROP TABLE vault_settings;

CREATE TABLE vault_headers (
    account_id BIGINT PRIMARY KEY REFERENCES accounts(id),
    vault_id VARCHAR(22) NOT NULL UNIQUE,
    revision BIGINT NOT NULL DEFAULT 1,
    header_json TEXT NOT NULL
);

CREATE TABLE vault_records (
    account_id BIGINT NOT NULL REFERENCES accounts(id),
    record_id VARCHAR(22) NOT NULL,
    vault_id VARCHAR(22) NOT NULL REFERENCES vault_headers(vault_id),
    revision BIGINT NOT NULL DEFAULT 1,
    nonce VARCHAR(32) NOT NULL,
    ciphertext TEXT NOT NULL,
    PRIMARY KEY (account_id, record_id)
);
