ALTER TABLE vault_records DROP CONSTRAINT vault_records_vault_id_fkey;
ALTER TABLE vault_headers DROP CONSTRAINT vault_headers_vault_id_key;
ALTER TABLE vault_headers ADD CONSTRAINT vault_headers_account_vault_unique UNIQUE (account_id, vault_id);
ALTER TABLE vault_records ADD CONSTRAINT vault_records_account_vault_fkey
    FOREIGN KEY (account_id, vault_id) REFERENCES vault_headers(account_id, vault_id);
