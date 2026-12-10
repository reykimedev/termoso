-- CNSA 2.0 step 4 (docs/CNSA2.md): which suite a vault's keys use.
-- 1 = X25519 sealed boxes, 2 = ML-KEM-1024 sealed keys bound to the vault id.
ALTER TABLE vaults
    ADD COLUMN suite smallint NOT NULL DEFAULT 1 CHECK (suite IN (1, 2));
