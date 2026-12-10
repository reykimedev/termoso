-- CNSA 2.0 step 4c (docs/CNSA2.md): a bridge gets an ML-KEM-1024 key next to
-- its X25519 key, so suite 2 vault keys can be sealed to it. NULL for
-- bridges made before it; they only get suite 1 vaults.
ALTER TABLE bridges ADD COLUMN kem_public_key text;
