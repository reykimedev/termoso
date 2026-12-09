-- CNSA 2.0 (suite 2) account keys, bound to the suite 1 keys by a proof signed
-- with both the Ed25519 and the ML-DSA-87 account key (docs/CNSA2.md).
-- Cleared with the other key columns when an account starts over.
ALTER TABLE users
    ADD COLUMN suite2_kem_public text,
    ADD COLUMN suite2_sign_public text,
    ADD COLUMN suite2_proof_ed25519 text,
    ADD COLUMN suite2_proof_ml_dsa text,
    ADD COLUMN suite2_fingerprint text;
