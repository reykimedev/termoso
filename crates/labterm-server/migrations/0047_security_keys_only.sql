-- "Security keys only" accounts (docs/ACCOUNT_SECURITY_KEYS.md): sign-in and
-- step-up take only a hardware security key. A recovery-phrase reset then
-- waits (recovery_ready_at) and can be cancelled from any signed-in device or
-- with the code from the email (recovery_cancel_hash).
ALTER TABLE users
    ADD COLUMN security_keys_only boolean NOT NULL DEFAULT false,
    ADD COLUMN recovery_ready_at timestamptz,
    ADD COLUMN recovery_cancel_hash text;
