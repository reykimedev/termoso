-- labterm keyd (docs/KEYD.md): a headless device on an automation host that
-- reads one suite 2 team vault and nothing else. It is a row in `bridges`
-- with kind 'keyd'; its public_key is an ML-KEM-1024 key and its token may
-- only pull and read /bridge/me (never push, never act as a gateway).
ALTER TABLE bridges
    ADD COLUMN kind text NOT NULL DEFAULT 'bridge' CHECK (kind IN ('bridge', 'keyd'));
