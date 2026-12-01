-- SSH login grants (docs: "SSH login grants in vault policies"). The server
-- stores what managers and members signed and answers enrolled hosts; it
-- never signs anything itself. Hosts verify every answer.

-- One row per vault with a login grant log, locked while appending.
CREATE TABLE login_logs (
    vault_id    uuid PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Signed, hash-chained login grant log, written only by managers' clients
-- (and host owners' clients for approvals).
CREATE TABLE login_log (
    vault_id    uuid NOT NULL REFERENCES login_logs(vault_id) ON DELETE CASCADE,
    seq         bigint NOT NULL,
    entry       jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, seq)
);

-- Newest checkpoint of each manager.
CREATE TABLE login_checkpoints (
    vault_id    uuid NOT NULL REFERENCES login_logs(vault_id) ON DELETE CASCADE,
    author      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    signed_at   bigint NOT NULL,
    checkpoint  jsonb NOT NULL,
    PRIMARY KEY (vault_id, author)
);

-- Each account's newest signed SSH ID key list.
CREATE TABLE ssh_id_key_lists (
    user_id     uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    version     bigint NOT NULL,
    key_list    jsonb NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Hosts enrolled for a vault's login grants. The one-time code becomes the
-- read token; only hashes are stored.
CREATE TABLE enrolled_hosts (
    id               uuid PRIMARY KEY,
    vault_id         uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    code_hash        text,
    code_expires_at  timestamptz,
    token_hash       text,
    created_by       uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz,
    revoked_at       timestamptz
);
CREATE INDEX enrolled_hosts_vault_idx ON enrolled_hosts (vault_id);
CREATE UNIQUE INDEX enrolled_hosts_code_idx ON enrolled_hosts (code_hash) WHERE code_hash IS NOT NULL;
