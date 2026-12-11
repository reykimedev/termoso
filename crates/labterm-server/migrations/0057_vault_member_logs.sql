-- Signed membership logs for team vaults (docs/decisions/0004-team-vault-key-log.md).
-- Like collection_log / collection_keys: written only by managers' clients, replayed by
-- the server as a consistency check. A vault has a log once log_base is set.
ALTER TABLE vaults ADD COLUMN log_base int;

CREATE TABLE vault_log (
    vault_id    uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    seq         bigint NOT NULL,
    entry       jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, seq)
);

-- Vault keys sealed to members by a manager (scoped-key envelopes), per log version.
CREATE TABLE vault_log_keys (
    vault_id    uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    version     int NOT NULL,
    granted_by  uuid NOT NULL REFERENCES users(id),
    envelope    text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, user_id, version)
);
