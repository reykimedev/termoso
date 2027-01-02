//! Signed membership logs of team vaults (docs/decisions/0004-team-vault-key-log.md).
//!
//! A team vault can move its key to the machinery collections use: a signed,
//! hash-chained log (`labterm_crypto::memberlog`, scope `KeyScope::vault`)
//! and scoped-key envelopes from a manager the log names
//! (`labterm_crypto::grant`). Entries are opaque JSON here, as for
//! collections. The anonymous sealed keys in `vault_members` stay alongside
//! for clients that don't read logs yet.

use uuid::Uuid;

use crate::collection::KeyGrant;
use crate::schema;
use crate::vault::RotateVaultKeyRequest;

schema! {
    /// `GET /vaults/{id}/member-log`.
    pub struct VaultMemberLog {
        /// Every entry, oldest first.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub entries: Vec<serde_json::Value>,
        /// The vault's `key_version` is `base + ` the log's key version.
        pub base: i32,
    }
}

schema! {
    /// One vault with a log, in `GET /vault-member-logs`.
    pub struct VaultLogHead {
        /// Vault.
        pub vault_id: Uuid,
        /// See [`VaultMemberLog::base`].
        pub base: i32,
        /// `seq` of the newest entry.
        pub head_seq: i64,
    }
}

schema! {
    /// `GET /vault-member-logs`: the caller's vaults that have a log.
    pub struct VaultLogHeads {
        /// One per vault.
        pub logs: Vec<VaultLogHead>,
    }
}

schema! {
    /// `POST /vaults/{id}/adopt`: give a team vault a log and rotate its key,
    /// in one transaction.
    pub struct AdoptVaultRequest {
        /// The whole new log: `Create` by the caller, the members, and as the
        /// last entry a `Rotate` to version 2.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub entries: Vec<serde_json::Value>,
        /// The vault's current key at log version 1, one per member: the
        /// proof that the caller holds it.
        pub proof_keys: Vec<KeyGrant>,
        /// The new key at log version 2, one per member.
        pub keys: Vec<KeyGrant>,
        /// The same rotation with anonymous sealed keys, for older clients.
        pub rotation: RotateVaultKeyRequest,
    }
}

schema! {
    /// `POST /vaults/{id}/member-log`: append entries other than `Rotate`,
    /// and hand out the current key to members the log names.
    pub struct AppendVaultLogRequest {
        /// New entries, following the current head.
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub entries: Vec<serde_json::Value>,
        /// Envelopes for the current version, sealed by the caller (a manager).
        #[serde(default)]
        pub keys: Vec<KeyGrant>,
    }
}

schema! {
    /// `POST /vaults/{id}/member-log/rotate`: rotate a vault that has a log.
    pub struct RotateVaultLogRequest {
        /// The signed `Rotate` entry for the next version.
        #[cfg_attr(feature = "openapi", schema(value_type = Object))]
        pub entry: serde_json::Value,
        /// The new key for every member who stays.
        pub keys: Vec<KeyGrant>,
        /// The same rotation with anonymous sealed keys, for older clients.
        pub rotation: RotateVaultKeyRequest,
    }
}
