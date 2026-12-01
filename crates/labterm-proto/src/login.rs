//! SSH login grants: the signed login grant log of a vault, members' signed
//! SSH ID key lists, enrolled hosts and the answer a host gets at login.
//!
//! Log entries, checkpoints and key lists are opaque JSON here: they are
//! `labterm_crypto::loginlog` values, signed by managers and members and
//! verified by every client, by `labterm-keys` on the host and, as a
//! consistency check, by the server.

use uuid::Uuid;

use crate::schema;

/// Most log entries per append.
pub const MAX_LOGIN_APPEND: usize = 100;
/// Most entries in one vault's login log.
pub const MAX_LOGIN_LOG_LEN: usize = 10_000;
/// Most bytes of one serialized log entry, checkpoint or key list.
pub const MAX_LOGIN_ITEM_BYTES: usize = 64 << 10;
/// How long an enrollment code works.
pub const ENROLL_CODE_SECS: i64 = 3600;

schema! {
    /// `GET /vaults/{id}/login-log`
    pub struct LoginLog {
        /// Every entry, in order.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub entries: Vec<serde_json::Value>,
        /// The newest checkpoint of each manager.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub checkpoints: Vec<serde_json::Value>,
    }
}

schema! {
    /// `POST /vaults/{id}/login-log`: append signed entries (the first call
    /// sends the genesis entry).
    pub struct AppendLoginLogRequest {
        /// New entries, following the current head, all signed by the caller.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub entries: Vec<serde_json::Value>,
    }
}

schema! {
    /// `POST /vaults/{id}/login-log/checkpoints`
    pub struct PutCheckpointRequest {
        /// A checkpoint signed by the caller, a manager in the log.
        #[cfg_attr(feature = "openapi", schema(value_type = Object))]
        pub checkpoint: serde_json::Value,
    }
}

schema! {
    /// `PUT /account/sshid/key-list`
    pub struct PutKeyListRequest {
        /// The caller's key list, signed with the account signing key. Every
        /// key must be one the account publishes now.
        #[cfg_attr(feature = "openapi", schema(value_type = Object))]
        pub key_list: serde_json::Value,
    }
}

schema! {
    /// `POST /vaults/{id}/hosts/enroll` response. The code is shown once.
    pub struct EnrollHostResponse {
        /// Enrolled host id, for the host-labels entry and the host.
        pub host_id: Uuid,
        /// One-time code the host exchanges for its token.
        pub code: String,
        /// Seconds the code works for.
        pub expires_in: i64,
    }
}

schema! {
    /// `POST /hosts/enroll/redeem`
    pub struct RedeemEnrollmentRequest {
        /// The one-time code from the setup snippet.
        pub code: String,
    }
}

schema! {
    /// Response to [`RedeemEnrollmentRequest`]: the host's read token,
    /// returned once.
    pub struct RedeemEnrollmentResponse {
        /// Enrolled host id.
        pub host_id: Uuid,
        /// Vault whose login log the host follows.
        pub vault_id: Uuid,
        /// Bearer token for `GET /hosts/{id}/keys`.
        pub token: String,
    }
}

schema! {
    /// `GET /hosts/{id}/keys?user=&after=`: what a host needs to decide one
    /// login. All of it is checked on the host; the server can withhold or
    /// remove, never add.
    pub struct HostKeysResponse {
        /// Log entries after the host's cursor (`after`), or all of them.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub entries: Vec<serde_json::Value>,
        /// The newest checkpoint of each manager.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub checkpoints: Vec<serde_json::Value>,
        /// Signed key lists of the people grants on this host name.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
        pub key_lists: Vec<serde_json::Value>,
        /// Keys those people publish right now (`<type> <base64>`).
        pub live: Vec<String>,
    }
}
