//! API Bridge: a headless client the user runs in their own infrastructure
//! (Docker) to create and delete hosts, groups and credentials from scripts.
//!
//! The bridge holds its own key pair; the cabinet seals the vault keys it may
//! use to that key. Everything the bridge writes is encrypted locally and
//! travels through the normal sync protocol, so the server keeps seeing
//! opaque blobs only. Its bearer token is a restricted session: sync plus
//! `GET /bridge/me`, nothing else.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::schema;
use crate::vault::{VaultKind, VaultRole};

/// Current on-disk format of the credentials file the cabinet hands out.
pub const CREDENTIALS_VERSION: u32 = 2;

/// Current format of a `labterm keyd` enrolment file.
pub const KEYD_ENROLMENT_VERSION: u32 = 1;

schema! {
    /// What a headless device is.
    #[derive(Copy, PartialEq, Eq, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum BridgeKind {
        /// API bridge: writes hosts and credentials, X25519 key.
        #[default]
        Bridge,
        /// `labterm keyd` on an automation host: reads one suite 2 team
        /// vault and nothing else, ML-KEM-1024 key, token for
        /// `POST /sync/pull` and `GET /bridge/me` only (docs/KEYD.md).
        Keyd,
    }
}

schema! {
    /// A vault a bridge may write to.
    pub struct BridgeVault {
        /// Vault id.
        pub vault_id: Uuid,
        /// Vault name (plaintext, same as `GET /vaults`).
        pub name: String,
        /// Kind.
        pub kind: VaultKind,
        /// Owning team (team vaults only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub team_id: Option<Uuid>,
        /// Role of the owning user in the vault (the bridge inherits it).
        pub role: VaultRole,
        /// Current key version of the vault.
        pub key_version: i32,
        /// Vault key sealed to the bridge's public key; `None` after a key
        /// rotation until someone with the new key re-seals it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sealed_key: Option<String>,
    }
}

schema! {
    /// A bridge as listed in the cabinet.
    pub struct Bridge {
        /// Id.
        pub id: Uuid,
        /// Label chosen when creating it.
        pub name: String,
        /// Bridge or keyd.
        #[serde(default)]
        pub kind: BridgeKind,
        /// The device row the bridge's session belongs to.
        pub device_id: Uuid,
        /// Public key (base64) vault keys are sealed to: X25519 for a
        /// bridge, ML-KEM-1024 for keyd.
        pub public_key: String,
        /// A bridge's ML-KEM-1024 key (base64), which suite 2 vault keys are
        /// sealed to (`docs/CNSA2.md`). `None` for bridges made before it:
        /// they only get suite 1 vaults.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kem_public_key: Option<String>,
        /// Vaults it may write to.
        pub vaults: Vec<BridgeVault>,
        /// Created.
        #[serde(with = "crate::timestamp::serde")]
        pub created_at: OffsetDateTime,
        /// Last request made with the bridge token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(with = "crate::timestamp::serde::option")]
        pub last_used_at: Option<OffsetDateTime>,
        /// Last IP seen (for the owner's review only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub last_ip: Option<String>,
        /// When the bridge's token stops working. `None` from servers before
        /// tokens expired, or when no live token is left.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(with = "crate::timestamp::serde::option")]
        pub token_expires_at: Option<OffsetDateTime>,
    }
}

schema! {
    /// `GET /account/bridges`
    pub struct BridgeList {
        /// Bridges owned by the caller.
        pub bridges: Vec<Bridge>,
    }
}

schema! {
    /// A vault key sealed to a bridge.
    pub struct BridgeVaultKey {
        /// Vault.
        pub vault_id: Uuid,
        /// Vault key sealed to the bridge: to its X25519 key for a suite 1
        /// vault, its ML-KEM-1024 key for a suite 2 vault.
        pub sealed_key: String,
    }
}

schema! {
    /// `POST /account/bridges`
    pub struct CreateBridgeRequest {
        /// Label.
        pub name: String,
        /// Bridge or keyd.
        #[serde(default)]
        pub kind: BridgeKind,
        /// Public key (base64), generated client-side: X25519 for a bridge,
        /// ML-KEM-1024 for keyd. The private half goes into the credentials
        /// or enrolment file and never reaches the server.
        pub public_key: String,
        /// A bridge's ML-KEM-1024 public key (base64), for suite 2 vaults;
        /// its seed goes into the credentials file. Not for keyd.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kem_public_key: Option<String>,
        /// Vaults the bridge may write to, with the key sealed to it.
        pub vaults: Vec<BridgeVaultKey>,
    }
}

schema! {
    /// `POST /account/bridges` response. `token` is shown exactly once.
    pub struct CreateBridgeResponse {
        /// The bridge.
        pub bridge: Bridge,
        /// Bearer token for the bridge (only sync + `GET /bridge/me`).
        pub token: String,
    }
}

schema! {
    /// `GET /bridge/me` — what a bridge learns about itself.
    pub struct BridgeSelf {
        /// Bridge id.
        pub id: Uuid,
        /// Label.
        pub name: String,
        /// Bridge or keyd.
        #[serde(default)]
        pub kind: BridgeKind,
        /// Owning user.
        pub user_id: Uuid,
        /// Device id the bridge session runs under (`updated_by_device`).
        pub device_id: Uuid,
        /// Vaults with keys sealed to the bridge.
        pub vaults: Vec<BridgeVault>,
        /// When the token this request used stops working (absent on older servers).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(with = "crate::timestamp::serde::option")]
        pub token_expires_at: Option<OffsetDateTime>,
    }
}

schema! {
    /// `POST /account/bridges/{id}/token` response: a new token for an API
    /// bridge, shown once. The bridge's earlier tokens stop working.
    pub struct RenewBridgeTokenResponse {
        /// The bridge, with the new expiry.
        pub bridge: Bridge,
        /// Bearer token for the bridge (only sync + `GET /bridge/me`).
        pub token: String,
    }
}

schema! {
    /// Credentials file (`labterm-bridge.json`) written by the cabinet and
    /// mounted into the bridge container.
    pub struct BridgeCredentials {
        /// File format version.
        pub version: u32,
        /// Server base URL.
        pub server: String,
        /// Bridge id.
        pub bridge_id: Uuid,
        /// Bridge private key (base64, X25519 secret).
        pub private_key: String,
        /// ML-KEM-1024 seed (`d ‖ z`, 64 bytes, base64) for suite 2 vaults.
        /// Version 2 files carry it; version 1 files predate it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kem_seed: Option<String>,
        /// Bearer token.
        pub token: String,
    }
}

schema! {
    /// A bridge running in `gateway` mode that the caller can tunnel through
    /// (`GET /gateways`).
    pub struct GatewayInfo {
        /// The bridge.
        pub id: Uuid,
        /// Bridge name as shown in the cabinet.
        pub name: String,
        /// Pinged within the last 90 s.
        pub online: bool,
        /// Last gateway ping.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(with = "crate::timestamp::serde::option")]
        pub seen_at: Option<OffsetDateTime>,
        /// Vaults the gateway holds that the caller can open too.
        pub vault_ids: Vec<Uuid>,
    }
}

schema! {
    /// `GET /gateways`.
    pub struct GatewayList {
        /// Gateways sharing a vault with the caller.
        pub gateways: Vec<GatewayInfo>,
    }
}

schema! {
    /// Enrolment file for `labterm keyd enrol`, made once by the cabinet.
    /// keyd seals it at rest and deletes the plain copy.
    pub struct KeydEnrolment {
        /// File format version ([`KEYD_ENROLMENT_VERSION`]).
        pub version: u32,
        /// Server base URL.
        pub server: String,
        /// keyd id (a row in `bridges` with kind `keyd`).
        pub keyd_id: Uuid,
        /// Bearer token: `POST /sync/pull` and `GET /bridge/me` only.
        pub token: String,
        /// ML-KEM-1024 seed (`d ‖ z`, 64 bytes, base64): the device's
        /// private key.
        pub kem_seed: String,
        /// The one vault keyd reads.
        pub vault_id: Uuid,
        /// Key version the commitment is for.
        pub key_version: i32,
        /// `labterm_crypto::sealed::vault_key_commitment` of that key,
        /// computed in the cabinet. keyd refuses any other key.
        pub key_commitment: String,
    }
}
