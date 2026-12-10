//! Vaults: encrypted containers for entities, personal or shared with a team.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::schema;

schema! {
    /// Vault kind.
    #[derive(Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum VaultKind {
        /// Owned by a single user; cannot be shared.
        Personal,
        /// Owned by a team.
        Team,
    }
}

schema! {
    /// Role of a user inside a vault.
    #[derive(Copy, PartialEq, Eq, PartialOrd, Ord)]
    #[serde(rename_all = "snake_case")]
    pub enum VaultRole {
        /// Read-only access to entities.
        Viewer,
        /// Can create / edit / delete entities.
        Editor,
        /// Editor + manage members and settings.
        Manager,
    }
}

impl VaultRole {
    /// Whether this role may write entities.
    pub fn can_write(self) -> bool {
        matches!(self, VaultRole::Editor | VaultRole::Manager)
    }

    /// Whether this role may manage members.
    pub fn can_manage(self) -> bool {
        matches!(self, VaultRole::Manager)
    }
}

schema! {
    /// A vault visible to the requesting user.
    pub struct Vault {
        /// Id.
        pub id: Uuid,
        /// Kind.
        pub kind: VaultKind,
        /// Owning team (team vaults only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub team_id: Option<Uuid>,
        /// Name (plaintext – visible to team admins).
        pub name: String,
        /// Created.
        #[serde(with = "crate::timestamp::serde")]
        pub created_at: OffsetDateTime,
        /// The requesting user's role.
        pub my_role: VaultRole,
        /// Vault key sealed to the requesting user's public key. `None` while a
        /// team admin has not yet sealed the key for this user (see
        /// `GET /teams/{id}/pending-keys`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sealed_key: Option<String>,
        /// Current key version (bumped on rotation).
        pub key_version: i32,
        /// Team vaults only: every member's client records sessions to hosts
        /// of this vault and uploads them for the team (encrypted with the
        /// vault key, so the server still sees nothing).
        #[serde(default)]
        pub session_logging: bool,
        /// Team vaults only: the team's first vault. It cannot be deleted
        /// (only renamed), so a team always keeps at least one vault.
        #[serde(default)]
        pub is_default: bool,
        /// Tile colour (`#rrggbb`) chosen by a vault manager; see [`crate::style`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub color: Option<String>,
        /// Icon: a built-in id or a `custom:data:` image; see [`crate::style`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub icon: Option<String>,
        /// Crypto suite of the vault's keys (`docs/CNSA2.md`): 1 = X25519
        /// sealed boxes, 2 = ML-KEM-1024. Every sealed copy of a suite 2
        /// vault key is suite 2, so members need suite 2 account keys.
        #[serde(default = "suite_one")]
        pub suite: u8,
    }
}

/// Vaults from servers that predate suites are suite 1.
pub fn suite_one() -> u8 {
    1
}

schema! {
    /// `GET /vaults`
    pub struct VaultList {
        /// Vaults.
        pub vaults: Vec<Vault>,
    }
}

schema! {
    /// A vault key sealed for a specific user.
    pub struct SealedKeyFor {
        /// Recipient.
        pub user_id: Uuid,
        /// Sealed box (base64).
        pub sealed_key: String,
    }
}

schema! {
    /// `POST /teams/{team_id}/vaults`
    pub struct CreateVaultRequest {
        /// Id chosen by the client. Required for a suite 2 vault, whose
        /// sealed keys are bound to the vault id; the server picks one
        /// otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<Uuid>,
        /// Name.
        pub name: String,
        /// Initial members with sealed keys. Must include the creator.
        pub members: Vec<VaultMemberUpsert>,
    }
}

schema! {
    /// `PATCH /vaults/{id}`
    pub struct UpdateVaultRequest {
        /// New name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// Turn team session logging on/off (manager; team vaults only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_logging: Option<bool>,
        /// New tile colour (`#rrggbb`); an empty string clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub color: Option<String>,
        /// New icon (built-in id or `custom:data:` image); an empty string clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub icon: Option<String>,
    }
}

schema! {
    /// Member of a vault.
    pub struct VaultMember {
        /// User id.
        pub user_id: Uuid,
        /// Email.
        pub email: String,
        /// Display name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub display_name: Option<String>,
        /// Profile picture tag (see `UserProfile::avatar`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub avatar: Option<String>,
        /// Role.
        pub role: VaultRole,
        /// Key version the member's sealed key corresponds to.
        pub key_version: i32,
        /// The member has no sealed key yet (needs a manager to seal it).
        pub pending: bool,
        /// Their public key (so a manager can seal the vault key).
        pub public_key: String,
        /// Their ML-KEM-1024 key (base64), once their account has suite 2
        /// keys: suite 2 vault keys are sealed to it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kem_public_key: Option<String>,
        /// Their Ed25519 signing key (base64), once their client published it.
        /// Pin it together with `public_key` and compare fingerprints.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sign_public_key: Option<String>,
        /// Proof that the holder of `sign_public_key` bound it to this account
        /// and `public_key`; clients verify it themselves.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sign_key_proof: Option<String>,
        /// Their ML-DSA-87 key and the binding proof of all four keys, once
        /// their account has suite 2 keys. Clients check the proof before
        /// they name the keys in a signed log or seal to `kem_public_key`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suite2: Option<Suite2Published>,
        /// Added.
        #[serde(with = "crate::timestamp::serde")]
        pub added_at: OffsetDateTime,
    }
}

schema! {
    /// The suite 2 half of an account's published identity
    /// (`labterm_crypto::suite2::AccountIdentity2`), with its binding proof.
    pub struct Suite2Published {
        /// ML-DSA-87 verifying key (base64, 2592 bytes).
        pub sign_public: String,
        /// Ed25519 half of the binding proof (base64, 64 bytes).
        pub proof_ed25519: String,
        /// ML-DSA-87 half of the binding proof (base64, 4627 bytes).
        pub proof_ml_dsa: String,
    }
}

schema! {
    /// `GET /vaults/{id}/members`
    pub struct VaultMemberList {
        /// Members (one page when `limit` was given).
        pub members: Vec<VaultMember>,
        /// Members of the vault.
        #[serde(default)]
        pub total: i64,
    }
}

schema! {
    /// `PUT /vaults/{id}/members/{user_id}` – add or update a member.
    pub struct VaultMemberUpsert {
        /// User (must be a team member).
        pub user_id: Uuid,
        /// Role.
        pub role: VaultRole,
        /// Vault key sealed to this user's public key.
        pub sealed_key: String,
    }
}

schema! {
    /// `POST /vaults/{id}/rotate` – install a new vault key after removing a member.
    /// Clients must then re-encrypt and push every entity with the new `key_version`.
    pub struct RotateVaultKeyRequest {
        /// Expected current version (optimistic concurrency).
        pub base_key_version: i32,
        /// New key sealed for every remaining member.
        pub members: Vec<SealedKeyFor>,
    }
}

schema! {
    /// `PUT /vaults/{id}/my-key` – replace the caller's own sealed copy of the
    /// current vault key (same `key_version`, same key) — used to upgrade an
    /// anonymous sealed box to a self-authenticated one. Never grants access:
    /// the caller must already hold a sealed key for this version.
    pub struct ResealMyKeyRequest {
        /// Expected current version (optimistic concurrency).
        pub key_version: i32,
        /// The current key, sealed to the caller's own public key.
        pub sealed_key: String,
    }
}

schema! {
    /// Response to rotation.
    pub struct RotateVaultKeyResponse {
        /// New key version.
        pub key_version: i32,
    }
}

schema! {
    /// Where a vault lock wrapper's secret comes from (`docs/VAULT_LOCKS.md`).
    #[derive(Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum VaultLockWrapperKind {
        /// A FIDO2 security key's `hmac-secret` (or WebAuthn PRF) answer.
        SecurityKey,
        /// A 24-word lock recovery code.
        RecoveryCode,
    }
}

schema! {
    /// One wrapper of a vault lock key. Ciphertext and metadata only: the
    /// server can't open it.
    pub struct VaultLockWrapper {
        /// Entry id (bound into the wrapper).
        pub id: Uuid,
        /// Kind.
        pub kind: VaultLockWrapperKind,
        /// Name the member gave it ("YubiKey 5C").
        pub name: String,
        /// FIDO2 credential id (base64url); none for a recovery code.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credential_id: Option<String>,
        /// Relying party of the credential: `labterm:unlock` for the apps, the
        /// Labterm Web host name for a browser credential.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rp_id: Option<String>,
        /// Salt sent to the security key (base64); empty for a recovery code.
        #[serde(default)]
        pub salt: String,
        /// Whether the key verified the user at enrolment (`hmac-secret`
        /// answers differ with and without).
        #[serde(default)]
        pub uv: bool,
        /// The lock key's seed, wrapped (`labterm_crypto::vault_lock`).
        pub wrapped: String,
        /// When it was added.
        #[serde(with = "crate::timestamp::serde")]
        pub created_at: OffsetDateTime,
    }
}

schema! {
    /// A member's lock on one vault: the public half of the lock key and its
    /// wrappers. The member's sealed vault key is sealed to `public_key`
    /// inside the account box.
    pub struct VaultLock {
        /// Vault.
        pub vault_id: Uuid,
        /// Member.
        pub user_id: Uuid,
        /// Lock public key (ML-KEM-1024, base64).
        pub public_key: String,
        /// The member's ML-DSA-87 signature over the lock public key, bound
        /// to vault and member (`labterm_crypto::vault_lock::sign_lock_public`).
        /// Sealers check it before sealing to `public_key`.
        pub public_key_signature: String,
        /// Wrappers of the lock private key; at least one.
        pub wrappers: Vec<VaultLockWrapper>,
        /// Last change.
        #[serde(with = "crate::timestamp::serde")]
        pub updated_at: OffsetDateTime,
    }
}
