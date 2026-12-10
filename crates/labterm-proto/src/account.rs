//! Account profile, keys and settings.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::schema;

schema! {
    /// Public profile of the authenticated user.
    pub struct UserProfile {
        /// Id.
        pub id: Uuid,
        /// Email (lower-case).
        pub email: String,
        /// Whether the email has been verified.
        pub email_verified: bool,
        /// Display name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub display_name: Option<String>,
        /// Created.
        #[serde(with = "crate::timestamp::serde")]
        pub created_at: OffsetDateTime,
        /// Server administrator.
        pub is_admin: bool,
        /// Server owner: the only account that can grant or revoke admin.
        #[serde(default)]
        pub is_owner: bool,
        /// Any MFA method enabled.
        pub mfa_enabled: bool,
        /// A "start over" reset is scheduled for this moment (cancel it from any
        /// signed-in device or via the emailed link if it was not you).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(with = "crate::timestamp::serde::option")]
        pub reset_scheduled_for: Option<OffsetDateTime>,
        /// Teammates never see which hosts this user is connected to, even in
        /// teams that have presence turned on.
        #[serde(default)]
        pub presence_hidden: bool,
        /// Content tag of the profile picture, `None` when there is none.
        /// Fetch it from `GET /users/{id}/avatar`; the tag changes with the
        /// picture, so it doubles as the cache key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub avatar: Option<String>,
        /// Set when the account was created by accepting this team's invitation
        /// and is still a member: the team owner can delete the account
        /// (`DELETE /teams/{id}/members/{user_id}/account`). Leaving the team or
        /// being removed turns it into an ordinary individual account.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub managed_by_team_id: Option<Uuid>,
    }
}

schema! {
    /// `PUT /account/signing-key`: publish the account's Ed25519 signing key.
    pub struct PublishSigningKeyRequest {
        /// Ed25519 public key (base64), derived from the account key.
        pub sign_public: String,
        /// Signature (base64) by that key over the account id and both public
        /// keys (`labterm_crypto::signing::AccountSigner::binding_proof`).
        pub proof: String,
    }
}

schema! {
    /// Key material the client needs after login.
    pub struct AccountKeys {
        /// X25519 public key (base64).
        pub public_key: String,
        /// Account private key wrapped with the account KEK.
        pub wrapped_private_key: String,
        /// The same key wrapped with the suite 2 account KEK, when the account
        /// has a suite 2 password record. Open the copy that matches the suite
        /// the client signed in with.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub wrapped_private_key2: Option<String>,
        /// Monotonic version, bumped on password change / recovery.
        pub key_version: i32,
        /// Hex SHA-384 fingerprint of the published suite 2 identity
        /// (`labterm_crypto::suite2::AccountIdentity2`), if there is one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suite2_fingerprint: Option<String>,
    }
}

schema! {
    /// `PUT /account/suite2-keys`: publish the account's CNSA 2.0 (suite 2)
    /// public keys, bound to its suite 1 keys (`docs/CNSA2.md`).
    pub struct PublishSuite2KeysRequest {
        /// ML-KEM-1024 encapsulation key (base64, 1568 bytes).
        pub kem_public: String,
        /// ML-DSA-87 verifying key (base64, 2592 bytes).
        pub sign_public: String,
        /// Ed25519 half of the binding proof (base64, 64 bytes), by the
        /// account's published signing key.
        pub proof_ed25519: String,
        /// ML-DSA-87 half of the binding proof (base64, 4627 bytes).
        pub proof_ml_dsa: String,
        /// The account secret re-wrapped with the current account KEK, now
        /// holding the suite 2 seed. Sent once, when an existing account gets
        /// its seed; the server stores it only together with the keys.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub wrapped_private_key: Option<String>,
        /// The same secret wrapped with the suite 2 account KEK. Required with
        /// `wrapped_private_key` while the account has a suite 2 password
        /// record, refused otherwise: both copies must hold the same secret.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub wrapped_private_key2: Option<String>,
    }
}

schema! {
    /// `PATCH /account/profile`
    pub struct UpdateProfileRequest {
        /// New display name (`null` clears it).
        #[serde(default)]
        pub display_name: Option<String>,
    }
}

schema! {
    /// `PUT /account/presence`
    pub struct PresenceVisibilityRequest {
        /// Hide this account from team presence.
        pub hidden: bool,
    }
}

schema! {
    /// `POST /account/email/change`
    pub struct ChangeEmailRequest {
        /// New email; a confirmation code is sent there.
        pub new_email: String,
    }
}

schema! {
    /// Generic "confirm with code" body.
    pub struct CodeRequest {
        /// The code from the email.
        pub code: String,
    }
}

schema! {
    /// A security-relevant event on the account (`GET /account/security-events`).
    ///
    /// Labterm reports *to* the user, never *on* the user: this log is visible
    /// only to the account owner.
    pub struct SecurityEvent {
        /// Id.
        pub id: Uuid,
        /// Event kind (`login`, `login_failed`, `new_device`, `device_revoked`,
        /// `password_changed`, `recovery_used`, `mfa_enabled`, `mfa_disabled`,
        /// `email_changed`, `vault_key_rotated`, …).
        pub kind: String,
        /// Device involved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device_id: Option<Uuid>,
        /// Client IP as seen by the server.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ip: Option<String>,
        /// User agent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user_agent: Option<String>,
        /// Extra details.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub details: Option<serde_json::Value>,
        /// When.
        #[serde(with = "crate::timestamp::serde")]
        pub created_at: OffsetDateTime,
    }
}

schema! {
    /// `GET /account/security-events`
    pub struct SecurityEventList {
        /// Newest first.
        pub events: Vec<SecurityEvent>,
        /// Older events exist; pass the last `created_at` as `before` to get them.
        #[serde(default)]
        pub has_more: bool,
    }
}

schema! {
    /// Encrypted client settings blob synced across devices.
    pub struct SettingsBlob {
        /// Ciphertext envelope (encrypted with the personal vault key).
        pub data: String,
        /// Optimistic-concurrency version.
        pub version: i64,
        /// Last update.
        #[serde(with = "crate::timestamp::serde")]
        pub updated_at: OffsetDateTime,
    }
}

schema! {
    /// `PUT /account/settings`
    pub struct PutSettingsRequest {
        /// New ciphertext.
        pub data: String,
        /// Version the client based this write on (`0` for first write).
        pub base_version: i64,
    }
}

schema! {
    /// Public, unauthenticated server information (`GET /server/info`).
    pub struct ServerInfo {
        /// Server display name.
        pub name: String,
        /// Server version.
        pub version: String,
        /// Whether new accounts can sign up.
        pub registration_open: bool,
        /// Whether an SSO-verified identity may sign up while registration is
        /// otherwise closed.
        #[serde(default)]
        pub sso_registration: bool,
        /// Configured SSO providers.
        pub sso_providers: Vec<crate::auth::SsoProvider>,
        /// Teams may bring their own identity provider (`LABTERM_TEAM_IDP`).
        #[serde(default)]
        pub team_idp: bool,
        /// Corporate mode: only SSO sign-in is accepted.
        #[serde(default)]
        pub sso_only: bool,
        /// Data-residency label of this server (`LABTERM_DATA_REGION`).
        #[serde(default)]
        pub region: Option<String>,
        /// Ceiling for per-team audit retention (days).
        #[serde(default)]
        pub audit_retention_days_max: u32,
        /// Oldest client version this server lets sign in.
        #[serde(default)]
        pub min_client_version: String,
        /// Corporate mode: the team every account joins automatically.
        #[serde(default)]
        pub home_team: Option<HomeTeam>,
        /// Feature flags.
        pub features: ServerFeatures,
        /// Maximum entity payload size in bytes.
        pub max_entity_bytes: u32,
        /// Maximum session-log upload size in bytes.
        pub max_log_bytes: u64,
        /// Base under which SSH ID handles are published: a profile lives at
        /// `<sshid_url>/<handle>` (dedicated origin or `<server>/sshid`).
        #[serde(default)]
        pub sshid_url: String,
        /// Public URL of the web cabinet (`LABTERM_WEB_URL`, defaults to the
        /// API origin). The landing links here when it has its own origin.
        #[serde(default)]
        pub web_url: String,
        /// Whether `/` on this origin is the marketing landing page. `false`
        /// on the cabinet origin means `/` goes to `/login`.
        #[serde(default = "default_true")]
        pub landing: bool,
        /// This response came from the dedicated landing origin
        /// (`LABTERM_LANDING_URL`): only the landing is served here, the
        /// cabinet lives at `web_url`.
        #[serde(default)]
        pub landing_only: bool,
        /// Whether the documentation is served (`LABTERM_DOCS`).
        #[serde(default = "default_true")]
        pub docs: bool,
        /// Dedicated documentation origin (`LABTERM_DOCS_URL`); empty when the
        /// docs live at `/docs` of the landing / cabinet origin.
        #[serde(default)]
        pub docs_url: String,
        /// Cloudflare Turnstile site key when the server requires a captcha on
        /// sign-up, start over, account recovery and repeated failed logins.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub turnstile_site_key: Option<String>,
    }
}

fn default_true() -> bool {
    true
}

schema! {
    /// Feature flags advertised by the server.
    #[derive(Default)]
    pub struct ServerFeatures {
        /// Session logs storage (S3) is configured.
        pub session_logs: bool,
        /// Email delivery is configured.
        pub email: bool,
        /// WebAuthn is configured (needs an RP id / origin).
        pub webauthn: bool,
        /// Teams can be created by regular users.
        pub teams: bool,
        /// Personal vaults are shown (`false` = team vaults only).
        #[serde(default = "default_true")]
        pub personal_vaults: bool,
        /// An AI model for command suggestions is configured (opt-in per
        /// account, see `GET /account/ai`).
        #[serde(default)]
        pub ai: bool,
        /// API bridges can be created (`LABTERM_BRIDGES`). Absent on older
        /// servers, which always offered them.
        #[serde(default)]
        pub bridges: bool,
    }
}

schema! {
    /// The server's home team (corporate mode).
    pub struct HomeTeam {
        /// Team id.
        pub id: Uuid,
        /// Team name.
        pub name: String,
    }
}

schema! {
    /// `POST /account/opaque-suite2/start`: register the account password a
    /// second time, with OPAQUE suite 2 (P-384). Needs a fresh step-up.
    pub struct OpaqueSuite2StartRequest {
        /// Suite 2 `RegistrationRequest` for the current password.
        pub opaque_request: String,
    }
}

schema! {
    /// Response to `OpaqueSuite2StartRequest`.
    pub struct OpaqueSuite2StartResponse {
        /// Suite 2 `RegistrationResponse`.
        pub opaque_response: String,
    }
}

schema! {
    /// `POST /account/opaque-suite2/finish`: store the suite 2 record next to
    /// the suite 1 one, with the account secret wrapped under the suite 2 KEK.
    pub struct OpaqueSuite2FinishRequest {
        /// Suite 2 `RegistrationUpload`.
        pub opaque_upload: String,
        /// The account secret (the same plaintext as `wrapped_private_key`)
        /// wrapped with HKDF-SHA-384(export key, `labterm/v2/account-kek`).
        pub wrapped_private_key2: String,
        /// The suite 1 copy the client opened, as `AccountKeys` gave it. The
        /// server refuses the request if it has changed since.
        pub wrapped_private_key: String,
    }
}
