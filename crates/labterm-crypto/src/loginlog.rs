//! SSH login grants: who may log in as which Unix user on which enrolled
//! hosts of a vault, checked by the host itself at every login.
//!
//! Three signed artefacts, each with its own signing label so a signature
//! made for one never verifies as another:
//!
//! * the **login grant log** of a vault ([`LoginEntry`]): hash-chained,
//!   signed by managers (and, for access on request, by host owners), with a
//!   genesis entry signed by its creator, like the collection membership log;
//! * each member's **key list** ([`KeyList`]), signed by the member;
//! * manager **checkpoints** ([`Checkpoint`]) that tell a host its answer is
//!   recent.
//!
//! Every fact the host acts on is a signed entry: members (never roles or IdP
//! groups, which are server data), login groups, the host's own groups and
//! tags ([`LoginBody::SetHostLabels`], since a host can't read the encrypted
//! vault), login names and approved security keys. The only thing the host
//! takes from the server unsigned is which keys are live: it uses the
//! intersection of a signed key list and the server's live keys, so the
//! server can remove keys (a revoked device) but never add one.
//!
//! [`authorized_keys`] is the whole check a host runs; it writes every
//! `authorized_keys` line itself from parsed keys and typed options.
//!
//! # Suite 2 (CNSA 2.0)
//!
//! Like the collection membership log ([`crate::memberlog`]), a login grant
//! log moves to ML-DSA-87 with one [`LoginBody::SwitchToSuite2`] entry signed
//! with both of a manager's keys; after it only ML-DSA-87 signatures count,
//! each covering the SHA-384 hash of the entry before, and members' suite 2
//! keys are named with [`LoginBody::SetSuite2Keys`]. Checkpoints of a
//! switched log are signed with ML-DSA-87 and name the SHA-384 head. Key
//! lists carry an ML-DSA-87 signature next to the Ed25519 one once the
//! account has suite 2 keys (a list serves every vault, switched or not); a
//! switched log accepts only the ML-DSA-87 one, by the key it names.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::CryptoError;
use crate::canon::Canon;
use crate::encoding::serde_b64_array;
use crate::memberlog::{LogHead, LogSigner, Suite2Keys, serde_b64_opt};
use crate::signing::{AccountIdentity, AccountSigner, SIGNATURE_LEN};
use crate::suite2;

const SIGN_LABEL: &str = "termoso/v1/login-grant-log";
const HASH_LABEL: &str = "termoso/v1/login-grant-log/hash";
const KEY_LIST_LABEL: &str = "termoso/v1/sshid-key-list";
const CHECKPOINT_LABEL: &str = "termoso/v1/login-checkpoint";
const SIGN_LABEL_V2: &str = "labterm/v2/login-grant-log";
const HASH_LABEL_V2: &str = "labterm/v2/login-grant-log/hash";
const KEY_LIST_LABEL_V2: &str = "labterm/v2/sshid-key-list";
const CHECKPOINT_LABEL_V2: &str = "labterm/v2/login-checkpoint";

/// Longest a signed key list may be valid for.
pub const MAX_KEY_LIST_LIFETIME: u64 = 31 * 24 * 3600;
/// Longest a temporary grant may run, whatever its rule says.
pub const MAX_ON_REQUEST: u64 = 7 * 24 * 3600;
/// Clock skew tolerated for times signed in the future.
pub const CLOCK_SKEW: u64 = 300;
/// Default for how old the newest checkpoint may be before a host denies.
pub const DEFAULT_MAX_CHECKPOINT_AGE: u64 = 7 * 24 * 3600;

const MAX_ID: usize = 64;
const MAX_LABEL: usize = 128;
const MAX_ITEMS: usize = 64;
const MAX_KEY_BLOB: usize = 4096;

fn err(msg: &'static str) -> CryptoError {
    CryptoError::Login(msg)
}

// ───────────────────────── validation ─────────────────────────

/// Account, host, group, grant and request ids: short, printable, no spaces,
/// so they can sit in a key comment unescaped.
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Host group and tag names as the vault shows them: any text without
/// control characters.
fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LABEL && !s.chars().any(char::is_control)
}

/// Unix login names: lowercase, start with a letter, at most 32 characters.
pub fn valid_login_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

/// One `from=` pattern: an address, a CIDR or an OpenSSH wildcard pattern,
/// never anything that could close the quoted option.
fn valid_from(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/' | b'*' | b'?' | b'!'))
}

fn check_ids<'a>(ids: impl IntoIterator<Item = &'a String>) -> Result<(), CryptoError> {
    let mut n = 0;
    for id in ids {
        n += 1;
        if !valid_id(id) {
            return Err(err("invalid id"));
        }
    }
    if n > MAX_ITEMS {
        return Err(err("too many items"));
    }
    Ok(())
}

// ───────────────────────── SSH public keys ─────────────────────────

/// Key algorithms a grant may list.
const ALGORITHMS: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// An SSH public key, parsed and checked: the algorithm is a known one and
/// matches the one inside the blob. [`SshKey::line`] is the only way it
/// reaches an `authorized_keys` line.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SshKey {
    algorithm: &'static str,
    blob: Vec<u8>,
}

impl SshKey {
    /// Parse `<algorithm> <base64>` with an optional comment. Strict: one
    /// line, canonical base64, the blob's own algorithm name must match.
    pub fn parse(line: &str) -> Result<Self, CryptoError> {
        if line.chars().any(char::is_control) {
            return Err(err("key contains control characters"));
        }
        let mut parts = line.split(' ');
        let (Some(alg), Some(b64)) = (parts.next(), parts.next()) else {
            return Err(err("key must be `<type> <base64>`"));
        };
        let algorithm = ALGORITHMS
            .iter()
            .copied()
            .find(|a| *a == alg)
            .ok_or(err("unsupported key type"))?;
        if b64.len() > MAX_KEY_BLOB * 4 / 3 + 4 {
            return Err(err("key is too large"));
        }
        let blob = STANDARD.decode(b64).map_err(|_| err("key is not base64"))?;
        if STANDARD.encode(&blob) != b64 || blob.len() > MAX_KEY_BLOB {
            return Err(err("key is not canonical base64"));
        }
        let name_len = blob
            .get(..4)
            .map(|l| u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize)
            .ok_or(err("key blob is malformed"))?;
        if blob.get(4..4 + name_len) != Some(alg.as_bytes()) {
            return Err(err("key blob doesn't match its type"));
        }
        Ok(Self { algorithm, blob })
    }

    /// `<algorithm> <base64>`, with no comment.
    pub fn line(&self) -> String {
        format!("{} {}", self.algorithm, STANDARD.encode(&self.blob))
    }

    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(&self.blob))
        )
    }

    /// A FIDO2 security key (`sk-*`).
    pub fn is_security_key(&self) -> bool {
        self.algorithm.starts_with("sk-")
    }
}

// ───────────────────────── log model ─────────────────────────

/// Hosts a grant or a host owner covers. Groups and tags are matched against
/// the host's signed labels only.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    /// One enrolled host.
    Host {
        /// Enrolled host id.
        host_id: String,
    },
    /// Hosts whose labels list this group (labels include parent groups).
    Group {
        /// Host group id.
        group_id: String,
    },
    /// Hosts with this tag, or a tag nested below it (`prod` covers
    /// `prod.web`).
    Tag {
        /// Tag.
        tag: String,
    },
}

impl Target {
    fn encode(&self, c: &mut Canon) {
        match self {
            Target::Host { host_id } => c.u8(1).str(host_id),
            Target::Group { group_id } => c.u8(2).str(group_id),
            Target::Tag { tag } => c.u8(3).str(tag),
        };
    }

    fn validate(&self) -> Result<(), CryptoError> {
        let ok = match self {
            Target::Host { host_id } => valid_id(host_id),
            Target::Group { group_id } => valid_id(group_id),
            Target::Tag { tag } => valid_label(tag),
        };
        ok.then_some(()).ok_or(err("invalid target"))
    }

    fn covers(&self, host_id: &str, labels: &HostLabels) -> bool {
        match self {
            Target::Host { host_id: h } => h == host_id,
            Target::Group { group_id } => labels.groups.contains(group_id),
            Target::Tag { tag } => labels.tags.iter().any(|t| {
                t == tag
                    || t.strip_prefix(tag.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
            }),
        }
    }
}

/// The Unix user a grant lets people log in as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Login {
    /// A shared account (`deploy`, `root`).
    Named {
        /// Unix user name.
        name: String,
    },
    /// Each member's own login name, as signed for them.
    Own,
    /// Each member's admin login name, as signed for them.
    Admin,
}

impl Login {
    fn encode(&self, c: &mut Canon) {
        match self {
            Login::Named { name } => c.u8(1).str(name),
            Login::Own => c.u8(2),
            Login::Admin => c.u8(3),
        };
    }
}

/// Who a grant names. Only signed membership counts: roles and IdP groups
/// are rules on the client that make people pending until a manager signs
/// them in here.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Who {
    /// One member.
    Member {
        /// Account id.
        user_id: String,
    },
    /// A login group whose members are signed entries of this log.
    Group {
        /// Login group id.
        group_id: String,
    },
}

impl Who {
    fn encode(&self, c: &mut Canon) {
        match self {
            Who::Member { user_id } => c.u8(1).str(user_id),
            Who::Group { group_id } => c.u8(2).str(group_id),
        };
    }

    fn id(&self) -> &String {
        match self {
            Who::Member { user_id } => user_id,
            Who::Group { group_id } => group_id,
        }
    }
}

/// `authorized_keys` options from a fixed allow-list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyOptions {
    /// `from=` patterns; empty means any address.
    #[serde(default)]
    pub from: Vec<String>,
    /// `no-port-forwarding`.
    #[serde(default)]
    pub no_port_forwarding: bool,
    /// `no-agent-forwarding`.
    #[serde(default)]
    pub no_agent_forwarding: bool,
    /// `no-X11-forwarding`.
    #[serde(default)]
    pub no_x11_forwarding: bool,
}

impl KeyOptions {
    fn encode(&self, c: &mut Canon) {
        c.u64(self.from.len() as u64);
        for f in &self.from {
            c.str(f);
        }
        c.u8(u8::from(self.no_port_forwarding))
            .u8(u8::from(self.no_agent_forwarding))
            .u8(u8::from(self.no_x11_forwarding));
    }
}

/// Makes a grant one that is used through approved requests only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnRequest {
    /// Longest a temporary grant may run, in seconds.
    pub max_secs: u64,
    /// Distinct approvers needed (1 to 3), the requester never counting.
    pub approvals: u8,
}

/// "These people may log in as this Unix user on these hosts."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Grant id.
    pub id: String,
    /// Hosts it covers.
    pub targets: Vec<Target>,
    /// The Unix user.
    pub login: Login,
    /// Who.
    pub who: Vec<Who>,
    /// End of the grant (Unix seconds), if any.
    #[serde(default)]
    pub until: Option<u64>,
    /// Options on every line.
    #[serde(default)]
    pub options: KeyOptions,
    /// Only manager-approved security keys open it, with `verify-required`.
    #[serde(default)]
    pub security_keys_only: bool,
    /// Used only through approved requests.
    #[serde(default)]
    pub on_request: Option<OnRequest>,
}

impl Grant {
    fn encode(&self, c: &mut Canon) {
        c.str(&self.id).u64(self.targets.len() as u64);
        for t in &self.targets {
            t.encode(c);
        }
        self.login.encode(c);
        c.u64(self.who.len() as u64);
        for w in &self.who {
            w.encode(c);
        }
        match self.until {
            None => c.u8(0),
            Some(t) => c.u8(1).u64(t),
        };
        self.options.encode(c);
        c.u8(u8::from(self.security_keys_only));
        match self.on_request {
            None => c.u8(0),
            Some(r) => c.u8(1).u64(r.max_secs).u8(r.approvals),
        };
    }

    fn validate(&self) -> Result<(), CryptoError> {
        if !valid_id(&self.id) {
            return Err(err("invalid grant id"));
        }
        if self.targets.is_empty() || self.who.is_empty() {
            return Err(err("a grant needs hosts and people"));
        }
        if self.targets.len() > MAX_ITEMS || self.who.len() > MAX_ITEMS {
            return Err(err("too many items"));
        }
        for t in &self.targets {
            t.validate()?;
        }
        check_ids(self.who.iter().map(Who::id))?;
        if let Login::Named { name } = &self.login
            && !valid_login_name(name)
        {
            return Err(err("invalid Unix user name"));
        }
        if self.options.from.len() > 16 || !self.options.from.iter().all(|f| valid_from(f)) {
            return Err(err("invalid from= pattern"));
        }
        if let Some(r) = self.on_request
            && (r.max_secs == 0 || r.max_secs > MAX_ON_REQUEST || !(1..=3).contains(&r.approvals))
        {
            return Err(err("invalid on-request settings"));
        }
        Ok(())
    }
}

/// One change to the vault's login grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LoginBody {
    /// First entry: its author is the first manager and the trust anchor.
    Create {
        /// The creator's identity; it signs this entry.
        identity: AccountIdentity,
    },
    /// Sign a member in, pinning the identity the manager confirmed.
    AddMember {
        /// Account id.
        user_id: String,
        /// Pinned identity; their key lists must be signed by it.
        identity: AccountIdentity,
    },
    /// A manager confirmed a member's new identity (after a lost device).
    ReKey {
        /// Account id.
        user_id: String,
        /// The new identity.
        identity: AccountIdentity,
    },
    /// End a member's access everywhere in this vault.
    RemoveMember {
        /// Account id.
        user_id: String,
    },
    /// Make a member a manager.
    AddManager {
        /// Account id.
        user_id: String,
    },
    /// A manager steps down.
    RemoveManager {
        /// Account id.
        user_id: String,
    },
    /// Put a member in a login group.
    AddToGroup {
        /// Login group id.
        group_id: String,
        /// Account id.
        user_id: String,
    },
    /// Take a member out of a login group.
    RemoveFromGroup {
        /// Login group id.
        group_id: String,
        /// Account id.
        user_id: String,
    },
    /// A member's own and admin login names.
    SetLoginNames {
        /// Account id.
        user_id: String,
        /// Own login (`mke`).
        own: Option<String>,
        /// Admin login (`mke-adm`).
        admin: Option<String>,
    },
    /// Allow one of a member's security keys where a grant requires them.
    ApproveSecurityKey {
        /// Account id.
        user_id: String,
        /// `SHA256:…` fingerprint.
        fingerprint: String,
    },
    /// Withdraw an approved security key.
    RevokeSecurityKey {
        /// Account id.
        user_id: String,
        /// `SHA256:…` fingerprint.
        fingerprint: String,
    },
    /// An enrolled host's groups (with their parents) and tags, as the
    /// manager's client read them from the vault.
    SetHostLabels {
        /// Enrolled host id.
        host_id: String,
        /// Host group ids.
        groups: Vec<String>,
        /// Tags.
        tags: Vec<String>,
    },
    /// Forget an enrolled host.
    RemoveHost {
        /// Enrolled host id.
        host_id: String,
    },
    /// Let a member approve requests for these hosts.
    SetHostOwner {
        /// Account id.
        user_id: String,
        /// Hosts they own.
        targets: Vec<Target>,
    },
    /// End a host owner's role.
    RemoveHostOwner {
        /// Account id.
        user_id: String,
    },
    /// Add or replace a grant.
    PutGrant {
        /// The grant.
        grant: Grant,
    },
    /// Remove a grant.
    RemoveGrant {
        /// Grant id.
        grant_id: String,
    },
    /// An approved request: the author is its first approver.
    TempGrant {
        /// Request id.
        id: String,
        /// The on-request grant it uses.
        grant_id: String,
        /// The requester.
        user_id: String,
        /// The host.
        host_id: String,
        /// Start (Unix seconds).
        not_before: u64,
        /// End (Unix seconds).
        not_after: u64,
    },
    /// A further approval of a request.
    Approve {
        /// Request id.
        temp_id: String,
    },
    /// Move the log to ML-DSA-87: the author's suite 2 keys, signed with both
    /// their Ed25519 key and the ML-DSA-87 key named here. Only ML-DSA-87
    /// signatures count after it.
    SwitchToSuite2 {
        /// The author's suite 2 keys.
        keys: Suite2Keys,
    },
    /// After the switch: a manager confirmed a member's suite 2 keys
    /// (checked against their binding proof). Their key lists must then be
    /// signed by that ML-DSA-87 key.
    SetSuite2Keys {
        /// Account id.
        user_id: String,
        /// Their suite 2 keys.
        keys: Suite2Keys,
    },
}

impl LoginBody {
    fn encode(&self, c: &mut Canon) {
        match self {
            LoginBody::Create { identity } => {
                c.u8(1);
                encode_identity(c, identity);
            }
            LoginBody::AddMember { user_id, identity } => {
                c.u8(2).str(user_id);
                encode_identity(c, identity);
            }
            LoginBody::ReKey { user_id, identity } => {
                c.u8(3).str(user_id);
                encode_identity(c, identity);
            }
            LoginBody::RemoveMember { user_id } => {
                c.u8(4).str(user_id);
            }
            LoginBody::AddManager { user_id } => {
                c.u8(5).str(user_id);
            }
            LoginBody::RemoveManager { user_id } => {
                c.u8(6).str(user_id);
            }
            LoginBody::AddToGroup { group_id, user_id } => {
                c.u8(7).str(group_id).str(user_id);
            }
            LoginBody::RemoveFromGroup { group_id, user_id } => {
                c.u8(8).str(group_id).str(user_id);
            }
            LoginBody::SetLoginNames {
                user_id,
                own,
                admin,
            } => {
                c.u8(9)
                    .str(user_id)
                    .opt_str(own.as_deref())
                    .opt_str(admin.as_deref());
            }
            LoginBody::ApproveSecurityKey {
                user_id,
                fingerprint,
            } => {
                c.u8(10).str(user_id).str(fingerprint);
            }
            LoginBody::RevokeSecurityKey {
                user_id,
                fingerprint,
            } => {
                c.u8(11).str(user_id).str(fingerprint);
            }
            LoginBody::SetHostLabels {
                host_id,
                groups,
                tags,
            } => {
                c.u8(12).str(host_id).u64(groups.len() as u64);
                for g in groups {
                    c.str(g);
                }
                c.u64(tags.len() as u64);
                for t in tags {
                    c.str(t);
                }
            }
            LoginBody::RemoveHost { host_id } => {
                c.u8(13).str(host_id);
            }
            LoginBody::SetHostOwner { user_id, targets } => {
                c.u8(14).str(user_id).u64(targets.len() as u64);
                for t in targets {
                    t.encode(c);
                }
            }
            LoginBody::RemoveHostOwner { user_id } => {
                c.u8(15).str(user_id);
            }
            LoginBody::PutGrant { grant } => {
                c.u8(16);
                grant.encode(c);
            }
            LoginBody::RemoveGrant { grant_id } => {
                c.u8(17).str(grant_id);
            }
            LoginBody::TempGrant {
                id,
                grant_id,
                user_id,
                host_id,
                not_before,
                not_after,
            } => {
                c.u8(18)
                    .str(id)
                    .str(grant_id)
                    .str(user_id)
                    .str(host_id)
                    .u64(*not_before)
                    .u64(*not_after);
            }
            LoginBody::Approve { temp_id } => {
                c.u8(19).str(temp_id);
            }
            LoginBody::SwitchToSuite2 { keys } => {
                c.u8(20);
                keys.encode(c);
            }
            LoginBody::SetSuite2Keys { user_id, keys } => {
                c.u8(21).str(user_id);
                keys.encode(c);
            }
        }
    }

    /// Entries a host owner (not a manager) may sign.
    fn approval(&self) -> bool {
        matches!(
            self,
            LoginBody::TempGrant { .. } | LoginBody::Approve { .. }
        )
    }
}

fn encode_identity(c: &mut Canon, id: &AccountIdentity) {
    c.fixed(&id.box_public).fixed(&id.sign_public);
}

/// A signed entry of a vault's login grant log, as the server stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginEntry {
    /// The vault.
    pub vault_id: String,
    /// Position in the log, from 0.
    pub seq: u64,
    /// Hash of the entry before, all zeros for entry 0.
    #[serde(with = "serde_b64_array")]
    pub prev: [u8; 32],
    /// Account id of the signer.
    pub author: String,
    /// The change.
    pub body: LoginBody,
    /// Ed25519 signature over [`LoginEntry::signed_bytes`]. All zeros, and
    /// not checked, after the log's switch to suite 2.
    #[serde(with = "serde_b64_array")]
    pub signature: [u8; SIGNATURE_LEN],
    /// ML-DSA-87 signature over [`LoginEntry::signed_bytes_v2`]: on the
    /// switch entry and every entry after it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub pq_signature: Option<Vec<u8>>,
}

impl LoginEntry {
    /// Every field but the signature, encoded canonically.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new(SIGN_LABEL);
        c.str(&self.vault_id)
            .u64(self.seq)
            .fixed(&self.prev)
            .str(&self.author);
        self.body.encode(&mut c);
        c.finish()
    }

    /// What the ML-DSA-87 signature covers: as [`LoginEntry::signed_bytes`]
    /// under the suite 2 label, plus the SHA-384 hash of the entry before.
    pub fn signed_bytes_v2(&self, prev384: &[u8; 48]) -> Vec<u8> {
        let mut c = Canon::new(SIGN_LABEL_V2);
        c.str(&self.vault_id)
            .u64(self.seq)
            .fixed(&self.prev)
            .fixed(prev384)
            .str(&self.author);
        self.body.encode(&mut c);
        c.finish()
    }

    /// Hash that the next entry chains to; entry 0's hash is the log's pin.
    pub fn hash(&self) -> [u8; 32] {
        let mut c = Canon::new(HASH_LABEL);
        c.bytes(&self.signed_bytes()).fixed(&self.signature);
        if let Some(pq) = &self.pq_signature {
            c.bytes(pq);
        }
        Sha256::digest(c.finish()).into()
    }

    /// SHA-384 hash that the next entry's ML-DSA-87 signature covers.
    pub fn hash384(&self, prev384: &[u8; 48]) -> [u8; 48] {
        let mut c = Canon::new(HASH_LABEL_V2);
        c.bytes(&self.signed_bytes_v2(prev384))
            .fixed(&self.signature);
        if let Some(pq) = &self.pq_signature {
            c.bytes(pq);
        }
        suite2::sha384(&c.finish())
    }

    #[allow(clippy::too_many_arguments)]
    fn signed(
        vault_id: &str,
        seq: u64,
        prev: [u8; 32],
        prev384: &[u8; 48],
        author: &str,
        body: LoginBody,
        signer: LogSigner<'_>,
        suite2_log: bool,
    ) -> Result<Self, CryptoError> {
        let switch = matches!(body, LoginBody::SwitchToSuite2 { .. });
        let mut e = Self {
            vault_id: vault_id.to_owned(),
            seq,
            prev,
            author: author.to_owned(),
            body,
            signature: [0; SIGNATURE_LEN],
            pq_signature: None,
        };
        if !suite2_log {
            e.signature = signer.suite1.sign(&e.signed_bytes());
        }
        if suite2_log || switch {
            let pq = signer.suite2.ok_or(err(
                "this log is signed with ML-DSA-87, and the account has no suite 2 keys",
            ))?;
            e.pq_signature = Some(pq.sign(&e.signed_bytes_v2(prev384), SIGN_LABEL_V2.as_bytes())?);
        }
        Ok(e)
    }
}

/// What a host (or a client) pins: the vault, the log's first entry and the
/// newest head it has verified. A log that doesn't contain that head
/// unchanged is rolled back or forked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    /// The vault.
    pub vault_id: String,
    /// Hash of entry 0.
    #[serde(with = "serde_b64_array")]
    pub genesis: [u8; 32],
    /// Newest head seen.
    pub head: LogHead,
}

/// A member as the log says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginMember {
    /// Identity their key lists are signed with.
    pub identity: AccountIdentity,
    /// Manages the log.
    pub manager: bool,
    /// Own login name.
    pub own_login: Option<String>,
    /// Admin login name.
    pub admin_login: Option<String>,
    /// Approved security keys, by fingerprint.
    pub security_keys: BTreeSet<String>,
    /// Suite 2 keys a manager confirmed (switched logs only); key lists
    /// must then be signed by its ML-DSA-87 key.
    pub suite2: Option<Suite2Keys>,
}

/// An enrolled host's signed groups and tags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostLabels {
    /// Host group ids, parents included.
    pub groups: BTreeSet<String>,
    /// Tags.
    pub tags: BTreeSet<String>,
}

/// An approved request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Temp {
    /// The on-request grant it uses.
    pub grant_id: String,
    /// The requester.
    pub user_id: String,
    /// The host.
    pub host_id: String,
    /// Start.
    pub not_before: u64,
    /// End.
    pub not_after: u64,
    /// Who approved it.
    pub approvers: BTreeSet<String>,
}

/// The vault's login grants after replaying its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginState {
    vault_id: String,
    members: BTreeMap<String, LoginMember>,
    groups: BTreeMap<String, BTreeSet<String>>,
    hosts: BTreeMap<String, HostLabels>,
    owners: BTreeMap<String, Vec<Target>>,
    grants: BTreeMap<String, Grant>,
    temps: BTreeMap<String, Temp>,
    hashes: Vec<[u8; 32]>,
    hashes384: Vec<[u8; 48]>,
    suite2: bool,
}

impl LoginState {
    /// Start a vault's login log: returns the signed first entry and the
    /// state after it.
    pub fn create(
        vault_id: &str,
        creator: &str,
        signer: &AccountSigner,
    ) -> Result<(LoginEntry, Self), CryptoError> {
        let entry = LoginEntry::signed(
            vault_id,
            0,
            [0; 32],
            &[0; 48],
            creator,
            LoginBody::Create {
                identity: *signer.identity(),
            },
            LogSigner::suite1(signer),
            false,
        )?;
        let state = Self::genesis(vault_id, &entry)?;
        Ok((entry, state))
    }

    fn genesis(vault_id: &str, entry: &LoginEntry) -> Result<Self, CryptoError> {
        let LoginBody::Create { identity } = &entry.body else {
            return Err(err("the first entry must create the log"));
        };
        if entry.vault_id != vault_id || !valid_id(vault_id) {
            return Err(err("entry belongs to another vault"));
        }
        if entry.seq != 0 || entry.prev != [0; 32] || !valid_id(&entry.author) {
            return Err(err("the first entry must start the chain"));
        }
        if entry.pq_signature.is_some() {
            return Err(err("the first entry is signed with Ed25519"));
        }
        identity.verify(&entry.signed_bytes(), &entry.signature)?;
        let mut members = BTreeMap::new();
        members.insert(
            entry.author.clone(),
            LoginMember {
                identity: *identity,
                manager: true,
                own_login: None,
                admin_login: None,
                security_keys: BTreeSet::new(),
                suite2: None,
            },
        );
        Ok(Self {
            vault_id: vault_id.to_owned(),
            members,
            groups: BTreeMap::new(),
            hosts: BTreeMap::new(),
            owners: BTreeMap::new(),
            grants: BTreeMap::new(),
            temps: BTreeMap::new(),
            hashes: vec![entry.hash()],
            hashes384: vec![entry.hash384(&[0; 48])],
            suite2: false,
        })
    }

    /// Replay a whole log against `pin`.
    ///
    /// Entries up to the pinned head were verified when it was pinned, and
    /// their hash chain ends in it, so their signatures aren't checked again
    /// (a host replays at every login, and an ML-DSA-87 check per entry adds
    /// up): if any of them differs, the head doesn't match and the replay
    /// fails. Every other rule still runs on them.
    pub fn replay(pin: &Pin, entries: &[LoginEntry]) -> Result<Self, CryptoError> {
        let (first, rest) = entries.split_first().ok_or(err("the log is empty"))?;
        if first.hash() != pin.genesis {
            return Err(err("the log doesn't start at the pinned entry"));
        }
        let mut state = Self::genesis(&pin.vault_id, first)?;
        for e in rest {
            state.apply_inner(e, e.seq > pin.head.seq)?;
        }
        if state.hash_at(pin.head.seq) != Some(pin.head.hash) {
            return Err(err("the log was rolled back or forked"));
        }
        Ok(state)
    }

    /// Sign `body` as `author` with their Ed25519 key and apply it. Returns
    /// the entry to send. Fails on a switched log: use
    /// [`LoginState::append_with`].
    pub fn append(
        &mut self,
        author: &str,
        signer: &AccountSigner,
        body: LoginBody,
    ) -> Result<LoginEntry, CryptoError> {
        self.append_with(author, LogSigner::suite1(signer), body)
    }

    /// Sign `body` as `author` with the keys the log needs and apply it.
    pub fn append_with(
        &mut self,
        author: &str,
        signer: LogSigner<'_>,
        body: LoginBody,
    ) -> Result<LoginEntry, CryptoError> {
        let head = self.head();
        let entry = LoginEntry::signed(
            &self.vault_id,
            head.seq + 1,
            head.hash,
            &self.head384(),
            author,
            body,
            signer,
            self.suite2,
        )?;
        self.apply(&entry)?;
        Ok(entry)
    }

    /// Move the log to ML-DSA-87 (see the module docs). `signer` needs both
    /// keys, and its suite 2 keys must be the ones in `identity`.
    pub fn switch_to_suite2(
        &mut self,
        author: &str,
        signer: LogSigner<'_>,
        identity: &suite2::AccountIdentity2,
    ) -> Result<LoginEntry, CryptoError> {
        self.append_with(
            author,
            signer,
            LoginBody::SwitchToSuite2 {
                keys: Suite2Keys::of(identity),
            },
        )
    }

    /// Check `entry` and apply it; the state is unchanged when it's rejected.
    pub fn apply(&mut self, entry: &LoginEntry) -> Result<(), CryptoError> {
        self.apply_inner(entry, true)
    }

    /// [`LoginState::apply`], optionally without the signature check: only
    /// for entries up to a head verified before ([`LoginState::replay`]).
    fn apply_inner(&mut self, entry: &LoginEntry, verify: bool) -> Result<(), CryptoError> {
        let head = self.head();
        if entry.vault_id != self.vault_id {
            return Err(err("entry belongs to another vault"));
        }
        if entry.seq != head.seq + 1 || entry.prev != head.hash {
            return Err(err("entry doesn't follow the previous one"));
        }
        let author = self
            .members
            .get(&entry.author)
            .ok_or(err("entry isn't signed by a member"))?;
        if !author.manager && !(entry.body.approval() && self.owners.contains_key(&entry.author)) {
            return Err(err("entry isn't signed by a manager"));
        }
        if matches!(entry.body, LoginBody::SwitchToSuite2 { .. }) && !author.manager {
            return Err(err("only a manager switches the log"));
        }
        if verify {
            self.check_signature(author, entry)?;
        }

        let mut next = self.clone();
        if let LoginBody::SwitchToSuite2 { keys } = &entry.body {
            keys.check()?;
            next.member_mut(&entry.author)?.suite2 = Some(keys.clone());
            next.suite2 = true;
        } else {
            next.change(&entry.author, &entry.body)?;
        }
        next.hashes.push(entry.hash());
        next.hashes384.push(entry.hash384(&self.head384()));
        *self = next;
        Ok(())
    }

    /// Ed25519 before the switch, both on the switch entry, ML-DSA-87 only
    /// after it.
    fn check_signature(&self, author: &LoginMember, entry: &LoginEntry) -> Result<(), CryptoError> {
        let keys = match (&entry.body, self.suite2) {
            (LoginBody::SwitchToSuite2 { .. }, true) => {
                return Err(err("the log already uses suite 2"));
            }
            (LoginBody::SwitchToSuite2 { keys }, false) => {
                author
                    .identity
                    .verify(&entry.signed_bytes(), &entry.signature)?;
                keys
            }
            (_, false) => {
                if entry.pq_signature.is_some() {
                    return Err(err("an ML-DSA-87 signature before the log's switch"));
                }
                return author
                    .identity
                    .verify(&entry.signed_bytes(), &entry.signature);
            }
            (_, true) => author
                .suite2
                .as_ref()
                .ok_or(err("the author has no suite 2 keys in this log"))?,
        };
        let sig = entry
            .pq_signature
            .as_deref()
            .ok_or(err("entry has no ML-DSA-87 signature"))?;
        keys.verifying_key()?.verify(
            &entry.signed_bytes_v2(&self.head384()),
            SIGN_LABEL_V2.as_bytes(),
            sig,
        )
    }

    fn change(&mut self, author: &str, body: &LoginBody) -> Result<(), CryptoError> {
        match body {
            LoginBody::Create { .. } => return Err(err("the log is created only once")),
            LoginBody::SwitchToSuite2 { .. } => {
                return Err(err("a switch needs its own signer check"));
            }
            LoginBody::SetSuite2Keys { user_id, keys } => {
                if !self.suite2 {
                    return Err(err("the log doesn't use suite 2 yet"));
                }
                keys.check()?;
                let m = self.member_mut(user_id)?;
                if m.suite2.as_ref() == Some(keys) {
                    return Err(err("the key didn't change"));
                }
                // New keys: approvals were for keys the old ones listed.
                if m.suite2.is_some() {
                    m.security_keys.clear();
                }
                m.suite2 = Some(keys.clone());
            }
            LoginBody::AddMember { user_id, identity } => {
                check_ids([user_id])?;
                if self.members.contains_key(user_id) {
                    return Err(err("already a member"));
                }
                self.members.insert(
                    user_id.clone(),
                    LoginMember {
                        identity: *identity,
                        manager: false,
                        own_login: None,
                        admin_login: None,
                        security_keys: BTreeSet::new(),
                        suite2: None,
                    },
                );
            }
            LoginBody::ReKey { user_id, identity } => {
                let m = self.member_mut(user_id)?;
                if m.identity == *identity {
                    return Err(err("the key didn't change"));
                }
                m.identity = *identity;
                // Approvals were for keys the old identity listed, and its
                // suite 2 keys went with it; a manager confirms the new ones.
                m.security_keys.clear();
                m.suite2 = None;
            }
            LoginBody::RemoveMember { user_id } => {
                let m = self.member_mut(user_id)?.clone();
                if m.manager && self.manager_count() == 1 {
                    return Err(err("the last manager can't leave"));
                }
                self.members.remove(user_id);
                self.owners.remove(user_id);
                for g in self.groups.values_mut() {
                    g.remove(user_id);
                }
                self.temps.retain(|_, t| &t.user_id != user_id);
            }
            LoginBody::AddManager { user_id } => {
                let m = self.member_mut(user_id)?;
                if m.manager {
                    return Err(err("already a manager"));
                }
                m.manager = true;
            }
            LoginBody::RemoveManager { user_id } => {
                let count = self.manager_count();
                let m = self.member_mut(user_id)?;
                if !m.manager {
                    return Err(err("not a manager"));
                }
                if count == 1 {
                    return Err(err("the last manager can't leave"));
                }
                m.manager = false;
            }
            LoginBody::AddToGroup { group_id, user_id } => {
                check_ids([group_id])?;
                self.member_mut(user_id)?;
                if !self
                    .groups
                    .entry(group_id.clone())
                    .or_default()
                    .insert(user_id.clone())
                {
                    return Err(err("already in the group"));
                }
            }
            LoginBody::RemoveFromGroup { group_id, user_id } => {
                if !self
                    .groups
                    .get_mut(group_id)
                    .is_some_and(|g| g.remove(user_id))
                {
                    return Err(err("not in the group"));
                }
            }
            LoginBody::SetLoginNames {
                user_id,
                own,
                admin,
            } => {
                self.member_mut(user_id)?;
                let names: Vec<&String> = own.iter().chain(admin.iter()).collect();
                if names.iter().any(|n| !valid_login_name(n)) {
                    return Err(err("invalid login name"));
                }
                if own.is_some() && own == admin {
                    return Err(err("own and admin logins must differ"));
                }
                for n in &names {
                    if self.personal_name_taken(n, Some(user_id)) || self.shared_name_taken(n) {
                        return Err(err("login name is already used in this vault"));
                    }
                }
                let m = self.member_mut(user_id)?;
                m.own_login.clone_from(own);
                m.admin_login.clone_from(admin);
            }
            LoginBody::ApproveSecurityKey {
                user_id,
                fingerprint,
            } => {
                if !fingerprint.starts_with("SHA256:") || !valid_label(fingerprint) {
                    return Err(err("invalid fingerprint"));
                }
                if !self
                    .member_mut(user_id)?
                    .security_keys
                    .insert(fingerprint.clone())
                {
                    return Err(err("key already approved"));
                }
            }
            LoginBody::RevokeSecurityKey {
                user_id,
                fingerprint,
            } => {
                if !self.member_mut(user_id)?.security_keys.remove(fingerprint) {
                    return Err(err("key isn't approved"));
                }
            }
            LoginBody::SetHostLabels {
                host_id,
                groups,
                tags,
            } => {
                check_ids([host_id])?;
                check_ids(groups)?;
                if tags.len() > MAX_ITEMS || !tags.iter().all(|t| valid_label(t)) {
                    return Err(err("invalid tag"));
                }
                self.hosts.insert(
                    host_id.clone(),
                    HostLabels {
                        groups: groups.iter().cloned().collect(),
                        tags: tags.iter().cloned().collect(),
                    },
                );
            }
            LoginBody::RemoveHost { host_id } => {
                if self.hosts.remove(host_id).is_none() {
                    return Err(err("no such host"));
                }
                self.temps.retain(|_, t| &t.host_id != host_id);
            }
            LoginBody::SetHostOwner { user_id, targets } => {
                self.member_mut(user_id)?;
                if targets.is_empty() || targets.len() > MAX_ITEMS {
                    return Err(err("a host owner needs hosts"));
                }
                for t in targets {
                    t.validate()?;
                }
                self.owners.insert(user_id.clone(), targets.clone());
            }
            LoginBody::RemoveHostOwner { user_id } => {
                if self.owners.remove(user_id).is_none() {
                    return Err(err("not a host owner"));
                }
            }
            LoginBody::PutGrant { grant } => {
                grant.validate()?;
                for w in &grant.who {
                    if let Who::Member { user_id } = w {
                        self.member_mut(user_id)?;
                    }
                }
                if let Login::Named { name } = &grant.login
                    && self.personal_name_taken(name, None)
                {
                    return Err(err("that Unix user is someone's own or admin login"));
                }
                self.grants.insert(grant.id.clone(), grant.clone());
                self.temps.retain(|_, t| t.grant_id != grant.id);
            }
            LoginBody::RemoveGrant { grant_id } => {
                if self.grants.remove(grant_id).is_none() {
                    return Err(err("no such grant"));
                }
                self.temps.retain(|_, t| &t.grant_id != grant_id);
            }
            LoginBody::TempGrant {
                id,
                grant_id,
                user_id,
                host_id,
                not_before,
                not_after,
            } => {
                check_ids([id, grant_id, user_id, host_id])?;
                if self.temps.contains_key(id) {
                    return Err(err("request already approved"));
                }
                let grant = self.grants.get(grant_id).ok_or(err("no such grant"))?;
                let rule = grant.on_request.ok_or(err("the grant isn't on request"))?;
                if not_after <= not_before || not_after - not_before > rule.max_secs {
                    return Err(err("request runs longer than its rule allows"));
                }
                if !self.names(grant, user_id) {
                    return Err(err("the grant doesn't name the requester"));
                }
                if !self.covers(grant, host_id) {
                    return Err(err("the grant doesn't cover the host"));
                }
                self.check_approver(author, user_id, host_id)?;
                self.temps.insert(
                    id.clone(),
                    Temp {
                        grant_id: grant_id.clone(),
                        user_id: user_id.clone(),
                        host_id: host_id.clone(),
                        not_before: *not_before,
                        not_after: *not_after,
                        approvers: BTreeSet::from([author.to_owned()]),
                    },
                );
            }
            LoginBody::Approve { temp_id } => {
                let t = self.temps.get(temp_id).ok_or(err("no such request"))?;
                self.check_approver(author, &t.user_id.clone(), &t.host_id.clone())?;
                let t = self.temps.get_mut(temp_id).ok_or(err("no such request"))?;
                if !t.approvers.insert(author.to_owned()) {
                    return Err(err("already approved by this approver"));
                }
            }
        }
        Ok(())
    }

    fn member_mut(&mut self, user_id: &str) -> Result<&mut LoginMember, CryptoError> {
        self.members.get_mut(user_id).ok_or(err("not a member"))
    }

    fn manager_count(&self) -> usize {
        self.members.values().filter(|m| m.manager).count()
    }

    /// Whether `name` is another member's own or admin login.
    fn personal_name_taken(&self, name: &str, except: Option<&str>) -> bool {
        self.members.iter().any(|(id, m)| {
            Some(id.as_str()) != except
                && (m.own_login.as_deref() == Some(name) || m.admin_login.as_deref() == Some(name))
        })
    }

    /// Whether a grant uses `name` as a shared account.
    fn shared_name_taken(&self, name: &str) -> bool {
        self.grants
            .values()
            .any(|g| matches!(&g.login, Login::Named { name: n } if n == name))
    }

    fn names(&self, grant: &Grant, user_id: &str) -> bool {
        self.members.contains_key(user_id)
            && grant.who.iter().any(|w| match w {
                Who::Member { user_id: u } => u == user_id,
                Who::Group { group_id } => self
                    .groups
                    .get(group_id)
                    .is_some_and(|g| g.contains(user_id)),
            })
    }

    fn covers(&self, grant: &Grant, host_id: &str) -> bool {
        self.hosts
            .get(host_id)
            .is_some_and(|l| grant.targets.iter().any(|t| t.covers(host_id, l)))
    }

    /// Managers approve for every host, host owners for the hosts they own;
    /// nobody approves their own request.
    fn approver_for(&self, approver: &str, requester: &str, host_id: &str) -> bool {
        if approver == requester {
            return false;
        }
        let Some(m) = self.members.get(approver) else {
            return false;
        };
        if m.manager {
            return true;
        }
        match (self.owners.get(approver), self.hosts.get(host_id)) {
            (Some(targets), Some(labels)) => targets.iter().any(|t| t.covers(host_id, labels)),
            _ => false,
        }
    }

    fn check_approver(
        &self,
        approver: &str,
        requester: &str,
        host_id: &str,
    ) -> Result<(), CryptoError> {
        if approver == requester {
            return Err(err("nobody approves their own request"));
        }
        if !self.approver_for(approver, requester, host_id) {
            return Err(err("approver isn't allowed for this host"));
        }
        Ok(())
    }

    fn hash_at(&self, seq: u64) -> Option<[u8; 32]> {
        usize::try_from(seq)
            .ok()
            .and_then(|i| self.hashes.get(i))
            .copied()
    }

    /// The vault.
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// SHA-384 hash of the last entry applied.
    pub fn head384(&self) -> [u8; 48] {
        self.hashes384[self.hashes384.len() - 1]
    }

    /// Whether the log switched to ML-DSA-87 signatures.
    pub fn is_suite2(&self) -> bool {
        self.suite2
    }

    fn hash384_at(&self, seq: u64) -> Option<[u8; 48]> {
        usize::try_from(seq)
            .ok()
            .and_then(|i| self.hashes384.get(i))
            .copied()
    }

    /// The last entry applied.
    pub fn head(&self) -> LogHead {
        let seq = self.hashes.len() as u64 - 1;
        LogHead {
            seq,
            hash: self.hashes[self.hashes.len() - 1],
        }
    }

    /// The pin to store after verifying up to the current head.
    pub fn pin(&self) -> Pin {
        Pin {
            vault_id: self.vault_id.clone(),
            genesis: self.hashes[0],
            head: self.head(),
        }
    }

    /// A member, if signed in.
    pub fn member(&self, user_id: &str) -> Option<&LoginMember> {
        self.members.get(user_id)
    }

    /// Every member, by account id.
    pub fn members(&self) -> &BTreeMap<String, LoginMember> {
        &self.members
    }

    /// Every grant, by id.
    pub fn grants(&self) -> &BTreeMap<String, Grant> {
        &self.grants
    }

    /// An enrolled host's signed labels.
    pub fn host(&self, host_id: &str) -> Option<&HostLabels> {
        self.hosts.get(host_id)
    }

    /// Approved requests, by id.
    pub fn temps(&self) -> &BTreeMap<String, Temp> {
        &self.temps
    }

    /// Members a grant or an approved request may let onto `host_id`: whose
    /// key lists the server sends that host.
    pub fn people_for_host(&self, host_id: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for g in self.grants.values() {
            if !self.covers(g, host_id) {
                continue;
            }
            for id in self.members.keys() {
                if self.names(g, id) {
                    out.insert(id.clone());
                }
            }
        }
        for t in self.temps.values() {
            if t.host_id == host_id && self.members.contains_key(&t.user_id) {
                out.insert(t.user_id.clone());
            }
        }
        out
    }

    /// The Unix users `user_id` may log in as on `host_id` now through
    /// standing grants, for the client's username choice.
    pub fn logins_for(&self, host_id: &str, user_id: &str, now: u64) -> Vec<String> {
        let Some(m) = self.members.get(user_id) else {
            return Vec::new();
        };
        let mut out = BTreeSet::new();
        for g in self.grants.values() {
            if g.on_request.is_some()
                || g.until.is_some_and(|u| u <= now)
                || !self.names(g, user_id)
                || !self.covers(g, host_id)
            {
                continue;
            }
            if let Some(name) = login_name(&g.login, m) {
                out.insert(name.to_owned());
            }
        }
        out.into_iter().collect()
    }

    /// Whether the answer is recent enough: the newest valid checkpoint is
    /// at most `max_age` old, and no valid checkpoint names a head this
    /// state lacks (the server left entries out) or a different one (fork).
    /// Returns the newest checkpoint time.
    pub fn freshness(
        &self,
        checkpoints: &[Checkpoint],
        now: u64,
        max_age: u64,
    ) -> Result<u64, CryptoError> {
        let head = self.head();
        let mut newest = None;
        for cp in checkpoints {
            if cp.vault_id != self.vault_id || cp.time > now.saturating_add(CLOCK_SKEW) {
                continue;
            }
            let Some(m) = self.members.get(&cp.author).filter(|m| m.manager) else {
                continue;
            };
            if cp.verify(self, m).is_err() {
                continue;
            }
            if cp.head.seq > head.seq {
                return Err(err("a checkpoint names entries the answer left out"));
            }
            if self.hash_at(cp.head.seq) != Some(cp.head.hash)
                || (self.suite2 && self.hash384_at(cp.head.seq).map(|h| h.to_vec()) != cp.head384)
            {
                return Err(err("a checkpoint names a different log"));
            }
            newest = newest.max(Some(cp.time));
        }
        match newest {
            Some(t) if t.saturating_add(max_age) >= now => Ok(t),
            _ => Err(err("no recent manager checkpoint")),
        }
    }
}

fn login_name<'a>(login: &'a Login, m: &'a LoginMember) -> Option<&'a str> {
    match login {
        Login::Named { name } => Some(name),
        Login::Own => m.own_login.as_deref(),
        Login::Admin => m.admin_login.as_deref(),
    }
}

/// Which Unix user to connect as, from the logins the member may use on the
/// host: the host item's own username if allowed, else the member's own
/// login if allowed, else none (the client shows a picker; an admin login is
/// never picked silently).
pub fn pick_login(
    allowed: &[String],
    item_username: Option<&str>,
    own_login: Option<&str>,
) -> Option<String> {
    let has = |n: &str| allowed.iter().any(|a| a == n);
    item_username
        .filter(|u| has(u))
        .or_else(|| own_login.filter(|o| has(o)))
        .map(str::to_owned)
}

// ───────────────────────── checkpoints ─────────────────────────

/// "The log was at this head at this time", signed by a manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// The vault.
    pub vault_id: String,
    /// The head the signer verified.
    pub head: LogHead,
    /// Unix seconds.
    pub time: u64,
    /// The manager.
    pub author: String,
    /// Ed25519 signature over [`Checkpoint::signed_bytes`]; all zeros for a
    /// switched log.
    #[serde(with = "serde_b64_array")]
    pub signature: [u8; SIGNATURE_LEN],
    /// SHA-384 hash of the head (48 bytes), for a switched log.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub head384: Option<Vec<u8>>,
    /// ML-DSA-87 signature over [`Checkpoint::signed_bytes_v2`], for a
    /// switched log.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub pq_signature: Option<Vec<u8>>,
}

impl Checkpoint {
    /// Sign the current head of `state` at `time` with Ed25519 (a log that
    /// hasn't switched).
    pub fn sign(state: &LoginState, author: &str, signer: &AccountSigner, time: u64) -> Self {
        let mut cp = Self::unsigned(state, author, time);
        cp.signature = signer.sign(&cp.signed_bytes());
        cp
    }

    /// Sign the current head of `state` at `time` with the key the log
    /// needs: ML-DSA-87 once it switched, else Ed25519.
    pub fn sign_with(
        state: &LoginState,
        author: &str,
        signer: LogSigner<'_>,
        time: u64,
    ) -> Result<Self, CryptoError> {
        if !state.suite2 {
            return Ok(Self::sign(state, author, signer.suite1, time));
        }
        let pq = signer.suite2.ok_or(err(
            "this log is signed with ML-DSA-87, and the account has no suite 2 keys",
        ))?;
        let mut cp = Self::unsigned(state, author, time);
        cp.head384 = Some(state.head384().to_vec());
        cp.pq_signature = Some(pq.sign(&cp.signed_bytes_v2(), CHECKPOINT_LABEL_V2.as_bytes())?);
        Ok(cp)
    }

    fn unsigned(state: &LoginState, author: &str, time: u64) -> Self {
        Self {
            vault_id: state.vault_id.clone(),
            head: state.head(),
            time,
            author: author.to_owned(),
            signature: [0; SIGNATURE_LEN],
            head384: None,
            pq_signature: None,
        }
    }

    /// What the ML-DSA-87 signature covers: the fields and the SHA-384 head
    /// hash, under the suite 2 label.
    pub fn signed_bytes_v2(&self) -> Vec<u8> {
        let mut c = Canon::new(CHECKPOINT_LABEL_V2);
        c.str(&self.vault_id)
            .u64(self.head.seq)
            .fixed(&self.head.hash)
            .bytes(self.head384.as_deref().unwrap_or_default())
            .u64(self.time)
            .str(&self.author);
        c.finish()
    }

    /// Check the signature of `manager` (as `state` has them): ML-DSA-87
    /// with the key the log names for a switched log, else Ed25519.
    fn verify(&self, state: &LoginState, manager: &LoginMember) -> Result<(), CryptoError> {
        if !state.suite2 {
            return manager
                .identity
                .verify(&self.signed_bytes(), &self.signature);
        }
        let keys = manager
            .suite2
            .as_ref()
            .ok_or(err("the manager has no suite 2 keys in this log"))?;
        if self.head384.as_ref().map(Vec::len) != Some(48) {
            return Err(err("checkpoint has no SHA-384 head"));
        }
        let sig = self
            .pq_signature
            .as_deref()
            .ok_or(err("checkpoint has no ML-DSA-87 signature"))?;
        keys.verifying_key()?
            .verify(&self.signed_bytes_v2(), CHECKPOINT_LABEL_V2.as_bytes(), sig)
    }

    /// Every field but the signature, encoded canonically.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new(CHECKPOINT_LABEL);
        c.str(&self.vault_id)
            .u64(self.head.seq)
            .fixed(&self.head.hash)
            .u64(self.time)
            .str(&self.author);
        c.finish()
    }
}

// ───────────────────────── key lists ─────────────────────────

/// A member's SSH ID keys, signed by the member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyList {
    /// Account id.
    pub user_id: String,
    /// `<algorithm> <base64>` lines.
    pub keys: Vec<String>,
    /// Increases with every list the account signs.
    pub version: u64,
    /// Unix seconds.
    pub issued_at: u64,
    /// Unix seconds; at most [`MAX_KEY_LIST_LIFETIME`] after `issued_at`.
    pub expires_at: u64,
    /// Ed25519 signature over [`KeyList::signed_bytes`], for logs that
    /// haven't switched to suite 2.
    #[serde(with = "serde_b64_array")]
    pub signature: [u8; SIGNATURE_LEN],
    /// ML-DSA-87 signature over [`KeyList::signed_bytes_v2`], once the
    /// account has suite 2 keys: what a switched log checks.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub pq_signature: Option<Vec<u8>>,
}

impl KeyList {
    /// Sign a list of keys for `user_id` with Ed25519 only.
    pub fn sign(
        user_id: &str,
        keys: &[SshKey],
        version: u64,
        issued_at: u64,
        lifetime: u64,
        signer: &AccountSigner,
    ) -> Result<Self, CryptoError> {
        Self::sign_with(
            user_id,
            keys,
            version,
            issued_at,
            lifetime,
            LogSigner::suite1(signer),
        )
    }

    /// Sign a list of keys for `user_id` with Ed25519 and, when `signer` has
    /// suite 2 keys, ML-DSA-87 too, so the list serves logs on either suite.
    pub fn sign_with(
        user_id: &str,
        keys: &[SshKey],
        version: u64,
        issued_at: u64,
        lifetime: u64,
        signer: LogSigner<'_>,
    ) -> Result<Self, CryptoError> {
        if lifetime == 0 || lifetime > MAX_KEY_LIST_LIFETIME || keys.len() > MAX_ITEMS {
            return Err(err("invalid key list"));
        }
        let mut l = Self {
            user_id: user_id.to_owned(),
            keys: keys.iter().map(SshKey::line).collect(),
            version,
            issued_at,
            expires_at: issued_at + lifetime,
            signature: [0; SIGNATURE_LEN],
            pq_signature: None,
        };
        l.signature = signer
            .suite1
            .sign(&l.signed_bytes(signer.suite1.identity()));
        if let Some(pq) = signer.suite2 {
            let msg = l.signed_bytes_v2(&pq.public().to_bytes());
            l.pq_signature = Some(pq.sign(&msg, KEY_LIST_LABEL_V2.as_bytes())?);
        }
        Ok(l)
    }

    /// Every field but the signatures, plus the signer's ML-DSA-87 key,
    /// under the suite 2 label.
    pub fn signed_bytes_v2(&self, sign_public: &[u8]) -> Vec<u8> {
        let mut c = Canon::new(KEY_LIST_LABEL_V2);
        c.str(&self.user_id).bytes(sign_public);
        c.u64(self.keys.len() as u64);
        for k in &self.keys {
            c.str(k);
        }
        c.u64(self.version).u64(self.issued_at).u64(self.expires_at);
        c.finish()
    }

    /// The keys, if the list is signed for `user_id` by `member` as a log on
    /// that suite needs (ML-DSA-87 by their logged suite 2 key on a switched
    /// log, else Ed25519 by their identity) and valid at `now`.
    pub fn verify_member(
        &self,
        user_id: &str,
        member: &LoginMember,
        suite2_log: bool,
        now: u64,
    ) -> Result<Vec<SshKey>, CryptoError> {
        if !suite2_log {
            return self.verify(user_id, &member.identity, now);
        }
        let keys = member
            .suite2
            .as_ref()
            .ok_or(err("the member has no suite 2 keys in this log"))?;
        self.verify_suite2(user_id, keys, now)
    }

    /// The keys, if the list carries an ML-DSA-87 signature by `keys` for
    /// `user_id` and is valid at `now`.
    pub fn verify_suite2(
        &self,
        user_id: &str,
        keys: &Suite2Keys,
        now: u64,
    ) -> Result<Vec<SshKey>, CryptoError> {
        self.check_shape(user_id)?;
        let sig = self
            .pq_signature
            .as_deref()
            .ok_or(err("key list has no ML-DSA-87 signature"))?;
        keys.verifying_key()?.verify(
            &self.signed_bytes_v2(&keys.sign),
            KEY_LIST_LABEL_V2.as_bytes(),
            sig,
        )?;
        self.keys_at(now)
    }

    fn check_shape(&self, user_id: &str) -> Result<(), CryptoError> {
        if self.user_id != user_id {
            return Err(err("key list belongs to someone else"));
        }
        if self.keys.len() > MAX_ITEMS
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > MAX_KEY_LIST_LIFETIME
        {
            return Err(err("invalid key list"));
        }
        Ok(())
    }

    fn keys_at(&self, now: u64) -> Result<Vec<SshKey>, CryptoError> {
        if self.issued_at > now.saturating_add(CLOCK_SKEW) || self.expires_at <= now {
            return Err(err("key list isn't valid now"));
        }
        Ok(self
            .keys
            .iter()
            .filter_map(|k| SshKey::parse(k).ok())
            .collect())
    }

    /// Every field but the signature, plus the signer's identity, encoded
    /// canonically.
    pub fn signed_bytes(&self, identity: &AccountIdentity) -> Vec<u8> {
        let mut c = Canon::new(KEY_LIST_LABEL);
        c.str(&self.user_id);
        encode_identity(&mut c, identity);
        c.u64(self.keys.len() as u64);
        for k in &self.keys {
            c.str(k);
        }
        c.u64(self.version).u64(self.issued_at).u64(self.expires_at);
        c.finish()
    }

    /// The keys, if the list is signed by `identity` for `user_id` and valid
    /// at `now`. Keys that don't parse are dropped.
    pub fn verify(
        &self,
        user_id: &str,
        identity: &AccountIdentity,
        now: u64,
    ) -> Result<Vec<SshKey>, CryptoError> {
        self.check_shape(user_id)?;
        identity.verify(&self.signed_bytes(identity), &self.signature)?;
        self.keys_at(now)
    }
}

// ───────────────────────── the host check ─────────────────────────

/// What the server answered for one login attempt, all of it untrusted.
#[derive(Debug, Clone, Default)]
pub struct Answer {
    /// Signed key lists, by account id.
    pub key_lists: BTreeMap<String, KeyList>,
    /// Keys the server lists as live right now (`<algorithm> <base64>`).
    /// Only keys in both a signed list and here are used.
    pub live: BTreeSet<String>,
    /// Newest key list version the host has seen per account, from its
    /// cache. An older list is refused, so a server can't bring back a key
    /// the member has since dropped.
    pub seen_versions: BTreeMap<String, u64>,
}

/// The host's local deny file: always refused, whatever the server says.
#[derive(Debug, Clone, Default)]
pub struct Deny {
    /// Account ids.
    pub users: BTreeSet<String>,
    /// `SHA256:…` key fingerprints.
    pub fingerprints: BTreeSet<String>,
}

/// The Unix user sshd asks about, as the host sees it.
#[derive(Debug, Clone, Copy)]
pub struct UnixUser<'a> {
    /// The name sshd passed (`%u`).
    pub name: &'a str,
    /// Its UID is at least `UID_MIN` and it is in the `labterm-users` group.
    /// Own and admin logins only map to such users.
    pub personal_ok: bool,
}

/// The `authorized_keys` lines for one login attempt on `host_id`.
///
/// `state` must come from [`LoginState::replay`] against the host's pin and
/// be fresh ([`LoginState::freshness`]); this function does the rest:
/// matching grants against the host's signed labels, checking temporary
/// grants against their rule, verifying each person's key list against the
/// identity their membership pinned, keeping only keys the server also lists,
/// applying the deny file, and writing each line from the parsed key and
/// typed options.
pub fn authorized_keys(
    state: &LoginState,
    host_id: &str,
    user: UnixUser<'_>,
    answer: &Answer,
    deny: &Deny,
    now: u64,
) -> Vec<String> {
    if !state.hosts.contains_key(host_id) {
        return Vec::new();
    }
    // (member, grant, end) for every way someone may log in as this user.
    let mut allowed: Vec<(&str, &Grant, Option<u64>)> = Vec::new();
    for g in state.grants.values() {
        if g.on_request.is_some() || g.until.is_some_and(|u| u <= now) || !state.covers(g, host_id)
        {
            continue;
        }
        for (id, m) in &state.members {
            if state.names(g, id) && matches_user(&g.login, m, user) {
                allowed.push((id, g, g.until));
            }
        }
    }
    for t in state.temps.values() {
        let Some(g) = state.grants.get(&t.grant_id) else {
            continue;
        };
        let Some(rule) = g.on_request else {
            continue;
        };
        let approvals = t
            .approvers
            .iter()
            .filter(|a| state.approver_for(a, &t.user_id, &t.host_id))
            .count();
        let Some(m) = state.members.get(&t.user_id) else {
            continue;
        };
        if t.host_id == host_id
            && now >= t.not_before
            && now < t.not_after
            && t.not_after - t.not_before <= rule.max_secs
            && approvals >= usize::from(rule.approvals)
            && g.until.is_none_or(|u| u > now)
            && state.names(g, &t.user_id)
            && state.covers(g, host_id)
            && matches_user(&g.login, m, user)
        {
            let end = g.until.map_or(t.not_after, |u| u.min(t.not_after));
            allowed.push((&t.user_id, g, Some(end)));
        }
    }

    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();
    for (user_id, grant, end) in allowed {
        if deny.users.contains(user_id) {
            continue;
        }
        let Some(m) = state.members.get(user_id) else {
            continue;
        };
        let Some(list) = answer.key_lists.get(user_id) else {
            continue;
        };
        if answer
            .seen_versions
            .get(user_id)
            .is_some_and(|v| list.version < *v)
        {
            continue;
        }
        let Ok(keys) = list.verify_member(user_id, m, state.suite2, now) else {
            continue;
        };
        for key in keys {
            let fp = key.fingerprint();
            if !answer.live.contains(&key.line()) || deny.fingerprints.contains(&fp) {
                continue;
            }
            if grant.security_keys_only && !(key.is_security_key() && m.security_keys.contains(&fp))
            {
                continue;
            }
            let line = render(&key, &grant.options, end, user_id);
            if seen.insert(line.clone()) {
                lines.push(line);
            }
        }
    }
    lines
}

fn matches_user(login: &Login, m: &LoginMember, user: UnixUser<'_>) -> bool {
    match login {
        Login::Named { name } => name == user.name,
        Login::Own | Login::Admin => {
            user.personal_ok && login_name(login, m).is_some_and(|n| n == user.name)
        }
    }
}

fn render(key: &SshKey, o: &KeyOptions, end: Option<u64>, user_id: &str) -> String {
    let mut opts = Vec::new();
    if let Some(t) = end {
        opts.push(format!("expiry-time=\"{}\"", expiry_time(t)));
    }
    if !o.from.is_empty() {
        opts.push(format!("from=\"{}\"", o.from.join(",")));
    }
    if o.no_port_forwarding {
        opts.push("no-port-forwarding".into());
    }
    if o.no_agent_forwarding {
        opts.push("no-agent-forwarding".into());
    }
    if o.no_x11_forwarding {
        opts.push("no-X11-forwarding".into());
    }
    if key.is_security_key() {
        opts.push("verify-required".into());
    }
    let opts = if opts.is_empty() {
        String::new()
    } else {
        format!("{} ", opts.join(","))
    };
    format!("{opts}{} labterm:{user_id}", key.line())
}

/// `YYYYMMDDHHMMSSZ` in UTC, as `expiry-time=` takes it.
fn expiry_time(unix: u64) -> String {
    let days = unix / 86_400;
    let secs = unix % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;

    fn signer() -> AccountSigner {
        AccountSigner::derive(&KeyPair::generate()).unwrap()
    }

    fn key(alg: &str, seed: u8) -> SshKey {
        let mut blob = Vec::new();
        blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
        blob.extend_from_slice(alg.as_bytes());
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&[seed; 32]);
        SshKey::parse(&format!("{alg} {}", STANDARD.encode(&blob))).unwrap()
    }

    fn named(name: &str) -> Login {
        Login::Named { name: name.into() }
    }

    fn user(name: &str) -> UnixUser<'_> {
        UnixUser {
            name,
            personal_ok: true,
        }
    }

    struct World {
        log: Vec<LoginEntry>,
        st: LoginState,
        alice: AccountSigner,
        bob: AccountSigner,
        carol: AccountSigner,
        bob_key: SshKey,
        bob_sk: SshKey,
    }

    impl World {
        /// alice (manager) enrolls web-1 (tag prod.web, group Prod) and
        /// db-1 (tag staging); bob and carol are members, bob is in Ops.
        fn new() -> Self {
            let (alice, bob, carol) = (signer(), signer(), signer());
            let (e0, mut st) = LoginState::create("vault-1", "alice", &alice).unwrap();
            let mut log = vec![e0];
            let mut add = |st: &mut LoginState, body| {
                log.push(st.append("alice", &alice, body).unwrap());
            };
            add(
                &mut st,
                LoginBody::AddMember {
                    user_id: "bob".into(),
                    identity: *bob.identity(),
                },
            );
            add(
                &mut st,
                LoginBody::AddMember {
                    user_id: "carol".into(),
                    identity: *carol.identity(),
                },
            );
            add(
                &mut st,
                LoginBody::AddToGroup {
                    group_id: "ops".into(),
                    user_id: "bob".into(),
                },
            );
            add(
                &mut st,
                LoginBody::SetHostLabels {
                    host_id: "web-1".into(),
                    groups: vec!["prod".into()],
                    tags: vec!["prod.web".into()],
                },
            );
            add(
                &mut st,
                LoginBody::SetHostLabels {
                    host_id: "db-1".into(),
                    groups: vec![],
                    tags: vec!["staging".into()],
                },
            );
            add(
                &mut st,
                LoginBody::SetLoginNames {
                    user_id: "bob".into(),
                    own: Some("bob".into()),
                    admin: Some("bob-adm".into()),
                },
            );
            Self {
                log,
                st,
                alice,
                bob,
                carol,
                bob_key: key("ssh-ed25519", 1),
                bob_sk: key("sk-ssh-ed25519@openssh.com", 2),
            }
        }

        fn add(&mut self, body: LoginBody) {
            self.log
                .push(self.st.append("alice", &self.alice, body).unwrap());
        }

        fn answer(&self) -> Answer {
            let keys = [self.bob_key.clone(), self.bob_sk.clone()];
            let list = KeyList::sign("bob", &keys, 1, NOW - DAY, 30 * DAY, &self.bob).unwrap();
            Answer {
                key_lists: BTreeMap::from([("bob".to_string(), list)]),
                live: keys.iter().map(SshKey::line).collect(),
                seen_versions: BTreeMap::new(),
            }
        }

        fn lines(&self, host: &str, unix: UnixUser<'_>) -> Vec<String> {
            authorized_keys(&self.st, host, unix, &self.answer(), &Deny::default(), NOW)
        }
    }

    fn grant(id: &str, targets: Vec<Target>, login: Login, who: Vec<Who>) -> Grant {
        Grant {
            id: id.into(),
            targets,
            login,
            who,
            until: None,
            options: KeyOptions::default(),
            security_keys_only: false,
            on_request: None,
        }
    }

    fn tag(t: &str) -> Target {
        Target::Tag { tag: t.into() }
    }

    fn ops() -> Vec<Who> {
        vec![Who::Group {
            group_id: "ops".into(),
        }]
    }

    #[test]
    fn replay_matches_the_writer_and_json_round_trips() {
        let w = World::new();
        let json = serde_json::to_string(&w.log).unwrap();
        let back: Vec<LoginEntry> = serde_json::from_str(&json).unwrap();
        let replayed = LoginState::replay(&w.st.pin(), &back).unwrap();
        assert_eq!(replayed, w.st);
    }

    #[test]
    fn grant_by_tag_and_group_reaches_only_labelled_hosts() {
        let mut w = World::new();
        w.add(LoginBody::PutGrant {
            grant: grant("g1", vec![tag("prod")], named("deploy"), ops()),
        });
        let lines = w.lines("web-1", user("deploy"));
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|l| l.ends_with(" labterm:bob")));
        assert!(
            w.lines("db-1", user("deploy")).is_empty(),
            "db-1 isn't tagged prod"
        );
        assert!(w.lines("web-1", user("root")).is_empty());
        // `prod` covers `prod.web` but not `production`.
        w.add(LoginBody::SetHostLabels {
            host_id: "db-1".into(),
            groups: vec![],
            tags: vec!["production".into()],
        });
        assert!(w.lines("db-1", user("deploy")).is_empty());
    }

    #[test]
    fn unenrolled_host_and_people_outside_the_grant_get_nothing() {
        let mut w = World::new();
        w.add(LoginBody::PutGrant {
            grant: grant(
                "g1",
                vec![Target::Host {
                    host_id: "web-1".into(),
                }],
                named("deploy"),
                vec![Who::Member {
                    user_id: "carol".into(),
                }],
            ),
        });
        assert!(
            w.lines("web-1", user("deploy")).is_empty(),
            "bob isn't named"
        );
        assert!(w.lines("web-2", user("deploy")).is_empty());
    }

    #[test]
    fn server_can_remove_keys_but_never_add_them() {
        let mut w = World::new();
        w.add(LoginBody::PutGrant {
            grant: grant("g1", vec![tag("prod")], named("deploy"), ops()),
        });
        let mut a = w.answer();
        // A revoked device: the server stops listing its key.
        a.live.remove(&w.bob_key.line());
        let lines = authorized_keys(&w.st, "web-1", user("deploy"), &a, &Deny::default(), NOW);
        assert_eq!(lines.len(), 1);
        // A key the server adds to the live set but nobody signed.
        let rogue = key("ssh-ed25519", 9);
        a.live.insert(rogue.line());
        let lines = authorized_keys(&w.st, "web-1", user("deploy"), &a, &Deny::default(), NOW);
        assert!(!lines.iter().any(|l| l.contains(&rogue.line())));
        // A key list signed by someone other than bob's pinned identity.
        let forged =
            KeyList::sign("bob", std::slice::from_ref(&rogue), 9, NOW, DAY, &signer()).unwrap();
        a.key_lists.insert("bob".into(), forged);
        let lines = authorized_keys(&w.st, "web-1", user("deploy"), &a, &Deny::default(), NOW);
        assert!(lines.is_empty());
        // An older list than the host has seen: refused (no rollback).
        let mut a = w.answer();
        a.seen_versions.insert("bob".into(), 2);
        let lines = authorized_keys(&w.st, "web-1", user("deploy"), &a, &Deny::default(), NOW);
        assert!(lines.is_empty());
    }

    #[test]
    fn forged_or_server_written_entries_are_rejected() {
        let w = World::new();
        let mut st = w.st.clone();
        let mallory = signer();
        // The server can't sign a member in.
        let forged = LoginEntry::signed(
            "vault-1",
            st.head().seq + 1,
            st.head().hash,
            &st.head384(),
            "alice",
            LoginBody::AddMember {
                user_id: "mallory".into(),
                identity: *mallory.identity(),
            },
            LogSigner::suite1(&mallory),
            false,
        )
        .unwrap();
        assert!(st.apply(&forged).is_err());
        // A plain member can't either.
        assert!(
            st.append(
                "bob",
                &w.bob,
                LoginBody::AddToGroup {
                    group_id: "ops".into(),
                    user_id: "carol".into(),
                },
            )
            .is_err()
        );
        assert_eq!(st, w.st);
    }

    #[test]
    fn log_from_another_vault_rollback_and_fork_are_rejected() {
        let w = World::new();
        // Same manager, other vault.
        let (other, _) = LoginState::create("vault-2", "alice", &w.alice).unwrap();
        assert!(LoginState::replay(&w.st.pin(), &[other]).is_err());
        // Rolled back: the pinned head is missing.
        let short = &w.log[..w.log.len() - 1];
        assert!(LoginState::replay(&w.st.pin(), short).is_err());
        // Forked: a different entry at the pinned seq.
        let mut forked = w.log[..w.log.len() - 1].to_vec();
        let mut st = LoginState::replay(
            &Pin {
                vault_id: "vault-1".into(),
                genesis: w.log[0].hash(),
                head: LogHead {
                    seq: 0,
                    hash: w.log[0].hash(),
                },
            },
            &forked,
        )
        .unwrap();
        forked.push(
            st.append(
                "alice",
                &w.alice,
                LoginBody::RemoveHost {
                    host_id: "db-1".into(),
                },
            )
            .unwrap(),
        );
        assert!(LoginState::replay(&w.st.pin(), &forked).is_err());
    }

    #[test]
    fn own_and_admin_logins_need_signed_names_and_personal_users() {
        let mut w = World::new();
        w.add(LoginBody::PutGrant {
            grant: grant("own", vec![tag("prod")], Login::Own, ops()),
        });
        assert_eq!(w.lines("web-1", user("bob")).len(), 2);
        // A system user, or one outside labterm-users, is refused.
        let sys = UnixUser {
            name: "bob",
            personal_ok: false,
        };
        assert!(w.lines("web-1", sys).is_empty());
        // Carol has no signed login name, so her handle never counts.
        assert!(w.lines("web-1", user("carol")).is_empty());
        // Login names collide neither with each other nor with shared users.
        let mut st = w.st.clone();
        assert!(
            st.append(
                "alice",
                &w.alice,
                LoginBody::SetLoginNames {
                    user_id: "carol".into(),
                    own: Some("bob-adm".into()),
                    admin: None,
                },
            )
            .is_err()
        );
        assert!(
            st.append(
                "alice",
                &w.alice,
                LoginBody::PutGrant {
                    grant: grant("g", vec![tag("prod")], named("bob"), ops()),
                },
            )
            .is_err()
        );
        assert!(!valid_login_name("1bob"));
        assert!(!valid_login_name("Bob"));
    }

    #[test]
    fn admin_login_with_security_keys_only_needs_an_approved_key() {
        let mut w = World::new();
        let mut g = grant("adm", vec![tag("prod")], Login::Admin, ops());
        g.security_keys_only = true;
        w.add(LoginBody::PutGrant { grant: g });
        assert!(
            w.lines("web-1", user("bob-adm")).is_empty(),
            "no key approved yet"
        );
        w.add(LoginBody::ApproveSecurityKey {
            user_id: "bob".into(),
            fingerprint: w.bob_sk.fingerprint(),
        });
        let lines = w.lines("web-1", user("bob-adm"));
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("verify-required sk-ssh-ed25519@openssh.com "));
        // A device key with the same fingerprint list doesn't pass.
        assert!(!lines[0].contains(&w.bob_key.line()));
    }

    #[test]
    fn options_and_expiry_are_written_by_the_host() {
        let mut w = World::new();
        let mut g = grant("g1", vec![tag("prod")], named("deploy"), ops());
        g.until = Some(NOW + DAY);
        g.options = KeyOptions {
            from: vec!["192.0.2.0/24".into()],
            no_port_forwarding: true,
            no_agent_forwarding: true,
            no_x11_forwarding: false,
        };
        w.add(LoginBody::PutGrant { grant: g.clone() });
        let lines = w.lines("web-1", user("deploy"));
        let line = lines.iter().find(|l| l.contains("ssh-ed25519 ")).unwrap();
        assert_eq!(
            line,
            &format!(
                "expiry-time=\"{}\",from=\"192.0.2.0/24\",no-port-forwarding,no-agent-forwarding {} labterm:bob",
                expiry_time(NOW + DAY),
                w.bob_key.line()
            )
        );
        let authorized = authorized_keys(
            &w.st,
            "web-1",
            user("deploy"),
            &w.answer(),
            &Deny::default(),
            NOW + DAY,
        );
        assert!(authorized.is_empty(), "expired");
        // Patterns that could break out of the quotes are refused.
        g.options.from = vec!["1.2.3.4\",command=\"sh".into()];
        let mut st = w.st.clone();
        assert!(
            st.append("alice", &w.alice, LoginBody::PutGrant { grant: g })
                .is_err()
        );
    }

    #[test]
    fn key_lines_with_newlines_or_extra_fields_never_pass() {
        let good = key("ssh-ed25519", 1).line();
        for bad in [
            format!("{good}\nssh-ed25519 AAAA"),
            format!("{good}\r"),
            format!("command=\"sh\" {good}"),
            format!("ssh-ed25519  {}", &good[12..]),
            "ssh-ed25519 !!!!".to_string(),
            format!("ssh-rsa {}", &good[12..]),
            format!("ssh-ed25519 {}=", &good[12..]),
        ] {
            assert!(SshKey::parse(&bad).is_err(), "{bad:?}");
        }
        let with_comment = SshKey::parse(&format!("{good} me@laptop")).unwrap();
        assert_eq!(with_comment.line(), good);
    }

    fn on_request(w: &mut World, approvals: u8) {
        let mut g = grant("jit", vec![tag("prod")], Login::Admin, ops());
        g.on_request = Some(OnRequest {
            max_secs: 3600,
            approvals,
        });
        w.add(LoginBody::PutGrant { grant: g });
    }

    fn temp(id: &str, host: &str, from: u64, to: u64) -> LoginBody {
        LoginBody::TempGrant {
            id: id.into(),
            grant_id: "jit".into(),
            user_id: "bob".into(),
            host_id: host.into(),
            not_before: from,
            not_after: to,
        }
    }

    #[test]
    fn on_request_needs_an_approval_within_the_rule() {
        let mut w = World::new();
        on_request(&mut w, 1);
        assert!(w.lines("web-1", user("bob-adm")).is_empty(), "not standing");
        w.add(temp("r1", "web-1", NOW - 60, NOW + 3540));
        let lines = w.lines("web-1", user("bob-adm"));
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with(&format!("expiry-time=\"{}\"", expiry_time(NOW + 3540))));
        assert!(w.lines("db-1", user("bob-adm")).is_empty());
        let mut st = w.st.clone();
        // Longer than the rule, or a host the grant doesn't cover.
        assert!(
            st.append("alice", &w.alice, temp("r2", "web-1", NOW, NOW + 7200))
                .is_err()
        );
        assert!(
            st.append("alice", &w.alice, temp("r3", "db-1", NOW, NOW + 600))
                .is_err()
        );
    }

    #[test]
    fn nobody_approves_their_own_request_and_owners_only_their_hosts() {
        let mut w = World::new();
        on_request(&mut w, 1);
        // Bob owns prod hosts; he still can't approve himself.
        w.add(LoginBody::SetHostOwner {
            user_id: "bob".into(),
            targets: vec![tag("prod")],
        });
        let mut st = w.st.clone();
        assert!(
            st.append("bob", &w.bob, temp("r1", "web-1", NOW, NOW + 600))
                .is_err()
        );
        // Carol owns staging only: she can't approve for web-1.
        w.add(LoginBody::SetHostOwner {
            user_id: "carol".into(),
            targets: vec![tag("staging")],
        });
        let mut st = w.st.clone();
        assert!(
            st.append("carol", &w.carol, temp("r1", "web-1", NOW, NOW + 600))
                .is_err()
        );
        // Owners can't change standing grants.
        assert!(
            st.append(
                "carol",
                &w.carol,
                LoginBody::PutGrant {
                    grant: grant("x", vec![tag("staging")], named("root"), ops()),
                },
            )
            .is_err()
        );
        // Once Carol owns prod too, her approval counts.
        w.add(LoginBody::SetHostOwner {
            user_id: "carol".into(),
            targets: vec![tag("prod")],
        });
        w.log.push(
            w.st.append("carol", &w.carol, temp("r1", "web-1", NOW, NOW + 600))
                .unwrap(),
        );
        assert_eq!(w.lines("web-1", user("bob-adm")).len(), 2);
        // Losing the owner role takes her approval with it.
        w.add(LoginBody::RemoveHostOwner {
            user_id: "carol".into(),
        });
        assert!(w.lines("web-1", user("bob-adm")).is_empty());
    }

    #[test]
    fn two_approvals_need_two_distinct_approvers() {
        let mut w = World::new();
        on_request(&mut w, 2);
        w.add(LoginBody::SetHostOwner {
            user_id: "carol".into(),
            targets: vec![tag("prod")],
        });
        w.add(temp("r1", "web-1", NOW, NOW + 600));
        assert!(w.lines("web-1", user("bob-adm")).is_empty(), "one of two");
        let mut st = w.st.clone();
        assert!(
            st.append(
                "alice",
                &w.alice,
                LoginBody::Approve {
                    temp_id: "r1".into()
                }
            )
            .is_err()
        );
        assert!(
            st.append(
                "bob",
                &w.bob,
                LoginBody::Approve {
                    temp_id: "r1".into()
                }
            )
            .is_err()
        );
        w.log.push(
            w.st.append(
                "carol",
                &w.carol,
                LoginBody::Approve {
                    temp_id: "r1".into(),
                },
            )
            .unwrap(),
        );
        assert_eq!(w.lines("web-1", user("bob-adm")).len(), 2);
    }

    #[test]
    fn removal_and_deny_file_end_access() {
        let mut w = World::new();
        w.add(LoginBody::PutGrant {
            grant: grant("g1", vec![tag("prod")], named("deploy"), ops()),
        });
        let deny = Deny {
            users: BTreeSet::new(),
            fingerprints: BTreeSet::from([w.bob_key.fingerprint()]),
        };
        let lines = authorized_keys(&w.st, "web-1", user("deploy"), &w.answer(), &deny, NOW);
        assert_eq!(lines.len(), 1);
        let deny = Deny {
            users: BTreeSet::from(["bob".to_string()]),
            fingerprints: BTreeSet::new(),
        };
        let lines = authorized_keys(&w.st, "web-1", user("deploy"), &w.answer(), &deny, NOW);
        assert!(lines.is_empty());
        w.add(LoginBody::RemoveMember {
            user_id: "bob".into(),
        });
        assert!(w.lines("web-1", user("deploy")).is_empty());
    }

    #[test]
    fn key_lists_expire_and_need_the_pinned_identity() {
        let w = World::new();
        let k = [w.bob_key.clone()];
        let list = KeyList::sign("bob", &k, 1, NOW, DAY, &w.bob).unwrap();
        assert_eq!(list.verify("bob", w.bob.identity(), NOW).unwrap(), k);
        assert!(list.verify("bob", w.bob.identity(), NOW + DAY).is_err());
        assert!(list.verify("carol", w.bob.identity(), NOW).is_err());
        assert!(list.verify("bob", w.carol.identity(), NOW).is_err());
        assert!(KeyList::sign("bob", &k, 1, NOW, 40 * DAY, &w.bob).is_err());
        // Re-keying bob makes lists signed with the old identity useless.
        let mut w = w;
        let fresh = signer();
        w.add(LoginBody::ReKey {
            user_id: "bob".into(),
            identity: *fresh.identity(),
        });
        w.add(LoginBody::PutGrant {
            grant: grant("g1", vec![tag("prod")], named("deploy"), ops()),
        });
        assert!(w.lines("web-1", user("deploy")).is_empty());
    }

    #[test]
    fn checkpoints_bound_freshness_and_expose_hidden_entries() {
        let mut w = World::new();
        let old = Checkpoint::sign(&w.st, "alice", &w.alice, NOW - 8 * DAY);
        assert!(
            w.st.freshness(std::slice::from_ref(&old), NOW, DEFAULT_MAX_CHECKPOINT_AGE)
                .is_err()
        );
        let recent = Checkpoint::sign(&w.st, "alice", &w.alice, NOW - DAY);
        assert_eq!(
            w.st.freshness(&[old, recent.clone()], NOW, DEFAULT_MAX_CHECKPOINT_AGE)
                .unwrap(),
            NOW - DAY
        );
        // Not signed by a manager: ignored.
        let by_bob = Checkpoint::sign(&w.st, "bob", &w.bob, NOW);
        assert!(
            w.st.freshness(
                std::slice::from_ref(&by_bob),
                NOW,
                DEFAULT_MAX_CHECKPOINT_AGE
            )
            .is_err()
        );
        // A checkpoint over a newer head: the answer left entries out.
        let behind = w.st.clone();
        w.add(LoginBody::RemoveMember {
            user_id: "bob".into(),
        });
        let ahead = Checkpoint::sign(&w.st, "alice", &w.alice, NOW);
        assert!(
            behind
                .freshness(&[recent, ahead], NOW, DEFAULT_MAX_CHECKPOINT_AGE)
                .is_err()
        );
    }

    #[test]
    fn signatures_dont_cross_types() {
        let w = World::new();
        let cp = Checkpoint::sign(&w.st, "alice", &w.alice, NOW);
        let list = KeyList::sign(
            "alice",
            std::slice::from_ref(&w.bob_key),
            1,
            NOW,
            DAY,
            &w.alice,
        )
        .unwrap();
        let entry = &w.log[1];
        let id = w.alice.identity();
        assert!(id.verify(&cp.signed_bytes(), &cp.signature).is_ok());
        assert!(id.verify(&entry.signed_bytes(), &cp.signature).is_err());
        assert!(id.verify(&list.signed_bytes(id), &entry.signature).is_err());
        assert!(id.verify(&cp.signed_bytes(), &list.signature).is_err());
    }

    #[test]
    fn username_choice_follows_the_doc() {
        let mut w = World::new();
        w.add(LoginBody::PutGrant {
            grant: grant("own", vec![tag("prod")], Login::Own, ops()),
        });
        w.add(LoginBody::PutGrant {
            grant: grant("dep", vec![tag("prod")], named("deploy"), ops()),
        });
        assert_eq!(
            w.st.people_for_host("web-1"),
            BTreeSet::from(["bob".to_string()])
        );
        assert!(w.st.people_for_host("db-1").is_empty());
        let allowed = w.st.logins_for("web-1", "bob", NOW);
        assert_eq!(allowed, vec!["bob".to_string(), "deploy".to_string()]);
        assert_eq!(
            pick_login(&allowed, Some("deploy"), Some("bob")).as_deref(),
            Some("deploy")
        );
        assert_eq!(
            pick_login(&allowed, Some("root"), Some("bob")).as_deref(),
            Some("bob")
        );
        assert_eq!(pick_login(&allowed, None, Some("bob-adm")), None);
    }

    #[test]
    fn expiry_time_format() {
        assert_eq!(expiry_time(0), "19700101000000Z");
        assert_eq!(expiry_time(1_709_164_800), "20240229000000Z");
        assert_eq!(expiry_time(1_800_000_000), "20270115080000Z");
    }

    mod suite2_switch {
        use super::*;
        use crate::suite2::{AccountSecret, AccountSeed, AccountSuite2};

        struct Account {
            suite1: AccountSigner,
            suite2: AccountSuite2,
        }

        impl Account {
            fn new() -> Self {
                let secret = AccountSecret {
                    key_pair: KeyPair::generate(),
                    seed: Some(AccountSeed::generate()),
                };
                Self {
                    suite1: AccountSigner::derive(&secret.key_pair).unwrap(),
                    suite2: AccountSuite2::derive(&secret).unwrap(),
                }
            }

            fn signer(&self) -> LogSigner<'_> {
                LogSigner {
                    suite1: &self.suite1,
                    suite2: Some(&self.suite2.signing),
                }
            }

            fn keys(&self) -> Suite2Keys {
                Suite2Keys::of(&self.suite2.identity())
            }
        }

        /// alice manages, bob is a member with a grant for `deploy` on web-1;
        /// the log switched and bob's keys are confirmed.
        fn switched() -> (Vec<LoginEntry>, LoginState, Account, Account) {
            let (alice, bob) = (Account::new(), Account::new());
            let (e0, mut st) = LoginState::create("vault-1", "alice", &alice.suite1).unwrap();
            let mut log = vec![e0];
            for body in [
                LoginBody::AddMember {
                    user_id: "bob".into(),
                    identity: *bob.suite1.identity(),
                },
                LoginBody::SetHostLabels {
                    host_id: "web-1".into(),
                    groups: vec![],
                    tags: vec!["prod".into()],
                },
                LoginBody::PutGrant {
                    grant: grant(
                        "g1",
                        vec![tag("prod")],
                        named("deploy"),
                        vec![Who::Member {
                            user_id: "bob".into(),
                        }],
                    ),
                },
            ] {
                log.push(st.append("alice", &alice.suite1, body).unwrap());
            }
            log.push(
                st.switch_to_suite2("alice", alice.signer(), &alice.suite2.identity())
                    .unwrap(),
            );
            log.push(
                st.append_with(
                    "alice",
                    alice.signer(),
                    LoginBody::SetSuite2Keys {
                        user_id: "bob".into(),
                        keys: bob.keys(),
                    },
                )
                .unwrap(),
            );
            (log, st, alice, bob)
        }

        fn answer(list: KeyList, k: &SshKey) -> Answer {
            Answer {
                key_lists: BTreeMap::from([("bob".to_string(), list)]),
                live: BTreeSet::from([k.line()]),
                seen_versions: BTreeMap::new(),
            }
        }

        #[test]
        fn replay_and_json_keep_the_switch() {
            let (log, st, alice, _) = switched();
            assert!(st.is_suite2());
            assert!(log[3].pq_signature.is_none());
            assert!(log[4].pq_signature.is_some() && log[4].signature != [0; SIGNATURE_LEN]);
            assert_eq!(log[5].signature, [0; SIGNATURE_LEN]);
            let json = serde_json::to_string(&log).unwrap();
            let back: Vec<LoginEntry> = serde_json::from_str(&json).unwrap();
            assert_eq!(LoginState::replay(&st.pin(), &back).unwrap(), st);
            // A pin from before the switch still accepts the longer log.
            let early = LoginState::replay(&st.pin(), &log).unwrap();
            assert_eq!(early.member("alice").unwrap().suite2, Some(alice.keys()));
        }

        #[test]
        fn a_pinned_head_skips_old_signatures_but_not_their_bytes() {
            let (log, st, _, _) = switched();
            let pin = Pin {
                vault_id: "vault-1".into(),
                genesis: log[0].hash(),
                head: LogHead {
                    seq: 4,
                    hash: log[4].hash(),
                },
            };
            assert_eq!(LoginState::replay(&pin, &log).unwrap(), st);
            for i in [2, 4] {
                let mut bad = log.clone();
                match bad[i].pq_signature.as_mut() {
                    Some(sig) => sig[0] ^= 1,
                    None => bad[i].signature[0] ^= 1,
                }
                assert!(LoginState::replay(&pin, &bad).is_err(), "entry {i}");
            }
            let mut bad = log.clone();
            bad[5].pq_signature.as_mut().unwrap()[0] ^= 1;
            assert!(LoginState::replay(&pin, &bad).is_err());
        }

        #[test]
        fn ed25519_no_longer_counts_after_the_switch() {
            let (_, mut st, alice, _) = switched();
            let before = st.clone();
            assert!(
                st.append(
                    "alice",
                    &alice.suite1,
                    LoginBody::RemoveHost {
                        host_id: "web-1".into()
                    }
                )
                .is_err()
            );
            let forged = LoginEntry::signed(
                "vault-1",
                st.head().seq + 1,
                st.head().hash,
                &st.head384(),
                "alice",
                LoginBody::RemoveHost {
                    host_id: "web-1".into(),
                },
                LogSigner::suite1(&alice.suite1),
                false,
            )
            .unwrap();
            assert!(st.apply(&forged).is_err());
            let other = Account::new();
            assert!(
                st.append_with(
                    "alice",
                    other.signer(),
                    LoginBody::RemoveHost {
                        host_id: "web-1".into()
                    }
                )
                .is_err()
            );
            assert!(
                st.switch_to_suite2("alice", alice.signer(), &alice.suite2.identity())
                    .is_err()
            );
            assert_eq!(st, before);
        }

        #[test]
        fn hosts_take_only_ml_dsa_key_lists_on_a_switched_log() {
            let (_, st, _, bob) = switched();
            let k = key("ssh-ed25519", 7);
            let unix = UnixUser {
                name: "deploy",
                personal_ok: false,
            };
            let both =
                KeyList::sign_with("bob", std::slice::from_ref(&k), 1, NOW, DAY, bob.signer())
                    .unwrap();
            let lines = authorized_keys(
                &st,
                "web-1",
                unix,
                &answer(both.clone(), &k),
                &Deny::default(),
                NOW,
            );
            assert_eq!(lines.len(), 1);
            // The same list still serves a log that hasn't switched.
            both.verify("bob", bob.suite1.identity(), NOW).unwrap();
            // Ed25519 alone isn't enough any more.
            let old =
                KeyList::sign("bob", std::slice::from_ref(&k), 2, NOW, DAY, &bob.suite1).unwrap();
            assert!(
                authorized_keys(&st, "web-1", unix, &answer(old, &k), &Deny::default(), NOW)
                    .is_empty()
            );
            // Nor an ML-DSA-87 signature by a key the log doesn't name.
            let other = Account::new();
            let forged = KeyList::sign_with(
                "bob",
                std::slice::from_ref(&k),
                3,
                NOW,
                DAY,
                LogSigner {
                    suite1: &bob.suite1,
                    suite2: Some(&other.suite2.signing),
                },
            )
            .unwrap();
            assert!(
                authorized_keys(
                    &st,
                    "web-1",
                    unix,
                    &answer(forged, &k),
                    &Deny::default(),
                    NOW
                )
                .is_empty()
            );
        }

        #[test]
        fn a_member_without_confirmed_keys_gets_no_lines() {
            let (alice, bob) = (Account::new(), Account::new());
            let (_, mut st) = LoginState::create("vault-1", "alice", &alice.suite1).unwrap();
            for body in [
                LoginBody::AddMember {
                    user_id: "bob".into(),
                    identity: *bob.suite1.identity(),
                },
                LoginBody::SetHostLabels {
                    host_id: "web-1".into(),
                    groups: vec![],
                    tags: vec!["prod".into()],
                },
                LoginBody::PutGrant {
                    grant: grant(
                        "g1",
                        vec![tag("prod")],
                        named("deploy"),
                        vec![Who::Member {
                            user_id: "bob".into(),
                        }],
                    ),
                },
            ] {
                st.append("alice", &alice.suite1, body).unwrap();
            }
            // No suite 2 keys before the switch.
            assert!(
                st.append(
                    "alice",
                    &alice.suite1,
                    LoginBody::SetSuite2Keys {
                        user_id: "bob".into(),
                        keys: bob.keys(),
                    }
                )
                .is_err()
            );
            st.switch_to_suite2("alice", alice.signer(), &alice.suite2.identity())
                .unwrap();
            let k = key("ssh-ed25519", 8);
            let list =
                KeyList::sign_with("bob", std::slice::from_ref(&k), 1, NOW, DAY, bob.signer())
                    .unwrap();
            let unix = UnixUser {
                name: "deploy",
                personal_ok: false,
            };
            assert!(
                authorized_keys(&st, "web-1", unix, &answer(list, &k), &Deny::default(), NOW)
                    .is_empty()
            );
            // A re-key clears confirmed suite 2 keys.
            st.append_with(
                "alice",
                alice.signer(),
                LoginBody::SetSuite2Keys {
                    user_id: "bob".into(),
                    keys: bob.keys(),
                },
            )
            .unwrap();
            st.append_with(
                "alice",
                alice.signer(),
                LoginBody::ReKey {
                    user_id: "bob".into(),
                    identity: *signer().identity(),
                },
            )
            .unwrap();
            assert!(st.member("bob").unwrap().suite2.is_none());
        }

        #[test]
        fn checkpoints_of_a_switched_log_are_ml_dsa_and_name_the_sha384_head() {
            let (_, st, alice, _) = switched();
            let cp = Checkpoint::sign_with(&st, "alice", alice.signer(), NOW).unwrap();
            assert_eq!(cp.signature, [0; SIGNATURE_LEN]);
            assert_eq!(
                st.freshness(std::slice::from_ref(&cp), NOW, DAY).unwrap(),
                NOW
            );
            // An Ed25519 checkpoint doesn't count.
            let old = Checkpoint::sign(&st, "alice", &alice.suite1, NOW);
            assert!(st.freshness(&[old], NOW, DAY).is_err());
            // A signed SHA-384 head that differs from ours is a fork.
            let mut fork = Checkpoint::sign_with(&st, "alice", alice.signer(), NOW).unwrap();
            fork.head384 = Some(vec![9; 48]);
            fork.pq_signature = Some(
                alice
                    .suite2
                    .signing
                    .sign(&fork.signed_bytes_v2(), CHECKPOINT_LABEL_V2.as_bytes())
                    .unwrap(),
            );
            assert!(st.freshness(&[cp, fork], NOW, DAY).is_err());
            // Through JSON.
            let cp = Checkpoint::sign_with(&st, "alice", alice.signer(), NOW).unwrap();
            let back: Checkpoint =
                serde_json::from_str(&serde_json::to_string(&cp).unwrap()).unwrap();
            assert_eq!(back, cp);
        }
    }
}
