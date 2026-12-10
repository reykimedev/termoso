//! Signed, hash-chained membership log of a collection (or a team vault).
//!
//! Every change to who holds a collection key is an entry signed by a manager
//! with their account signing key ([`crate::signing`]) and chained to the
//! entry before it. The server stores and serves the log but can't write to
//! it: it can't name its own manager, add a reader, or swap a member's key
//! without the replay in [`verify_log`] failing.
//!
//! Rules the replay enforces:
//!
//! * Entry 0 is [`LogBody::Create`], signed by the creator, whose identity is
//!   the trust anchor. A member pins it the first time (and compares its
//!   fingerprint out of band); later devices pass the pin in.
//! * Every later entry has the next `seq`, the previous entry's hash, the same
//!   scope, and a valid signature of a current manager.
//! * Managers are added only by managers, and the last one can't leave.
//! * Ending someone's access, or replacing their key, marks a rotation owed;
//!   [`LogBody::Rotate`] moves to the next key version and clears it.
//! * Given the head a device saw last ([`LogHead`]), a log that doesn't extend
//!   it (rolled back or forked) is rejected.
//!
//! Not covered: the server can still withhold entries newer than anything a
//! device has seen (freshness), as it can withhold any data.
//!
//! # Suite 2 (CNSA 2.0)
//!
//! A log moves to ML-DSA-87 with one [`LogBody::SwitchToSuite2`] entry: a
//! manager publishes their suite 2 keys and signs the entry with both their
//! Ed25519 key (which the log trusts so far) and the new ML-DSA-87 key. From
//! then on only ML-DSA-87 signatures count: every entry carries one in
//! `pq_signature`, its Ed25519 `signature` is all zeros and isn't checked, and
//! an author needs suite 2 keys in the log ([`LogBody::SetSuite2Keys`], added
//! by a manager). The history before the switch stays as it was.
//!
//! The ML-DSA-87 signature also covers the SHA-384 hash of the entry before
//! ([`LogState::head384`]), which the replay computes itself, so the chain is
//! bound with SHA-384 even though `prev` and [`LogHead`] keep their 32-byte
//! SHA-256 form on the wire.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::CryptoError;
use crate::canon::Canon;
use crate::encoding::{serde_b64, serde_b64_array};
use crate::grant::KeyScope;
use crate::signing::{AccountIdentity, AccountSigner, SIGNATURE_LEN};
use crate::suite2::{self, KemPublicKey, SigningKeyPair, VerifyingKey};

const SIGN_LABEL: &str = "termoso/v1/collection-log";
const HASH_LABEL: &str = "termoso/v1/collection-log/hash";
const SIGN_LABEL_V2: &str = "labterm/v2/collection-log";
const HASH_LABEL_V2: &str = "labterm/v2/collection-log/hash";

/// An account's suite 2 public keys as a log names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suite2Keys {
    /// ML-KEM-1024 encapsulation key (1568 B): grants are sealed to it.
    #[serde(with = "serde_b64")]
    pub kem: Vec<u8>,
    /// ML-DSA-87 verifying key (2592 B): entries are signed with it.
    #[serde(with = "serde_b64")]
    pub sign: Vec<u8>,
}

impl Suite2Keys {
    /// The suite 2 half of an account identity.
    pub fn of(identity: &suite2::AccountIdentity2) -> Self {
        Self {
            kem: identity.kem.to_bytes(),
            sign: identity.sign.to_bytes(),
        }
    }

    /// The ML-KEM-1024 key, parsed.
    pub fn kem_public(&self) -> Result<KemPublicKey, CryptoError> {
        KemPublicKey::from_bytes(&self.kem)
    }

    /// The ML-DSA-87 key, parsed.
    pub fn verifying_key(&self) -> Result<VerifyingKey, CryptoError> {
        VerifyingKey::from_bytes(&self.sign)
    }

    pub(crate) fn check(&self) -> Result<(), CryptoError> {
        self.kem_public()?;
        self.verifying_key()?;
        Ok(())
    }

    pub(crate) fn encode(&self, c: &mut Canon) {
        c.bytes(&self.kem).bytes(&self.sign);
    }
}

/// The keys an author signs an entry with. Before a log's switch only
/// `suite1` signs; the switch entry is signed by both; after it only `suite2`.
#[derive(Clone, Copy)]
pub struct LogSigner<'a> {
    /// Ed25519 account signer.
    pub suite1: &'a AccountSigner,
    /// ML-DSA-87 account key, once the account has suite 2 keys.
    pub suite2: Option<&'a SigningKeyPair>,
}

impl<'a> LogSigner<'a> {
    /// A signer without suite 2 keys.
    pub fn suite1(signer: &'a AccountSigner) -> Self {
        Self {
            suite1: signer,
            suite2: None,
        }
    }
}

/// What a member may do with the collection's items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Read and connect.
    Read,
    /// Also change items. Managers always have it.
    Edit,
}

impl Mode {
    fn tag(self) -> u8 {
        match self {
            Mode::Read => 1,
            Mode::Edit => 2,
        }
    }
}

/// Who a rule names, other than single members. Rules say who may be
/// granted; nobody gets the key until a manager adds them as a member.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Subject {
    /// A team role (`member`, `admin`, …).
    Role {
        /// Role name.
        role: String,
    },
    /// An IdP group, by its stable SCIM id, never by display name.
    IdpGroup {
        /// SCIM `id` or `externalId`.
        scim_id: String,
    },
}

impl Subject {
    fn encode(&self, c: &mut Canon) {
        match self {
            Subject::Role { role } => c.u8(1).str(role),
            Subject::IdpGroup { scim_id } => c.u8(2).str(scim_id),
        };
    }
}

/// A row revision a rotation re-encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RowVersion {
    /// Entity id.
    pub id: String,
    /// The row's sync version after re-encryption.
    pub version: u64,
}

/// One change to the collection's membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LogBody {
    /// First entry: the author creates the collection and is its first
    /// manager, with key version 1.
    Create {
        /// The creator's identity; it signs this entry.
        identity: AccountIdentity,
    },
    /// Grant the key to a member with this identity.
    AddMember {
        /// Account id.
        user_id: String,
        /// The key the envelope is sealed to, as the manager confirmed it.
        identity: AccountIdentity,
        /// What they may do.
        mode: Mode,
    },
    /// Change a member's mode.
    ChangeMode {
        /// Account id.
        user_id: String,
        /// New mode.
        mode: Mode,
    },
    /// A manager confirmed a member's new key. Owes a rotation, since the old
    /// key may be in someone else's hands.
    ReKey {
        /// Account id.
        user_id: String,
        /// The new identity.
        identity: AccountIdentity,
    },
    /// End a member's access. Owes a rotation.
    RemoveMember {
        /// Account id.
        user_id: String,
    },
    /// Make a member (with edit) a manager.
    AddManager {
        /// Account id.
        user_id: String,
    },
    /// A manager steps down to a plain member.
    RemoveManager {
        /// Account id.
        user_id: String,
    },
    /// Set who may be granted, and with what mode.
    SetRule {
        /// Role or IdP group.
        subject: Subject,
        /// Mode for those granted through it.
        mode: Mode,
    },
    /// Drop a rule. Doesn't remove anyone already granted.
    RemoveRule {
        /// Role or IdP group.
        subject: Subject,
    },
    /// Move to the next key version after re-encrypting every row.
    Rotate {
        /// The new version: the current one plus one.
        version: u64,
        /// Every row the rotation re-encrypted.
        rows: Vec<RowVersion>,
    },
    /// A member who isn't a manager makes themselves one, signed with their
    /// own key. Only for a group whose managers all left the vault: the log
    /// can't know that, so the server checks it, and every app shows the
    /// takeover so a manager who is in fact still there notices. Owes a
    /// rotation.
    TakeOver,
    /// Move the log to ML-DSA-87: the author's suite 2 keys, signed with both
    /// their Ed25519 key and the ML-DSA-87 key named here. Only ML-DSA-87
    /// signatures count after it. Owes a rotation, so the key moves to suite
    /// 2 envelopes.
    SwitchToSuite2 {
        /// The author's suite 2 keys.
        keys: Suite2Keys,
    },
    /// After the switch: a manager confirmed a member's suite 2 keys (checked
    /// against the member's binding proof). Replacing keys a member already
    /// had owes a rotation, like [`LogBody::ReKey`].
    SetSuite2Keys {
        /// Account id.
        user_id: String,
        /// Their suite 2 keys.
        keys: Suite2Keys,
    },
}

impl LogBody {
    fn encode(&self, c: &mut Canon) {
        match self {
            LogBody::Create { identity } => {
                c.u8(1);
                encode_identity(c, identity);
            }
            LogBody::AddMember {
                user_id,
                identity,
                mode,
            } => {
                c.u8(2).str(user_id);
                encode_identity(c, identity);
                c.u8(mode.tag());
            }
            LogBody::ChangeMode { user_id, mode } => {
                c.u8(3).str(user_id).u8(mode.tag());
            }
            LogBody::ReKey { user_id, identity } => {
                c.u8(4).str(user_id);
                encode_identity(c, identity);
            }
            LogBody::RemoveMember { user_id } => {
                c.u8(5).str(user_id);
            }
            LogBody::AddManager { user_id } => {
                c.u8(6).str(user_id);
            }
            LogBody::RemoveManager { user_id } => {
                c.u8(7).str(user_id);
            }
            LogBody::SetRule { subject, mode } => {
                c.u8(8);
                subject.encode(c);
                c.u8(mode.tag());
            }
            LogBody::RemoveRule { subject } => {
                c.u8(9);
                subject.encode(c);
            }
            LogBody::Rotate { version, rows } => {
                c.u8(10).u64(*version).u64(rows.len() as u64);
                for r in rows {
                    c.str(&r.id).u64(r.version);
                }
            }
            LogBody::TakeOver => {
                c.u8(11);
            }
            LogBody::SwitchToSuite2 { keys } => {
                c.u8(12);
                keys.encode(c);
            }
            LogBody::SetSuite2Keys { user_id, keys } => {
                c.u8(13).str(user_id);
                keys.encode(c);
            }
        }
    }
}

fn encode_identity(c: &mut Canon, id: &AccountIdentity) {
    c.fixed(&id.box_public).fixed(&id.sign_public);
}

/// A signed log entry, as stored by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// The collection (or vault) the log belongs to.
    pub scope: KeyScope,
    /// Position in the log, from 0.
    pub seq: u64,
    /// Hash of the entry before, all zeros for entry 0.
    #[serde(with = "serde_b64_array")]
    pub prev: [u8; 32],
    /// Account id of the manager who signed it.
    pub author: String,
    /// The change.
    pub body: LogBody,
    /// Ed25519 signature over [`LogEntry::signed_bytes`]. All zeros, and not
    /// checked, after the log's switch to suite 2.
    #[serde(with = "serde_b64_array")]
    pub signature: [u8; SIGNATURE_LEN],
    /// ML-DSA-87 signature over [`LogEntry::signed_bytes_v2`]: on the switch
    /// entry and every entry after it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub pq_signature: Option<Vec<u8>>,
}

pub(crate) mod serde_b64_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::encoding::{b64, unb64};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => s.serialize_some(&b64(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| unb64(&s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

impl LogEntry {
    /// The bytes the author signs: every field but the signature, encoded
    /// canonically.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new(SIGN_LABEL);
        self.scope.encode(&mut c);
        c.u64(self.seq).fixed(&self.prev).str(&self.author);
        self.body.encode(&mut c);
        c.finish()
    }

    /// The bytes the ML-DSA-87 signature covers: as [`LogEntry::signed_bytes`]
    /// under the suite 2 label, plus the SHA-384 hash of the entry before
    /// (`prev384`, from [`LogState::head384`]).
    pub fn signed_bytes_v2(&self, prev384: &[u8; 48]) -> Vec<u8> {
        let mut c = Canon::new(SIGN_LABEL_V2);
        self.scope.encode(&mut c);
        c.u64(self.seq)
            .fixed(&self.prev)
            .fixed(prev384)
            .str(&self.author);
        self.body.encode(&mut c);
        c.finish()
    }

    /// Hash that the next entry chains to.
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
        scope: KeyScope,
        seq: u64,
        prev: [u8; 32],
        prev384: &[u8; 48],
        author: &str,
        body: LogBody,
        signer: LogSigner<'_>,
        suite2_log: bool,
    ) -> Result<Self, CryptoError> {
        let switch = matches!(body, LogBody::SwitchToSuite2 { .. });
        let mut e = Self {
            scope,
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
            let pq = signer.suite2.ok_or(CryptoError::Log(
                "this log is signed with ML-DSA-87, and the account has no suite 2 keys",
            ))?;
            e.pq_signature = Some(pq.sign(&e.signed_bytes_v2(prev384), SIGN_LABEL_V2.as_bytes())?);
        }
        Ok(e)
    }
}

/// The last entry a device has seen, to detect a rolled-back or forked log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogHead {
    /// Its `seq`.
    pub seq: u64,
    /// Its hash.
    #[serde(with = "serde_b64_array")]
    pub hash: [u8; 32],
}

/// A member as the log says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The identity their key is sealed to.
    pub identity: AccountIdentity,
    /// What they may do.
    pub mode: Mode,
    /// Whether they manage the collection.
    pub manager: bool,
    /// Their suite 2 keys, once a manager confirmed them (suite 2 logs only).
    pub suite2: Option<Suite2Keys>,
}

/// What a row's key version means against the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowKey {
    /// The current version: accept.
    Current,
    /// An older version: someone removed could have made it, reject.
    Stale,
    /// A newer version the log hasn't reached yet (a rotation in progress):
    /// keep it aside until the log catches up.
    Ahead,
}

/// A member who took over a group without a manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakeOver {
    /// Position of the entry in the log.
    pub seq: u64,
    /// Account id of the member who took over.
    pub user_id: String,
}

/// The collection's membership after replaying its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogState {
    scope: KeyScope,
    creator: String,
    creator_identity: AccountIdentity,
    members: BTreeMap<String, Member>,
    rules: BTreeMap<Subject, Mode>,
    version: u64,
    rotation_owed: bool,
    rotated_rows: Vec<RowVersion>,
    takeovers: Vec<TakeOver>,
    head: LogHead,
    head384: [u8; 48],
    suite2: bool,
}

impl LogState {
    /// Start a new log: returns the signed first entry and the state after it.
    pub fn create(
        scope: KeyScope,
        creator: &str,
        signer: &AccountSigner,
    ) -> Result<(LogEntry, Self), CryptoError> {
        let entry = LogEntry::signed(
            scope.clone(),
            0,
            [0; 32],
            &[0; 48],
            creator,
            LogBody::Create {
                identity: *signer.identity(),
            },
            LogSigner::suite1(signer),
            false,
        )?;
        let state = Self::genesis(&scope, &entry, None)?;
        Ok((entry, state))
    }

    fn genesis(
        scope: &KeyScope,
        entry: &LogEntry,
        pinned_creator: Option<&AccountIdentity>,
    ) -> Result<Self, CryptoError> {
        let LogBody::Create { identity } = &entry.body else {
            return Err(CryptoError::Log(
                "the first entry must create the collection",
            ));
        };
        if &entry.scope != scope {
            return Err(CryptoError::Log("entry belongs to another collection"));
        }
        if entry.seq != 0 || entry.prev != [0; 32] {
            return Err(CryptoError::Log("the first entry must start the chain"));
        }
        if pinned_creator.is_some_and(|p| p != identity) {
            return Err(CryptoError::Log("creator key differs from the pinned one"));
        }
        if entry.pq_signature.is_some() {
            return Err(CryptoError::Log("the first entry is signed with Ed25519"));
        }
        identity.verify(&entry.signed_bytes(), &entry.signature)?;
        let mut members = BTreeMap::new();
        members.insert(
            entry.author.clone(),
            Member {
                identity: *identity,
                mode: Mode::Edit,
                manager: true,
                suite2: None,
            },
        );
        Ok(Self {
            scope: scope.clone(),
            creator: entry.author.clone(),
            creator_identity: *identity,
            members,
            rules: BTreeMap::new(),
            version: 1,
            rotation_owed: false,
            rotated_rows: Vec::new(),
            takeovers: Vec::new(),
            head: LogHead {
                seq: 0,
                hash: entry.hash(),
            },
            head384: entry.hash384(&[0; 48]),
            suite2: false,
        })
    }

    /// Sign `body` as manager `author` with their Ed25519 key and apply it.
    /// Returns the entry to send to the server. Fails on a log that switched
    /// to suite 2: use [`LogState::append_with`].
    pub fn append(
        &mut self,
        author: &str,
        signer: &AccountSigner,
        body: LogBody,
    ) -> Result<LogEntry, CryptoError> {
        self.append_with(author, LogSigner::suite1(signer), body)
    }

    /// Sign `body` as manager `author` with the keys the log needs (see
    /// [`LogSigner`]) and apply it. Returns the entry to send to the server.
    pub fn append_with(
        &mut self,
        author: &str,
        signer: LogSigner<'_>,
        body: LogBody,
    ) -> Result<LogEntry, CryptoError> {
        let entry = LogEntry::signed(
            self.scope.clone(),
            self.head.seq + 1,
            self.head.hash,
            &self.head384,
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
    ) -> Result<LogEntry, CryptoError> {
        self.append_with(
            author,
            signer,
            LogBody::SwitchToSuite2 {
                keys: Suite2Keys::of(identity),
            },
        )
    }

    /// Check `entry` against the state and apply it. Leaves the state as it
    /// was when the entry is rejected.
    pub fn apply(&mut self, entry: &LogEntry) -> Result<(), CryptoError> {
        self.apply_inner(entry, true)
    }

    /// [`LogState::apply`], optionally without the signature check: only for
    /// entries up to a head this device verified before, which the caller
    /// then requires the log to contain unchanged ([`verify_log`]).
    fn apply_inner(&mut self, entry: &LogEntry, verify: bool) -> Result<(), CryptoError> {
        if entry.scope != self.scope {
            return Err(CryptoError::Log("entry belongs to another collection"));
        }
        if entry.seq != self.head.seq + 1 || entry.prev != self.head.hash {
            return Err(CryptoError::Log("entry doesn't follow the previous one"));
        }
        let author = if matches!(entry.body, LogBody::TakeOver) {
            // Signed by the member taking over, who isn't a manager yet.
            self.members
                .get(&entry.author)
                .filter(|m| !m.manager)
                .ok_or(CryptoError::Log(
                    "only a member who isn't a manager can take over",
                ))?
        } else {
            self.members
                .get(&entry.author)
                .filter(|m| m.manager)
                .ok_or(CryptoError::Log("entry isn't signed by a manager"))?
        };
        if verify {
            self.check_signature(author, entry)?;
        }

        let mut next = self.clone();
        if matches!(entry.body, LogBody::TakeOver) {
            let m = next.member_mut(&entry.author)?;
            m.manager = true;
            m.mode = Mode::Edit;
            next.rotation_owed = true;
            next.takeovers.push(TakeOver {
                seq: entry.seq,
                user_id: entry.author.clone(),
            });
        } else if let LogBody::SwitchToSuite2 { keys } = &entry.body {
            keys.check()?;
            next.member_mut(&entry.author)?.suite2 = Some(keys.clone());
            next.suite2 = true;
            // The current key went out in X25519 envelopes, which someone
            // may keep until they can open them.
            next.rotation_owed = true;
        } else {
            next.change(&entry.body)?;
        }
        next.head = LogHead {
            seq: entry.seq,
            hash: entry.hash(),
        };
        next.head384 = entry.hash384(&self.head384);
        *self = next;
        Ok(())
    }

    /// Ed25519 before the switch, both on the switch entry, ML-DSA-87 only
    /// after it.
    fn check_signature(&self, author: &Member, entry: &LogEntry) -> Result<(), CryptoError> {
        let pq_keys = match (&entry.body, self.suite2) {
            (LogBody::SwitchToSuite2 { .. }, true) => {
                return Err(CryptoError::Log("the log already uses suite 2"));
            }
            (LogBody::SwitchToSuite2 { keys }, false) => {
                author
                    .identity
                    .verify(&entry.signed_bytes(), &entry.signature)?;
                keys
            }
            (_, false) => {
                if entry.pq_signature.is_some() {
                    return Err(CryptoError::Log(
                        "an ML-DSA-87 signature before the log's switch",
                    ));
                }
                return author
                    .identity
                    .verify(&entry.signed_bytes(), &entry.signature);
            }
            (_, true) => author.suite2.as_ref().ok_or(CryptoError::Log(
                "the author has no suite 2 keys in this log",
            ))?,
        };
        let sig = entry
            .pq_signature
            .as_deref()
            .ok_or(CryptoError::Log("entry has no ML-DSA-87 signature"))?;
        pq_keys.verifying_key()?.verify(
            &entry.signed_bytes_v2(&self.head384),
            SIGN_LABEL_V2.as_bytes(),
            sig,
        )
    }

    fn change(&mut self, body: &LogBody) -> Result<(), CryptoError> {
        match body {
            LogBody::Create { .. } => {
                return Err(CryptoError::Log("a collection is created only once"));
            }
            // Handled in `apply`, which checks who signed it.
            LogBody::TakeOver => {
                return Err(CryptoError::Log("a takeover needs its own signer check"));
            }
            LogBody::AddMember {
                user_id,
                identity,
                mode,
            } => {
                if self.members.contains_key(user_id) {
                    return Err(CryptoError::Log("already a member"));
                }
                self.members.insert(
                    user_id.clone(),
                    Member {
                        identity: *identity,
                        mode: *mode,
                        manager: false,
                        suite2: None,
                    },
                );
            }
            LogBody::ChangeMode { user_id, mode } => {
                let m = self.member_mut(user_id)?;
                if m.manager && *mode != Mode::Edit {
                    return Err(CryptoError::Log("managers keep edit"));
                }
                m.mode = *mode;
            }
            LogBody::ReKey { user_id, identity } => {
                let m = self.member_mut(user_id)?;
                if m.identity == *identity {
                    return Err(CryptoError::Log("the key didn't change"));
                }
                m.identity = *identity;
                // New account keys (a recovery reset) make the old suite 2
                // keys stale too; a manager confirms the new ones.
                m.suite2 = None;
                self.rotation_owed = true;
            }
            LogBody::RemoveMember { user_id } => {
                let manager = self.member_mut(user_id)?.manager;
                if manager && self.manager_count() == 1 {
                    return Err(CryptoError::Log("the last manager can't leave"));
                }
                self.members.remove(user_id);
                self.rotation_owed = true;
            }
            LogBody::AddManager { user_id } => {
                let m = self.member_mut(user_id)?;
                if m.manager {
                    return Err(CryptoError::Log("already a manager"));
                }
                if m.mode != Mode::Edit {
                    return Err(CryptoError::Log("managers need edit"));
                }
                m.manager = true;
            }
            LogBody::RemoveManager { user_id } => {
                let count = self.manager_count();
                let m = self.member_mut(user_id)?;
                if !m.manager {
                    return Err(CryptoError::Log("not a manager"));
                }
                if count == 1 {
                    return Err(CryptoError::Log("the last manager can't leave"));
                }
                m.manager = false;
            }
            LogBody::SetRule { subject, mode } => {
                self.rules.insert(subject.clone(), *mode);
            }
            LogBody::RemoveRule { subject } => {
                if self.rules.remove(subject).is_none() {
                    return Err(CryptoError::Log("no such rule"));
                }
            }
            LogBody::Rotate { version, rows } => {
                if *version != self.version + 1 {
                    return Err(CryptoError::Log("rotation must move to the next version"));
                }
                self.version = *version;
                self.rotation_owed = false;
                self.rotated_rows = rows.clone();
            }
            // The author is checked in `apply`; `check_signature` already
            // refused a second switch.
            LogBody::SwitchToSuite2 { .. } => {
                return Err(CryptoError::Log("a switch needs its own signer check"));
            }
            LogBody::SetSuite2Keys { user_id, keys } => {
                if !self.suite2 {
                    return Err(CryptoError::Log("the log doesn't use suite 2 yet"));
                }
                keys.check()?;
                let m = self.member_mut(user_id)?;
                match &m.suite2 {
                    Some(old) if old == keys => {
                        return Err(CryptoError::Log("the key didn't change"));
                    }
                    Some(_) => {
                        m.suite2 = Some(keys.clone());
                        self.rotation_owed = true;
                    }
                    None => m.suite2 = Some(keys.clone()),
                }
            }
        }
        Ok(())
    }

    fn member_mut(&mut self, user_id: &str) -> Result<&mut Member, CryptoError> {
        self.members
            .get_mut(user_id)
            .ok_or(CryptoError::Log("not a member"))
    }

    fn manager_count(&self) -> usize {
        self.members.values().filter(|m| m.manager).count()
    }

    /// The collection (or vault).
    pub fn scope(&self) -> &KeyScope {
        &self.scope
    }

    /// The creator's account id and identity: the trust anchor to pin.
    pub fn creator(&self) -> (&str, &AccountIdentity) {
        (&self.creator, &self.creator_identity)
    }

    /// A member, if they hold the key.
    pub fn member(&self, user_id: &str) -> Option<&Member> {
        self.members.get(user_id)
    }

    /// Every member, by account id.
    pub fn members(&self) -> &BTreeMap<String, Member> {
        &self.members
    }

    /// The manager whose envelopes we accept, by account id.
    pub fn manager(&self, user_id: &str) -> Option<&AccountIdentity> {
        self.members
            .get(user_id)
            .filter(|m| m.manager)
            .map(|m| &m.identity)
    }

    /// Rules for who may be granted.
    pub fn rules(&self) -> &BTreeMap<Subject, Mode> {
        &self.rules
    }

    /// Current key version.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Whether someone's access ended (or a key changed) since the last
    /// rotation.
    pub fn rotation_owed(&self) -> bool {
        self.rotation_owed
    }

    /// Rows the last rotation re-encrypted.
    pub fn rotated_rows(&self) -> &[RowVersion] {
        &self.rotated_rows
    }

    /// Every takeover, oldest first.
    pub fn takeovers(&self) -> &[TakeOver] {
        &self.takeovers
    }

    /// The last entry applied.
    pub fn head(&self) -> LogHead {
        self.head
    }

    /// SHA-384 hash of the last entry applied, which the next entry's
    /// ML-DSA-87 signature covers.
    pub fn head384(&self) -> [u8; 48] {
        self.head384
    }

    /// Whether the log switched to ML-DSA-87 signatures.
    pub fn is_suite2(&self) -> bool {
        self.suite2
    }

    /// How to treat a row encrypted with key version `key_version`.
    pub fn row_key(&self, key_version: u64) -> RowKey {
        match key_version.cmp(&self.version) {
            std::cmp::Ordering::Equal => RowKey::Current,
            std::cmp::Ordering::Less => RowKey::Stale,
            std::cmp::Ordering::Greater => RowKey::Ahead,
        }
    }
}

/// Replay a whole log. `pinned_creator` is the creator identity this account
/// pinned (none the first time); `known_head` is the last head this device
/// saw, which the log has to contain unchanged.
///
/// Entries up to `known_head` were verified when this device saw them, and
/// their hash chain ends in that head, so their signatures aren't checked
/// again (an ML-DSA-87 check per entry adds up on long logs): if any of them
/// differs, the head doesn't match and the replay fails. Every rule except
/// the signature still runs on them, and entries after the head are checked
/// in full.
pub fn verify_log(
    scope: &KeyScope,
    entries: &[LogEntry],
    pinned_creator: Option<&AccountIdentity>,
    known_head: Option<&LogHead>,
) -> Result<LogState, CryptoError> {
    let (first, rest) = entries
        .split_first()
        .ok_or(CryptoError::Log("the log is empty"))?;
    let mut state = LogState::genesis(scope, first, pinned_creator)?;
    let mut seen_known = known_head.is_none_or(|k| k == &state.head);
    let verified_up_to = known_head.map(|k| k.seq);
    for e in rest {
        state.apply_inner(e, verified_up_to.is_none_or(|n| e.seq > n))?;
        if known_head.is_some_and(|k| k == &state.head) {
            seen_known = true;
        }
    }
    if !seen_known {
        return Err(CryptoError::Log("the log was rolled back or forked"));
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    fn signer() -> AccountSigner {
        AccountSigner::derive(&KeyPair::generate()).unwrap()
    }

    fn scope() -> KeyScope {
        KeyScope::collection("vault-1", "coll-1")
    }

    /// alice creates, adds bob (read) and carol (edit, manager).
    fn setup() -> (
        Vec<LogEntry>,
        LogState,
        AccountSigner,
        AccountSigner,
        AccountSigner,
    ) {
        let (alice, bob, carol) = (signer(), signer(), signer());
        let (e0, mut st) = LogState::create(scope(), "alice", &alice).unwrap();
        let mut log = vec![e0];
        log.push(
            st.append(
                "alice",
                &alice,
                LogBody::AddMember {
                    user_id: "bob".into(),
                    identity: *bob.identity(),
                    mode: Mode::Read,
                },
            )
            .unwrap(),
        );
        log.push(
            st.append(
                "alice",
                &alice,
                LogBody::AddMember {
                    user_id: "carol".into(),
                    identity: *carol.identity(),
                    mode: Mode::Edit,
                },
            )
            .unwrap(),
        );
        log.push(
            st.append(
                "alice",
                &alice,
                LogBody::AddManager {
                    user_id: "carol".into(),
                },
            )
            .unwrap(),
        );
        (log, st, alice, bob, carol)
    }

    #[test]
    fn replay_matches_the_writer() {
        let (log, st, alice, _, carol) = setup();
        let replayed = verify_log(&scope(), &log, Some(alice.identity()), None).unwrap();
        assert_eq!(replayed, st);
        assert_eq!(replayed.version(), 1);
        assert_eq!(replayed.manager("carol"), Some(carol.identity()));
        assert_eq!(replayed.manager("bob"), None);
        assert_eq!(replayed.member("bob").unwrap().mode, Mode::Read);
        assert_eq!(replayed.creator().0, "alice");
    }

    #[test]
    fn json_round_trip_keeps_signatures_valid() {
        let (log, st, ..) = setup();
        let json = serde_json::to_string(&log).unwrap();
        let back: Vec<LogEntry> = serde_json::from_str(&json).unwrap();
        assert_eq!(verify_log(&scope(), &back, None, None).unwrap(), st);
    }

    #[test]
    fn a_non_manager_or_the_server_cannot_write() {
        let (log, mut st, _, bob, _) = setup();
        // bob is a member, not a manager.
        let before = st.clone();
        assert!(
            st.append(
                "bob",
                &bob,
                LogBody::AddMember {
                    user_id: "mallory".into(),
                    identity: *signer().identity(),
                    mode: Mode::Read,
                },
            )
            .is_err()
        );
        assert_eq!(st, before);

        // The server claims alice wrote it but signs with its own key.
        let server = signer();
        let forged = LogEntry::signed(
            scope(),
            log.len() as u64,
            st.head().hash,
            &st.head384(),
            "alice",
            LogBody::AddMember {
                user_id: "server".into(),
                identity: *server.identity(),
                mode: Mode::Edit,
            },
            LogSigner::suite1(&server),
            false,
        )
        .unwrap();
        assert!(matches!(st.apply(&forged), Err(CryptoError::Signature)));
    }

    #[test]
    fn the_server_cannot_name_its_own_creator_once_pinned() {
        let (log, _, alice, ..) = setup();
        let server = signer();
        let (fake0, _) = LogState::create(scope(), "alice", &server).unwrap();
        let mut fake = log.clone();
        fake[0] = fake0;
        assert!(verify_log(&scope(), &fake, Some(alice.identity()), None).is_err());
        // Even unpinned, the rest of the chain no longer links.
        assert!(verify_log(&scope(), &fake, None, None).is_err());
    }

    #[test]
    fn tampering_reordering_and_other_scopes_are_rejected() {
        let (log, ..) = setup();

        let mut tampered = log.clone();
        if let LogBody::AddMember { mode, .. } = &mut tampered[1].body {
            *mode = Mode::Edit;
        }
        assert!(verify_log(&scope(), &tampered, None, None).is_err());

        let mut swapped = log.clone();
        swapped.swap(1, 2);
        assert!(verify_log(&scope(), &swapped, None, None).is_err());

        let mut dropped = log.clone();
        dropped.remove(1);
        assert!(verify_log(&scope(), &dropped, None, None).is_err());

        let other = KeyScope::collection("vault-1", "coll-2");
        assert!(verify_log(&other, &log, None, None).is_err());
        assert!(verify_log(&scope(), &[], None, None).is_err());
    }

    #[test]
    fn rollback_and_fork_are_detected_with_a_known_head() {
        let (log, st, ..) = setup();
        let head = st.head();
        verify_log(&scope(), &log, None, Some(&head)).unwrap();
        // Served an older prefix.
        assert!(verify_log(&scope(), &log[..3], None, Some(&head)).is_err());
        // An older known head is fine as long as the log extends it.
        let older = verify_log(&scope(), &log[..2], None, None).unwrap().head();
        verify_log(&scope(), &log, None, Some(&older)).unwrap();
    }

    #[test]
    fn removal_owes_a_rotation_and_rotation_moves_the_version() {
        let (_, mut st, alice, ..) = setup();
        st.append(
            "alice",
            &alice,
            LogBody::RemoveMember {
                user_id: "bob".into(),
            },
        )
        .unwrap();
        assert!(st.rotation_owed());
        assert!(st.member("bob").is_none());

        assert!(
            st.append(
                "alice",
                &alice,
                LogBody::Rotate {
                    version: 3,
                    rows: vec![]
                }
            )
            .is_err()
        );
        let rows = vec![RowVersion {
            id: "host-1".into(),
            version: 7,
        }];
        st.append(
            "alice",
            &alice,
            LogBody::Rotate {
                version: 2,
                rows: rows.clone(),
            },
        )
        .unwrap();
        assert!(!st.rotation_owed());
        assert_eq!(st.version(), 2);
        assert_eq!(st.rotated_rows(), rows.as_slice());
        assert_eq!(st.row_key(1), RowKey::Stale);
        assert_eq!(st.row_key(2), RowKey::Current);
        assert_eq!(st.row_key(3), RowKey::Ahead);
    }

    #[test]
    fn manager_rules() {
        let (_, mut st, alice, bob, carol) = setup();
        // A reader can't become a manager, a manager can't drop to read.
        assert!(
            st.append(
                "alice",
                &alice,
                LogBody::AddManager {
                    user_id: "bob".into()
                }
            )
            .is_err()
        );
        assert!(
            st.append(
                "alice",
                &alice,
                LogBody::ChangeMode {
                    user_id: "carol".into(),
                    mode: Mode::Read
                }
            )
            .is_err()
        );
        // Carol removes alice as manager, then can't leave as the last one.
        st.append(
            "carol",
            &carol,
            LogBody::RemoveManager {
                user_id: "alice".into(),
            },
        )
        .unwrap();
        assert!(
            st.append(
                "carol",
                &carol,
                LogBody::RemoveManager {
                    user_id: "carol".into()
                }
            )
            .is_err()
        );
        assert!(
            st.append(
                "carol",
                &carol,
                LogBody::RemoveMember {
                    user_id: "carol".into()
                }
            )
            .is_err()
        );
        // Alice no longer signs anything that counts.
        assert!(
            st.append(
                "alice",
                &alice,
                LogBody::RemoveMember {
                    user_id: "bob".into()
                }
            )
            .is_err()
        );
        // A key change needs a manager and owes a rotation.
        st.append(
            "carol",
            &carol,
            LogBody::ReKey {
                user_id: "bob".into(),
                identity: *signer().identity(),
            },
        )
        .unwrap();
        assert!(st.rotation_owed());
        assert_ne!(st.member("bob").unwrap().identity, *bob.identity());
    }

    #[test]
    fn rules_are_set_and_removed_by_scim_id() {
        let (_, mut st, alice, ..) = setup();
        let ops = Subject::IdpGroup {
            scim_id: "8f0c-example".into(),
        };
        st.append(
            "alice",
            &alice,
            LogBody::SetRule {
                subject: ops.clone(),
                mode: Mode::Read,
            },
        )
        .unwrap();
        assert_eq!(st.rules().get(&ops), Some(&Mode::Read));
        st.append(
            "alice",
            &alice,
            LogBody::RemoveRule {
                subject: ops.clone(),
            },
        )
        .unwrap();
        assert!(
            st.append("alice", &alice, LogBody::RemoveRule { subject: ops })
                .is_err()
        );
    }

    #[test]
    fn a_member_takes_over_visibly_and_owes_a_rotation() {
        let (mut log, mut st, alice, bob, _) = setup();
        log.push(st.append("bob", &bob, LogBody::TakeOver).unwrap());
        let replayed = verify_log(&scope(), &log, Some(alice.identity()), None).unwrap();
        assert_eq!(replayed, st);
        let bob_now = replayed.member("bob").unwrap();
        assert!(bob_now.manager);
        assert_eq!(bob_now.mode, Mode::Edit);
        assert!(replayed.rotation_owed());
        assert_eq!(
            replayed.takeovers(),
            &[TakeOver {
                seq: 4,
                user_id: "bob".into()
            }]
        );
        // As a manager now, bob removes alice.
        st.append(
            "bob",
            &bob,
            LogBody::RemoveMember {
                user_id: "alice".into(),
            },
        )
        .unwrap();
        assert!(st.member("alice").is_none());
    }

    #[test]
    fn only_a_plain_member_can_take_over() {
        let (_, mut st, alice, bob, _) = setup();
        let before = st.clone();
        // A manager already is one.
        assert!(st.append("alice", &alice, LogBody::TakeOver).is_err());
        // Someone outside the log can't.
        assert!(st.append("mallory", &signer(), LogBody::TakeOver).is_err());
        // Nor can a member's name with someone else's signature.
        assert!(st.append("bob", &alice, LogBody::TakeOver).is_err());
        assert_eq!(st, before);
        assert!(st.append("bob", &bob, LogBody::TakeOver).is_ok());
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

        /// alice creates, adds bob (edit), switches and confirms bob's keys.
        fn switched() -> (Vec<LogEntry>, LogState, Account, Account) {
            let (alice, bob) = (Account::new(), Account::new());
            let (e0, mut st) = LogState::create(scope(), "alice", &alice.suite1).unwrap();
            let mut log = vec![e0];
            log.push(
                st.append(
                    "alice",
                    &alice.suite1,
                    LogBody::AddMember {
                        user_id: "bob".into(),
                        identity: *bob.suite1.identity(),
                        mode: Mode::Edit,
                    },
                )
                .unwrap(),
            );
            log.push(
                st.switch_to_suite2("alice", alice.signer(), &alice.suite2.identity())
                    .unwrap(),
            );
            log.push(
                st.append_with(
                    "alice",
                    alice.signer(),
                    LogBody::SetSuite2Keys {
                        user_id: "bob".into(),
                        keys: bob.keys(),
                    },
                )
                .unwrap(),
            );
            (log, st, alice, bob)
        }

        #[test]
        fn switch_entry_is_dual_signed_and_later_entries_ml_dsa_only() {
            let (log, st, alice, _) = switched();
            assert!(st.is_suite2());
            assert!(log[1].pq_signature.is_none());
            assert_ne!(log[2].signature, [0; SIGNATURE_LEN]);
            assert!(log[2].pq_signature.is_some());
            assert_eq!(log[3].signature, [0; SIGNATURE_LEN]);
            assert_eq!(
                log[3].pq_signature.as_ref().map(Vec::len),
                Some(suite2::DSA_SIGNATURE_LEN)
            );
            assert_eq!(st.member("alice").unwrap().suite2, Some(alice.keys()));

            let replay = verify_log(&scope(), &log, Some(alice.suite1.identity()), None).unwrap();
            assert_eq!(replay, st);

            // Through JSON, as the server stores it; old entries stay as they were.
            let json = serde_json::to_string(&log).unwrap();
            let back: Vec<LogEntry> = serde_json::from_str(&json).unwrap();
            assert_eq!(back, log);
            assert!(
                !serde_json::to_string(&log[1])
                    .unwrap()
                    .contains("pq_signature")
            );
            assert_eq!(verify_log(&scope(), &back, None, None).unwrap(), st);
        }

        #[test]
        fn ed25519_no_longer_counts_after_the_switch() {
            let (_, mut st, alice, _) = switched();
            let before = st.clone();
            // The suite 1 key alone can't write any more.
            assert!(
                st.append(
                    "alice",
                    &alice.suite1,
                    LogBody::RemoveMember {
                        user_id: "bob".into()
                    }
                )
                .is_err()
            );
            // Nor can an entry with a valid Ed25519 signature and no ML-DSA-87 one.
            let forged = LogEntry::signed(
                scope(),
                st.head().seq + 1,
                st.head().hash,
                &st.head384(),
                "alice",
                LogBody::RemoveMember {
                    user_id: "bob".into(),
                },
                LogSigner::suite1(&alice.suite1),
                false,
            )
            .unwrap();
            assert!(st.apply(&forged).is_err());
            // Nor an ML-DSA-87 signature from a key the log doesn't name.
            let other = Account::new();
            let forged = LogEntry::signed(
                scope(),
                st.head().seq + 1,
                st.head().hash,
                &st.head384(),
                "alice",
                LogBody::RemoveMember {
                    user_id: "bob".into(),
                },
                other.signer(),
                true,
            )
            .unwrap();
            assert!(st.apply(&forged).is_err());
            assert_eq!(st, before);
        }

        #[test]
        fn a_known_head_skips_old_signatures_but_not_their_bytes() {
            let (log, st, alice, _) = switched();
            let head = log[2].hash();
            let known = LogHead { seq: 2, hash: head };
            // Same result as a full replay.
            assert_eq!(verify_log(&scope(), &log, None, Some(&known)).unwrap(), st);
            // A changed signature before the head changes its hash: refused.
            let mut bad = log.clone();
            bad[1].signature[0] ^= 1;
            assert!(verify_log(&scope(), &bad, None, Some(&known)).is_err());
            let mut bad = log.clone();
            if let Some(sig) = bad[2].pq_signature.as_mut() {
                sig[0] ^= 1;
            }
            assert!(verify_log(&scope(), &bad, None, Some(&known)).is_err());
            // After the head, signatures are checked in full.
            let mut bad = log.clone();
            if let Some(sig) = bad[3].pq_signature.as_mut() {
                sig[0] ^= 1;
            }
            assert!(verify_log(&scope(), &bad, None, Some(&known)).is_err());
            // And the pinned creator is still checked.
            let other = Account::new();
            assert!(
                verify_log(&scope(), &log, Some(other.suite1.identity()), Some(&known)).is_err()
            );
            let _ = alice;
        }

        #[test]
        fn the_ml_dsa_signature_binds_the_sha384_chain() {
            let (log, st, alice, _) = switched();
            // Signed over a different previous SHA-384 hash: rejected even
            // though `prev` (SHA-256) is right.
            let mut st2 = verify_log(&scope(), &log[..3], None, None).unwrap();
            let wrong = LogEntry::signed(
                scope(),
                3,
                st2.head().hash,
                &[7; 48],
                "alice",
                log[3].body.clone(),
                alice.signer(),
                true,
            )
            .unwrap();
            assert!(st2.apply(&wrong).is_err());
            assert_eq!(
                st2.head(),
                verify_log(&scope(), &log[..3], None, None).unwrap().head()
            );
            assert_ne!(st.head384(), [0; 48]);
        }

        #[test]
        fn switch_rules() {
            let (alice, bob, other) = (Account::new(), Account::new(), Account::new());
            let (_, mut st) = LogState::create(scope(), "alice", &alice.suite1).unwrap();
            st.append(
                "alice",
                &alice.suite1,
                LogBody::AddMember {
                    user_id: "bob".into(),
                    identity: *bob.suite1.identity(),
                    mode: Mode::Read,
                },
            )
            .unwrap();
            // No suite 2 keys of members before the switch.
            assert!(
                st.append(
                    "alice",
                    &alice.suite1,
                    LogBody::SetSuite2Keys {
                        user_id: "bob".into(),
                        keys: bob.keys(),
                    },
                )
                .is_err()
            );
            // A switch needs the ML-DSA-87 key it names.
            assert!(
                st.append_with(
                    "alice",
                    other.signer(),
                    LogBody::SwitchToSuite2 { keys: alice.keys() },
                )
                .is_err()
            );
            assert!(
                st.append_with(
                    "alice",
                    LogSigner::suite1(&alice.suite1),
                    LogBody::SwitchToSuite2 { keys: alice.keys() },
                )
                .is_err()
            );
            // Only a manager switches.
            assert!(
                st.switch_to_suite2("bob", bob.signer(), &bob.suite2.identity())
                    .is_err()
            );
            st.switch_to_suite2("alice", alice.signer(), &alice.suite2.identity())
                .unwrap();
            // Only once.
            assert!(
                st.switch_to_suite2("alice", alice.signer(), &alice.suite2.identity())
                    .is_err()
            );
        }

        #[test]
        fn members_sign_only_with_confirmed_keys_and_a_key_change_owes_a_rotation() {
            let (alice, bob) = (Account::new(), Account::new());
            let (_, mut st) = LogState::create(scope(), "alice", &alice.suite1).unwrap();
            st.append(
                "alice",
                &alice.suite1,
                LogBody::AddMember {
                    user_id: "bob".into(),
                    identity: *bob.suite1.identity(),
                    mode: Mode::Edit,
                },
            )
            .unwrap();
            st.append(
                "alice",
                &alice.suite1,
                LogBody::AddManager {
                    user_id: "bob".into(),
                },
            )
            .unwrap();
            st.switch_to_suite2("alice", alice.signer(), &alice.suite2.identity())
                .unwrap();
            // bob manages but has no suite 2 keys in the log yet.
            let rule = LogBody::SetRule {
                subject: Subject::Role { role: "dev".into() },
                mode: Mode::Read,
            };
            assert!(st.append_with("bob", bob.signer(), rule.clone()).is_err());
            st.append_with(
                "alice",
                alice.signer(),
                LogBody::SetSuite2Keys {
                    user_id: "bob".into(),
                    keys: bob.keys(),
                },
            )
            .unwrap();
            st.append_with("bob", bob.signer(), rule).unwrap();
            // The switch owes a rotation; after it, nothing is owed.
            assert!(st.rotation_owed());
            st.append_with(
                "alice",
                alice.signer(),
                LogBody::Rotate {
                    version: 2,
                    rows: Vec::new(),
                },
            )
            .unwrap();
            assert!(!st.rotation_owed());

            // Same keys again: refused. New keys: owes a rotation.
            let set = |keys| LogBody::SetSuite2Keys {
                user_id: "bob".into(),
                keys,
            };
            assert!(
                st.append_with("alice", alice.signer(), set(bob.keys()))
                    .is_err()
            );
            st.append_with("alice", alice.signer(), set(Account::new().keys()))
                .unwrap();
            assert!(st.rotation_owed());

            // Keys that don't parse are refused.
            let bad = Suite2Keys {
                kem: vec![1; 10],
                sign: vec![2; 10],
            };
            assert!(st.append_with("alice", alice.signer(), set(bad)).is_err());
        }
    }
}
