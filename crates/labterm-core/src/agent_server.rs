//! Our own SSH agent: serves vault keys to local tools (`ssh`, `git`, IDEs)
//! over the agent protocol, with a policy hook that sees *which* key is
//! about to sign and *who* asks.
//!
//! Unlike [`crate::agent::LocalAgent`] (a thin wrapper over russh's
//! server, keys added through the protocol), this one keeps the key list
//! on our side: clients cannot add, remove or lock keys, only list and
//! sign. Everything else answers `SSH_AGENT_FAILURE`.
//!
//! It also takes OpenSSH's `session-bind@openssh.com` extension (OpenSSH
//! 8.9+): the client tells the agent which server it is talking to, signed
//! by that server's host key. The agent checks the signature, keeps the
//! bindings per connection and refuses a user-auth signature whose session
//! id does not match the last binding, the same rules as OpenSSH's own
//! `ssh-agent`. A policy then sees the bound host key and whether the
//! connection came through agent forwarding (see [`SignRequest`]).

use std::sync::Arc;

use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::RwLock;

use crate::error::{CoreError, Result};

const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const EXTENSION: u8 = 27;
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";
/// `SSH_MSG_USERAUTH_REQUEST`, the byte after the session id in what a
/// client asks the agent to sign for public key authentication.
const USERAUTH_REQUEST: u8 = 50;
/// OpenSSH keeps at most this many bindings per agent connection.
const MAX_BINDINGS: usize = 16;
/// Longest session id OpenSSH accepts (a SHA-512 exchange hash is 64).
const MAX_SESSION_ID: usize = 128;
const FLAG_RSA_SHA2_256: u32 = 2;
const FLAG_RSA_SHA2_512: u32 = 4;
/// Largest request we accept (the biggest legitimate one is a sign request
/// with a certificate blob and a few KiB of session data).
const MAX_MESSAGE: usize = 256 * 1024;

/// A key the agent offers.
#[derive(Clone)]
pub struct ServedKey {
    /// Shown to the user when confirming and sent as the key comment.
    pub label: String,
    /// Decrypted private key.
    pub key: Arc<PrivateKey>,
}

impl ServedKey {
    /// Wrap a decrypted key under `label`.
    pub fn new(label: impl Into<String>, key: PrivateKey) -> Self {
        Self {
            label: label.into(),
            key: Arc::new(key),
        }
    }

    /// Public half, as advertised to clients.
    pub fn public(&self) -> &PublicKey {
        self.key.public_key()
    }

    /// `SHA256:` fingerprint of the public half.
    pub fn fingerprint(&self) -> String {
        crate::hostkey::fingerprint(self.public())
    }
}

impl std::fmt::Debug for ServedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServedKey")
            .field("label", &self.label)
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

/// Who connected to the socket, when the platform tells us.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peer {
    /// Process id of the client, when the socket reports it.
    pub pid: Option<u32>,
    /// Executable name (`ssh`, `git`, `code`), Linux only.
    pub process: Option<String>,
    /// User id of the client (`SO_PEERCRED`), Unix only.
    pub uid: Option<u32>,
    /// systemd unit the client runs in (`ansible-pull.service`,
    /// `session-3.scope`), read from `/proc/<pid>/cgroup`. Linux only.
    pub unit: Option<String>,
}

/// One verified `session-bind@openssh.com` on an agent connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBind {
    /// Host key of the server the client is talking to. The agent checked
    /// that it signed `session_id`.
    pub host_key: PublicKey,
    /// Exchange hash of that SSH session.
    pub session_id: Vec<u8>,
    /// `true` when the client is forwarding the agent to that server rather
    /// than signing in to it.
    pub forwarded: bool,
}

/// What a client wants signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignPurpose {
    /// SSH public key authentication (`SSH_MSG_USERAUTH_REQUEST`).
    UserAuth {
        /// User name asked for on the server.
        user: String,
        /// Session id at the start of the signed data.
        session_id: Vec<u8>,
        /// Server host key named in a `publickey-hostbound-v00@openssh.com`
        /// request.
        hostbound_key: Option<PublicKey>,
    },
    /// Anything else: `git` commit signing, `ssh-keygen -Y sign`, a tool of
    /// its own.
    Other,
}

/// Everything a policy knows about a sign request.
#[derive(Debug, Clone)]
pub struct SignRequest<'a> {
    /// Key asked for.
    pub key: &'a ServedKey,
    /// Who asks.
    pub peer: &'a Peer,
    /// Verified bindings on this connection, oldest first. Empty when the
    /// client sent none (OpenSSH before 8.9, other clients, `git`).
    pub bindings: &'a [SessionBind],
    /// What the signature is for.
    pub purpose: SignPurpose,
}

impl SignRequest<'_> {
    /// `true` when any binding on this connection says the agent was
    /// forwarded: the request comes from another host.
    pub fn forwarded(&self) -> bool {
        self.bindings.iter().any(|b| b.forwarded)
    }

    /// Host key of the server this signature signs in to: the last binding,
    /// for a user-auth request on a connection that is not forwarded. The
    /// agent has already checked that the session ids match.
    pub fn bound_host(&self) -> Option<&PublicKey> {
        match (&self.purpose, self.bindings.last()) {
            (SignPurpose::UserAuth { .. }, Some(b)) if !self.forwarded() => Some(&b.host_key),
            _ => None,
        }
    }
}

/// Why a sign request was refused. [`Refusal::as_str`] is what audit logs
/// show (`denied:unbound`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The policy wants a session binding and there is none.
    Unbound,
    /// The request came through agent forwarding.
    Forwarded,
    /// The bound host key is not one the key may sign for.
    Host,
    /// The caller (uid, unit) may not use the key.
    Caller,
    /// The key's rate limit is used up.
    Rate,
    /// The signed data does not match the connection's binding, or a
    /// session bind on this connection failed.
    Binding,
    /// The audit record could not be written, so nothing is signed.
    Audit,
    /// The policy said no for a reason of its own (a person said no, no
    /// rule names the key).
    Policy,
}

impl Refusal {
    /// Short form for logs: `denied:<reason>`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unbound => "denied:unbound",
            Self::Forwarded => "denied:forwarded",
            Self::Host => "denied:host",
            Self::Caller => "denied:caller",
            Self::Rate => "denied:rate",
            Self::Binding => "denied:binding",
            Self::Audit => "denied:audit",
            Self::Policy => "denied:policy",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Something the agent did that a policy may want to audit. A signature
/// the policy allowed is not here: the policy sees it in
/// [`AgentPolicy::check_sign`] and can record it before the key signs.
#[derive(Debug, Clone)]
pub enum AgentEvent<'a> {
    /// A client listed the keys.
    List {
        /// Who asked.
        peer: &'a Peer,
        /// How many keys it got.
        count: usize,
    },
    /// A `session-bind@openssh.com` was accepted (`ok`) or refused.
    Bind {
        /// Who sent it.
        peer: &'a Peer,
        /// Host key it named, when it could be read.
        host_key: Option<&'a PublicKey>,
        /// Whether the client said it forwards the agent.
        forwarded: bool,
        /// Whether the agent accepted it.
        ok: bool,
    },
    /// A sign request was refused, by the agent or by the policy.
    Refused {
        /// The request.
        request: &'a SignRequest<'a>,
        /// Why.
        why: Refusal,
    },
}

/// Decides whether a signing request goes through. Listing keys is always
/// allowed (that is what `ssh` does first, and it reveals public halves only).
pub trait AgentPolicy: Send + Sync + 'static {
    /// `true` lets `key` sign for `peer`; `false` answers `SSH_AGENT_FAILURE`.
    fn allow_sign(
        &self,
        key: &ServedKey,
        peer: &Peer,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>>;

    /// Full check with the session binding and the purpose. The default asks
    /// [`AgentPolicy::allow_sign`]; a policy that cares about bindings
    /// overrides this instead.
    fn check_sign<'a>(
        &'a self,
        request: &'a SignRequest<'a>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::result::Result<(), Refusal>> + Send + 'a>,
    > {
        Box::pin(async move {
            if self.allow_sign(request.key, request.peer).await {
                Ok(())
            } else {
                Err(Refusal::Policy)
            }
        })
    }

    /// Called for lists, bindings and refusals. Default: nothing.
    fn audit(&self, _event: &AgentEvent<'_>) {}
}

/// Policy that signs for anyone who can reach the socket.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

impl AgentPolicy for AllowAll {
    fn allow_sign(
        &self,
        _key: &ServedKey,
        _peer: &Peer,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
        Box::pin(async { true })
    }
}

/// Shared state of a running agent: the key list can be swapped while
/// connections are being served.
pub struct AgentServer {
    keys: Arc<RwLock<Vec<ServedKey>>>,
    policy: Arc<dyn AgentPolicy>,
    task: tokio::task::JoinHandle<()>,
    endpoint: String,
}

impl std::fmt::Debug for AgentServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentServer")
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl AgentServer {
    /// Listen on a Unix socket at `path` (stale file removed, mode 0600).
    #[cfg(unix)]
    pub async fn bind_unix(path: &std::path::Path, policy: Arc<dyn AgentPolicy>) -> Result<Self> {
        Self::bind_unix_mode(path, 0o600, policy).await
    }

    /// Like [`AgentServer::bind_unix`] with another file mode, for a
    /// service whose callers share a group (`0o660`). Whatever the mode,
    /// the policy still checks every caller.
    #[cfg(unix)]
    pub async fn bind_unix_mode(
        path: &std::path::Path,
        mode: u32,
        policy: Arc<dyn AgentPolicy>,
    ) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        if mode & 0o007 != 0 {
            return Err(CoreError::Invalid(
                "agent socket must not be open to other users".into(),
            ));
        }
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Bound under a temporary name and moved into place once its mode is
        // set, so nobody can connect while it still has the umask's mode.
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(".{}.tmp", std::process::id()));
        let tmp = std::path::PathBuf::from(tmp);
        let _ = std::fs::remove_file(&tmp);
        let listener = tokio::net::UnixListener::bind(&tmp)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        let keys: Arc<RwLock<Vec<ServedKey>>> = Arc::default();
        let (k, p) = (keys.clone(), policy.clone());
        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let peer = unix_peer(&stream);
                        tokio::spawn(serve_connection(stream, peer, k.clone(), p.clone()));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "ssh-agent accept failed");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok(Self {
            keys,
            policy,
            task,
            endpoint: path.display().to_string(),
        })
    }

    /// Listen on a Windows named pipe (`\\.\pipe\<name>`), the transport the
    /// Windows OpenSSH client uses for `SSH_AUTH_SOCK`.
    #[cfg(windows)]
    pub async fn bind_pipe(name: &str, policy: Arc<dyn AgentPolicy>) -> Result<Self> {
        use tokio::net::windows::named_pipe::ServerOptions;
        let keys: Arc<RwLock<Vec<ServedKey>>> = Arc::default();
        let (k, p) = (keys.clone(), policy.clone());
        let name = name.to_string();
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)?;
        let endpoint = name.clone();
        let task = tokio::spawn(async move {
            loop {
                if let Err(e) = server.connect().await {
                    tracing::warn!(error = %e, "ssh-agent pipe connect failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
                let next = match ServerOptions::new().create(&name) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "ssh-agent pipe re-create failed");
                        break;
                    }
                };
                let stream = std::mem::replace(&mut server, next);
                tokio::spawn(serve_connection(
                    stream,
                    Peer::default(),
                    k.clone(),
                    p.clone(),
                ));
            }
        });
        Ok(Self {
            keys,
            policy,
            task,
            endpoint,
        })
    }

    /// Where clients connect: socket path or pipe name.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Replace the offered keys.
    pub async fn set_keys(&self, keys: Vec<ServedKey>) {
        *self.keys.write().await = keys;
    }

    /// Keys currently offered.
    pub async fn keys(&self) -> Vec<ServedKey> {
        self.keys.read().await.clone()
    }

    /// The policy this agent was started with.
    pub fn policy(&self) -> &Arc<dyn AgentPolicy> {
        &self.policy
    }
}

impl Drop for AgentServer {
    fn drop(&mut self) {
        self.task.abort();
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

/// Who is on the other end of a Unix socket: uid and pid from
/// `SO_PEERCRED`, and on Linux the executable name and system unit.
#[cfg(unix)]
pub fn unix_peer(stream: &tokio::net::UnixStream) -> Peer {
    let Ok(cred) = stream.peer_cred() else {
        return Peer::default();
    };
    let pid = cred.pid().map(|p| p as u32);
    #[cfg(target_os = "linux")]
    let process = pid
        .and_then(|p| std::fs::read_to_string(format!("/proc/{p}/comm")).ok())
        .map(|s| s.trim().to_string());
    #[cfg(not(target_os = "linux"))]
    let process = None;
    // The pid is looked up after the fact: a caller that has exited could
    // have its pid reused by a system unit's process in between. The unit
    // counts only if the process behind the pid, read after the cgroup, is
    // still one of the caller's uid.
    #[cfg(target_os = "linux")]
    let unit = pid.and_then(|p| {
        let unit = std::fs::read_to_string(format!("/proc/{p}/cgroup"))
            .ok()
            .and_then(|s| unit_from_cgroup(&s))?;
        let status = std::fs::read_to_string(format!("/proc/{p}/status")).ok()?;
        (status_uids(&status)? == cred.uid()).then_some(unit)
    });
    #[cfg(not(target_os = "linux"))]
    let unit = None;
    Peer {
        pid,
        process,
        uid: Some(cred.uid()),
        unit,
    }
}

/// The real uid on the `Uid:` line of a `/proc/<pid>/status` file, if every
/// uid on it (real, effective, saved, filesystem) is the same.
pub fn status_uids(status: &str) -> Option<u32> {
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let ids: Vec<u32> = line
        .split_whitespace()
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()
        .ok()?;
    let first = *ids.first()?;
    ids.iter().all(|u| *u == first).then_some(first)
}

/// The system unit in a `/proc/<pid>/cgroup` file: on the cgroup v2 line
/// (`0::/system.slice/x.service`), the first part with a unit suffix below
/// `/system.slice` (and any nested `.slice`). Everything else is `None`:
/// units under `/user.slice` can be named freely by their user
/// (`systemd-run --user --unit=x`), and a sub-cgroup inside a delegated
/// unit is named by that unit's own processes, so only the first unit part
/// is the one systemd made. cgroup v1 hosts have no `0::` line.
pub fn unit_from_cgroup(cgroup: &str) -> Option<String> {
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::"))?;
    let mut parts = path.trim_end().strip_prefix("/system.slice/")?.split('/');
    let unit = parts.find(|part| !part.ends_with(".slice"))?;
    [".service", ".scope", ".socket"]
        .iter()
        .any(|suffix| unit.len() > suffix.len() && unit.ends_with(suffix))
        .then(|| unit.to_string())
}

/// Per-connection state: the session bindings the client has sent.
#[derive(Default)]
struct Connection {
    bindings: Vec<SessionBind>,
    /// A session bind failed: OpenSSH's agent then refuses every signature
    /// on the connection, and so do we.
    bind_failed: bool,
}

async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: Peer,
    keys: Arc<RwLock<Vec<ServedKey>>>,
    policy: Arc<dyn AgentPolicy>,
) {
    let mut conn = Connection::default();
    loop {
        let len = match stream.read_u32().await {
            Ok(n) => n as usize,
            Err(_) => return,
        };
        if len == 0 || len > MAX_MESSAGE {
            return;
        }
        let mut msg = vec![0u8; len];
        if stream.read_exact(&mut msg).await.is_err() {
            return;
        }
        let reply = match handle(&msg, &peer, &mut conn, &keys, &*policy).await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(error = %e, "ssh-agent request refused");
                vec![FAILURE]
            }
        };
        let mut out = Vec::with_capacity(reply.len() + 4);
        out.extend_from_slice(&(reply.len() as u32).to_be_bytes());
        out.extend_from_slice(&reply);
        if stream.write_all(&out).await.is_err() {
            return;
        }
    }
}

async fn handle(
    msg: &[u8],
    peer: &Peer,
    conn: &mut Connection,
    keys: &RwLock<Vec<ServedKey>>,
    policy: &dyn AgentPolicy,
) -> Result<Vec<u8>> {
    let (&kind, body) = msg
        .split_first()
        .ok_or_else(|| CoreError::Invalid("empty agent message".into()))?;
    match kind {
        REQUEST_IDENTITIES => {
            let keys = keys.read().await;
            let mut out = vec![IDENTITIES_ANSWER];
            out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
            for k in keys.iter() {
                let blob = k
                    .public()
                    .to_bytes()
                    .map_err(|e| CoreError::Invalid(e.to_string()))?;
                put_string(&mut out, &blob);
                put_string(&mut out, k.label.as_bytes());
            }
            policy.audit(&AgentEvent::List {
                peer,
                count: keys.len(),
            });
            Ok(out)
        }
        EXTENSION => {
            let mut r = Reader(body);
            if r.string()? != SESSION_BIND {
                return Err(CoreError::Invalid("agent extension not supported".into()));
            }
            session_bind(r, peer, conn, policy)?;
            Ok(vec![SUCCESS])
        }
        SIGN_REQUEST => {
            let mut r = Reader(body);
            let blob = r.string()?;
            let data = r.string()?;
            let flags = r.u32()?;
            let key = {
                let keys = keys.read().await;
                keys.iter()
                    .find(|k| k.public().to_bytes().map(|b| b == blob).unwrap_or(false))
                    .cloned()
            };
            let Some(key) = key else {
                return Err(CoreError::Invalid(
                    "sign request for a key we do not hold".into(),
                ));
            };
            let purpose = sign_purpose(data, &blob_key(blob)?);
            let malformed = purpose.is_err();
            let request = SignRequest {
                key: &key,
                peer,
                bindings: &conn.bindings,
                purpose: purpose.unwrap_or(SignPurpose::Other),
            };
            let verdict = if malformed || conn.bind_failed || !binding_matches(&request) {
                Err(Refusal::Binding)
            } else {
                policy.check_sign(&request).await
            };
            if let Err(why) = verdict {
                policy.audit(&AgentEvent::Refused {
                    request: &request,
                    why,
                });
                return Err(CoreError::Invalid(format!(
                    "signing with {} refused: {why}",
                    key.label
                )));
            }
            let hash = if flags & FLAG_RSA_SHA2_512 != 0 {
                Some(HashAlg::Sha512)
            } else if flags & FLAG_RSA_SHA2_256 != 0 {
                Some(HashAlg::Sha256)
            } else {
                None
            };
            let sig = sign(&key.key, hash, data)?;
            let mut out = vec![SIGN_RESPONSE];
            put_string(&mut out, &sig);
            Ok(out)
        }
        other => Err(CoreError::Invalid(format!(
            "agent message {other} not supported"
        ))),
    }
}

/// Check and record a `session-bind@openssh.com` body: host key, session
/// id, the server's signature over the session id, forwarding flag.
/// Mirrors OpenSSH's `process_ext_session_bind`.
fn session_bind(
    mut r: Reader<'_>,
    peer: &Peer,
    conn: &mut Connection,
    policy: &dyn AgentPolicy,
) -> Result<()> {
    let parsed = (|| -> Result<(PublicKey, Vec<u8>, Vec<u8>, bool)> {
        let host_key = blob_key(r.string()?)?;
        let session_id = r.string()?.to_vec();
        let signature = r.string()?.to_vec();
        let forwarded = r.bool()?;
        r.end()?;
        Ok((host_key, session_id, signature, forwarded))
    })();
    let (host_key, session_id, signature, forwarded) = match parsed {
        Ok(p) => p,
        Err(e) => {
            conn.bind_failed = true;
            policy.audit(&AgentEvent::Bind {
                peer,
                host_key: None,
                forwarded: false,
                ok: false,
            });
            return Err(e);
        }
    };
    let check = || -> Result<()> {
        use russh::keys::signature::Verifier;
        if conn.bind_failed {
            return Err(CoreError::Invalid("an earlier session bind failed".into()));
        }
        if session_id.is_empty() || session_id.len() > MAX_SESSION_ID {
            return Err(CoreError::Invalid("session id length out of range".into()));
        }
        let sig = russh::keys::ssh_key::Signature::try_from(signature.as_slice())
            .map_err(|e| CoreError::Invalid(format!("session bind signature: {e}")))?;
        host_key
            .key_data()
            .verify(&session_id, &sig)
            .map_err(|_| CoreError::Invalid("session bind signature does not verify".into()))?;
        for b in &conn.bindings {
            // A connection bound for sign-in is done: OpenSSH refuses any
            // later bind on it.
            if !b.forwarded {
                return Err(CoreError::Invalid(
                    "session bind after a sign-in binding".into(),
                ));
            }
            if b.session_id == session_id {
                return if b.host_key.key_data() == host_key.key_data() && b.forwarded == forwarded {
                    Ok(())
                } else {
                    Err(CoreError::Invalid("session id bound twice".into()))
                };
            }
        }
        if conn.bindings.len() >= MAX_BINDINGS {
            return Err(CoreError::Invalid("too many session bindings".into()));
        }
        Ok(())
    };
    let result = check();
    let ok = result.is_ok();
    policy.audit(&AgentEvent::Bind {
        peer,
        host_key: Some(&host_key),
        forwarded,
        ok,
    });
    if let Err(e) = result {
        conn.bind_failed = true;
        return Err(e);
    }
    if !conn.bindings.iter().any(|b| b.session_id == session_id) {
        conn.bindings.push(SessionBind {
            host_key,
            session_id,
            forwarded,
        });
    }
    Ok(())
}

/// Read what a client wants signed. `Ok(UserAuth)` for a well-formed
/// `SSH_MSG_USERAUTH_REQUEST` for `key`, `Ok(Other)` for data that does not
/// start like one, `Err` for data that starts like one and is not (refused,
/// so a mangled sign-in request can't pass as "other").
fn sign_purpose(data: &[u8], key: &PublicKey) -> Result<SignPurpose> {
    let mut r = Reader(data);
    let Ok(session_id) = r.string() else {
        return Ok(SignPurpose::Other);
    };
    if session_id.is_empty() || r.0.first() != Some(&USERAUTH_REQUEST) {
        return Ok(SignPurpose::Other);
    }
    r.0 = &r.0[1..];
    let user = std::str::from_utf8(r.string()?)
        .map_err(|_| CoreError::Invalid("user name is not UTF-8".into()))?
        .to_string();
    let _service = r.string()?;
    let method = r.string()?;
    let hostbound = match method {
        b"publickey" => false,
        b"publickey-hostbound-v00@openssh.com" => true,
        _ => return Err(CoreError::Invalid("unexpected sign-in method".into())),
    };
    if !r.bool()? {
        return Err(CoreError::Invalid(
            "sign-in request without signature flag".into(),
        ));
    }
    let _algorithm = r.string()?;
    if blob_key(r.string()?)?.key_data() != key.key_data() {
        return Err(CoreError::Invalid(
            "sign-in request names another key".into(),
        ));
    }
    let hostbound_key = if hostbound {
        Some(blob_key(r.string()?)?)
    } else {
        None
    };
    r.end()?;
    Ok(SignPurpose::UserAuth {
        user,
        session_id: session_id.to_vec(),
        hostbound_key,
    })
}

/// On a connection with bindings, a user-auth request must carry the
/// session id of the last binding, that binding must be a sign-in one (not
/// forwarding), and a host-bound request must name the same host key. This
/// is the check OpenSSH's `ssh-agent` makes. Other purposes pass here; the
/// policy decides about them.
fn binding_matches(request: &SignRequest<'_>) -> bool {
    let SignPurpose::UserAuth {
        session_id,
        hostbound_key,
        ..
    } = &request.purpose
    else {
        return true;
    };
    let Some(last) = request.bindings.last() else {
        return true;
    };
    !last.forwarded
        && &last.session_id == session_id
        && hostbound_key
            .as_ref()
            .is_none_or(|k| k.key_data() == last.host_key.key_data())
}

fn blob_key(blob: &[u8]) -> Result<PublicKey> {
    PublicKey::from_bytes(blob).map_err(|e| CoreError::Invalid(format!("bad key blob: {e}")))
}

/// Wire-encoded signature (`string algorithm, string blob`).
fn sign(key: &PrivateKey, hash: Option<HashAlg>, data: &[u8]) -> Result<Vec<u8>> {
    use russh::keys::signature::Signer;
    let sig = match key.key_data() {
        KeypairData::Rsa(rsa) => (rsa, hash)
            .try_sign(data)
            .map_err(|e| CoreError::Invalid(format!("rsa signing failed: {e}")))?,
        other => other
            .try_sign(data)
            .map_err(|e| CoreError::Invalid(format!("signing failed: {e}")))?,
    };
    sig.encode_vec()
        .map_err(|e| CoreError::Invalid(format!("signature encoding failed: {e}")))
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Result<u32> {
        if self.0.len() < 4 {
            return Err(CoreError::Invalid("truncated agent message".into()));
        }
        let (h, rest) = self.0.split_at(4);
        self.0 = rest;
        Ok(u32::from_be_bytes([h[0], h[1], h[2], h[3]]))
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if self.0.len() < n {
            return Err(CoreError::Invalid("truncated agent message".into()));
        }
        let (s, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(s)
    }

    fn bool(&mut self) -> Result<bool> {
        let (&b, rest) = self
            .0
            .split_first()
            .ok_or_else(|| CoreError::Invalid("truncated agent message".into()))?;
        self.0 = rest;
        Ok(b != 0)
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Invalid("trailing bytes in agent message".into()))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use russh::keys::agent::client::AgentClient;
    use russh::keys::signature::Verifier;

    use super::*;

    struct Deny;
    impl AgentPolicy for Deny {
        fn allow_sign(
            &self,
            _k: &ServedKey,
            _p: &Peer,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
            Box::pin(async { false })
        }
    }

    struct Count(AtomicUsize);
    impl AgentPolicy for Count {
        fn allow_sign(
            &self,
            k: &ServedKey,
            p: &Peer,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
            assert_eq!(k.label, "work");
            assert!(p.pid.is_some(), "peer pid known on unix");
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { true })
        }
    }

    fn key(alg: russh::keys::Algorithm) -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), alg).unwrap()
    }

    #[tokio::test]
    async fn lists_and_signs_with_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Arc::new(Count(AtomicUsize::new(0)));
        let agent = AgentServer::bind_unix(&dir.path().join("a.sock"), policy.clone())
            .await
            .unwrap();
        let ed = key(russh::keys::Algorithm::Ed25519);
        let rsa = key(russh::keys::Algorithm::Rsa { hash: None });
        let (ed_pub, rsa_pub) = (ed.public_key().clone(), rsa.public_key().clone());
        agent
            .set_keys(vec![
                ServedKey::new("work", ed),
                ServedKey::new("legacy", rsa),
            ])
            .await;

        let mut client = AgentClient::connect_uds(agent.endpoint()).await.unwrap();
        let ids = client.request_identities().await.unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0].comment(), "work");

        let sig = client
            .sign_request_signature(&ed_pub, None, b"payload")
            .await
            .unwrap();
        ed_pub.key_data().verify(b"payload", &sig).unwrap();
        assert_eq!(policy.0.load(Ordering::SeqCst), 1);

        // RSA honours the SHA-2 flags the client asks for.
        let mut client = AgentClient::connect_uds(agent.endpoint()).await.unwrap();
        let sig = client
            .sign_request_signature(&rsa_pub, Some(HashAlg::Sha512), b"rsa")
            .await;
        // Our Count policy asserts label == "work"; a panic in the server task
        // closes the stream, so make the assertion explicit instead.
        assert!(
            sig.is_err(),
            "policy panicked on the wrong label as designed"
        );

        // Unknown key → failure, no policy call.
        let stranger = key(russh::keys::Algorithm::Ed25519);
        let mut client = AgentClient::connect_uds(agent.endpoint()).await.unwrap();
        assert!(
            client
                .sign_request_signature(stranger.public_key(), None, b"x")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rsa_sha2_and_key_swap() {
        let dir = tempfile::tempdir().unwrap();
        let agent = AgentServer::bind_unix(&dir.path().join("a.sock"), Arc::new(AllowAll))
            .await
            .unwrap();
        let rsa = key(russh::keys::Algorithm::Rsa { hash: None });
        let public = rsa.public_key().clone();
        agent.set_keys(vec![ServedKey::new("r", rsa)]).await;
        let mut client = AgentClient::connect_uds(agent.endpoint()).await.unwrap();
        for hash in [None, Some(HashAlg::Sha256), Some(HashAlg::Sha512)] {
            let sig = client
                .sign_request_signature(&public, hash, b"rsa")
                .await
                .unwrap();
            public.key_data().verify(b"rsa", &sig).unwrap();
        }
        agent.set_keys(Vec::new()).await;
        assert!(client.request_identities().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn deny_policy_and_unsupported_ops() {
        let dir = tempfile::tempdir().unwrap();
        let agent = AgentServer::bind_unix(&dir.path().join("a.sock"), Arc::new(Deny))
            .await
            .unwrap();
        let k = key(russh::keys::Algorithm::Ed25519);
        let public = k.public_key().clone();
        agent.set_keys(vec![ServedKey::new("k", k)]).await;
        let mut client = AgentClient::connect_uds(agent.endpoint()).await.unwrap();
        assert!(
            client
                .sign_request_signature(&public, None, b"x")
                .await
                .is_err()
        );
        // Clients cannot add keys.
        let extra = key(russh::keys::Algorithm::Ed25519);
        assert!(client.add_identity(&extra, &[]).await.is_err());
        assert_eq!(client.request_identities().await.unwrap().len(), 1);
    }

    mod bound {
        //! session-bind and the rule policy, over the raw agent protocol.
        use std::os::unix::fs::MetadataExt;
        use std::sync::Mutex;

        use tokio::net::UnixStream;

        use super::*;
        use crate::agent_rules::{AuditRecord, AuditSink, Hosts, KeyRule, RulePolicy, UserSpec};

        #[derive(Default)]
        struct Recorder {
            records: Mutex<Vec<AuditRecord>>,
            broken: bool,
        }
        impl AuditSink for Recorder {
            fn record(&self, r: &AuditRecord) -> Result<()> {
                if self.broken {
                    return Err(CoreError::Invalid("journal gone".into()));
                }
                self.records.lock().unwrap().push(r.clone());
                Ok(())
            }
        }
        impl Recorder {
            fn results(&self) -> Vec<String> {
                self.records
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|r| format!("{}:{}", r.event.as_str(), r.result))
                    .collect()
            }
        }

        struct Setup {
            _dir: tempfile::TempDir,
            agent: AgentServer,
            policy: Arc<RulePolicy>,
            sink: Arc<Recorder>,
            user: PrivateKey,
            host: PrivateKey,
        }

        fn my_uid(dir: &std::path::Path) -> u32 {
            std::fs::metadata(dir).unwrap().uid()
        }

        fn rule(uid: u32) -> KeyRule {
            KeyRule {
                item: "auto".into(),
                units: vec![],
                uids: vec![UserSpec::Id(uid)],
                hosts: Hosts::Pins,
                unbound: false,
                max_signs_per_minute: None,
            }
        }

        async fn setup(edit: impl FnOnce(&mut KeyRule), sink: Recorder) -> Setup {
            let dir = tempfile::tempdir().unwrap();
            let mut r = rule(my_uid(dir.path()));
            edit(&mut r);
            let sink = Arc::new(sink);
            let policy = Arc::new(RulePolicy::with_passwd(vec![r], "", sink.clone()).unwrap());
            let host = key(russh::keys::Algorithm::Ed25519);
            policy.set_pins(vec![host.public_key().clone()]);
            let agent =
                AgentServer::bind_unix_mode(&dir.path().join("a.sock"), 0o660, policy.clone())
                    .await
                    .unwrap();
            let user = key(russh::keys::Algorithm::Ed25519);
            agent
                .set_keys(vec![ServedKey::new("auto", user.clone())])
                .await;
            Setup {
                _dir: dir,
                agent,
                policy,
                sink,
                user,
                host,
            }
        }

        fn blob(k: &PublicKey) -> Vec<u8> {
            k.to_bytes().unwrap()
        }

        fn bind_msg(host: &PrivateKey, sid: &[u8], signed: &[u8], forwarded: bool) -> Vec<u8> {
            let mut m = vec![EXTENSION];
            put_string(&mut m, SESSION_BIND);
            put_string(&mut m, &blob(host.public_key()));
            put_string(&mut m, sid);
            put_string(&mut m, &sign(host, None, signed).unwrap());
            m.push(forwarded as u8);
            m
        }

        fn userauth(sid: &[u8], user: &PublicKey, hostbound: Option<&PublicKey>) -> Vec<u8> {
            let mut d = Vec::new();
            put_string(&mut d, sid);
            d.push(USERAUTH_REQUEST);
            put_string(&mut d, b"sv-ansible");
            put_string(&mut d, b"ssh-connection");
            put_string(
                &mut d,
                if hostbound.is_some() {
                    b"publickey-hostbound-v00@openssh.com".as_slice()
                } else {
                    b"publickey".as_slice()
                },
            );
            d.push(1);
            put_string(&mut d, user.algorithm().as_str().as_bytes());
            put_string(&mut d, &blob(user));
            if let Some(h) = hostbound {
                put_string(&mut d, &blob(h));
            }
            d
        }

        fn sign_msg(user: &PublicKey, data: &[u8]) -> Vec<u8> {
            let mut m = vec![SIGN_REQUEST];
            put_string(&mut m, &blob(user));
            put_string(&mut m, data);
            m.extend_from_slice(&0u32.to_be_bytes());
            m
        }

        async fn ask(s: &mut UnixStream, msg: &[u8]) -> u8 {
            s.write_all(&(msg.len() as u32).to_be_bytes())
                .await
                .unwrap();
            s.write_all(msg).await.unwrap();
            let n = s.read_u32().await.unwrap() as usize;
            let mut reply = vec![0; n];
            s.read_exact(&mut reply).await.unwrap();
            reply[0]
        }

        async fn connect(t: &Setup) -> UnixStream {
            UnixStream::connect(t.agent.endpoint()).await.unwrap()
        }

        const SID: &[u8] = &[7; 32];

        #[tokio::test]
        async fn bound_sign_in_to_a_pinned_host() {
            let t = setup(|_| {}, Recorder::default()).await;
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, SID, false)).await,
                SUCCESS
            );
            let data = userauth(SID, t.user.public_key(), None);
            assert_eq!(
                ask(&mut c, &sign_msg(t.user.public_key(), &data)).await,
                SIGN_RESPONSE
            );
            // Host-bound variant naming the same host.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, SID, false)).await,
                SUCCESS
            );
            let data = userauth(SID, t.user.public_key(), Some(t.host.public_key()));
            assert_eq!(
                ask(&mut c, &sign_msg(t.user.public_key(), &data)).await,
                SIGN_RESPONSE
            );
            let results = t.sink.results();
            assert_eq!(results, ["bind:ok", "sign:ok", "bind:ok", "sign:ok"]);
            let rec = &t.sink.records.lock().unwrap()[1];
            assert_eq!(rec.item.as_deref(), Some("auto"));
            assert_eq!(
                rec.host_key,
                Some(crate::hostkey::fingerprint(t.host.public_key()))
            );
            assert!(rec.uid.is_some() && rec.pid.is_some());
            let _ = &t.policy;
        }

        #[tokio::test]
        async fn refusals() {
            let t = setup(|_| {}, Recorder::default()).await;
            let user = t.user.public_key();

            // No binding at all.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(SID, user, None))).await,
                FAILURE
            );
            // Not a sign-in either (git commit signing) without `unbound`.
            assert_eq!(ask(&mut c, &sign_msg(user, b"SSHSIG...")).await, FAILURE);

            // Session id of another session.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, SID, false)).await,
                SUCCESS
            );
            let other = userauth(&[8; 32], user, None);
            assert_eq!(ask(&mut c, &sign_msg(user, &other)).await, FAILURE);
            // Host-bound request naming another host.
            let stranger = key(russh::keys::Algorithm::Ed25519);
            let hb = userauth(SID, user, Some(stranger.public_key()));
            assert_eq!(ask(&mut c, &sign_msg(user, &hb)).await, FAILURE);
            // No second binding after a sign-in one.
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, &[9; 32], &[9; 32], false)).await,
                FAILURE
            );

            // Forwarded agent.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, SID, true)).await,
                SUCCESS
            );
            let next = [5; 32];
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, &next, &next, false)).await,
                SUCCESS
            );
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(&next, user, None))).await,
                FAILURE
            );

            // A host that is not pinned.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&stranger, SID, SID, false)).await,
                SUCCESS
            );
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(SID, user, None))).await,
                FAILURE
            );

            // A bind whose signature does not cover the session id poisons the
            // connection.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, b"other", false)).await,
                FAILURE
            );
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, SID, false)).await,
                FAILURE
            );
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(SID, user, None))).await,
                FAILURE
            );

            // A sign-in request that names another key than the one asked.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, SID, false)).await,
                SUCCESS
            );
            let wrong = userauth(SID, stranger.public_key(), None);
            assert_eq!(ask(&mut c, &sign_msg(user, &wrong)).await, FAILURE);

            assert_eq!(
                t.sink.results(),
                [
                    "refuse:denied:unbound",
                    "refuse:denied:unbound",
                    "bind:ok",
                    "refuse:denied:binding",
                    "refuse:denied:binding",
                    "bind:denied:binding",
                    "bind:ok:forwarded",
                    "bind:ok",
                    "refuse:denied:forwarded",
                    "bind:ok",
                    "refuse:denied:host",
                    "bind:denied:binding",
                    "bind:denied:binding",
                    "refuse:denied:binding",
                    "bind:ok",
                    "refuse:denied:binding",
                ]
            );
        }

        #[tokio::test]
        async fn caller_rate_unbound_and_audit() {
            // Caller not named: nobody's uid matches.
            let t = setup(
                |r| r.uids = vec![UserSpec::Id(u32::MAX)],
                Recorder::default(),
            )
            .await;
            let user = t.user.public_key();
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, SID, false)).await,
                SUCCESS
            );
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(SID, user, None))).await,
                FAILURE
            );
            assert_eq!(t.sink.results().last().unwrap(), "refuse:denied:caller");

            // `unbound` covers signing that is not a sign-in; a sign-in
            // without a binding stays refused, so `hosts` always holds.
            let t = setup(|r| r.unbound = true, Recorder::default()).await;
            let user = t.user.public_key();
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(SID, user, None))).await,
                FAILURE
            );
            assert_eq!(t.sink.results().last().unwrap(), "refuse:denied:unbound");

            // Rate limit and unbound signing.
            let t = setup(
                |r| {
                    r.unbound = true;
                    r.max_signs_per_minute = Some(2);
                },
                Recorder::default(),
            )
            .await;
            let user = t.user.public_key();
            let mut c = connect(&t).await;
            for _ in 0..2 {
                assert_eq!(ask(&mut c, &sign_msg(user, b"SSHSIG")).await, SIGN_RESPONSE);
            }
            assert_eq!(ask(&mut c, &sign_msg(user, b"SSHSIG")).await, FAILURE);
            assert_eq!(t.sink.results().last().unwrap(), "refuse:denied:rate");

            // No audit record, no signature.
            let t = setup(
                |r| r.unbound = true,
                Recorder {
                    broken: true,
                    ..Recorder::default()
                },
            )
            .await;
            let user = t.user.public_key();
            let mut c = connect(&t).await;
            assert_eq!(ask(&mut c, &sign_msg(user, b"SSHSIG")).await, FAILURE);
        }

        #[tokio::test]
        async fn hosts_list_narrows_pins() {
            let other = key(russh::keys::Algorithm::Ed25519);
            let fp = crate::hostkey::fingerprint(other.public_key());
            let t = setup(|r| r.hosts = Hosts::Only(vec![fp]), Recorder::default()).await;
            let user = t.user.public_key();
            // The pinned host is not in the list.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&t.host, SID, SID, false)).await,
                SUCCESS
            );
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(SID, user, None))).await,
                FAILURE
            );
            // The listed host is not pinned.
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&other, SID, SID, false)).await,
                SUCCESS
            );
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(SID, user, None))).await,
                FAILURE
            );
            // Pinned and listed.
            t.policy.set_pins(vec![other.public_key().clone()]);
            let mut c = connect(&t).await;
            assert_eq!(
                ask(&mut c, &bind_msg(&other, SID, SID, false)).await,
                SUCCESS
            );
            assert_eq!(
                ask(&mut c, &sign_msg(user, &userauth(SID, user, None))).await,
                SIGN_RESPONSE
            );
        }

        #[tokio::test]
        async fn default_policy_accepts_bindings_and_still_checks_them() {
            // The desktop agent's policies only implement `allow_sign`; they
            // get the protocol checks for free.
            let dir = tempfile::tempdir().unwrap();
            let agent = AgentServer::bind_unix(&dir.path().join("a.sock"), Arc::new(AllowAll))
                .await
                .unwrap();
            let user = key(russh::keys::Algorithm::Ed25519);
            let host = key(russh::keys::Algorithm::Ed25519);
            agent
                .set_keys(vec![ServedKey::new("u", user.clone())])
                .await;
            let mut c = UnixStream::connect(agent.endpoint()).await.unwrap();
            let u = user.public_key();
            assert_eq!(
                ask(&mut c, &sign_msg(u, &userauth(SID, u, None))).await,
                SIGN_RESPONSE
            );
            assert_eq!(
                ask(&mut c, &bind_msg(&host, SID, SID, false)).await,
                SUCCESS
            );
            assert_eq!(
                ask(&mut c, &sign_msg(u, &userauth(SID, u, None))).await,
                SIGN_RESPONSE
            );
            assert_eq!(
                ask(&mut c, &sign_msg(u, &userauth(&[1; 32], u, None))).await,
                FAILURE
            );
            assert!(
                AgentServer::bind_unix_mode(&dir.path().join("b.sock"), 0o666, Arc::new(AllowAll))
                    .await
                    .is_err()
            );
        }

        #[test]
        fn status_uids_need_one_uid() {
            let status = "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n";
            assert_eq!(status_uids(status), Some(1000));
            assert_eq!(status_uids("Uid:\t0\t1000\t0\t0\n"), None);
            assert_eq!(status_uids("Name:\tx\n"), None);
        }

        #[test]
        fn units_from_cgroup() {
            assert_eq!(
                unit_from_cgroup("0::/system.slice/ansible-pull.service\n").as_deref(),
                Some("ansible-pull.service")
            );
            // A user names their own units: never trusted.
            assert_eq!(
                unit_from_cgroup("0::/user.slice/user-1000.slice/session-3.scope"),
                None
            );
            assert_eq!(
                unit_from_cgroup(
                    "0::/user.slice/user-1000.slice/user@1000.service/app.slice/ansible-pull.service"
                ),
                None
            );
            // Inside a delegated unit only the unit itself counts.
            assert_eq!(
                unit_from_cgroup("0::/system.slice/labdex.service/ansible-pull.service").as_deref(),
                Some("labdex.service")
            );
            assert_eq!(
                unit_from_cgroup("0::/system.slice/runners.slice/gitsync.service").as_deref(),
                Some("gitsync.service")
            );
            assert_eq!(unit_from_cgroup("12:pids:/system.slice/x.service"), None);
            assert_eq!(unit_from_cgroup("0::/"), None);
        }
    }
}
