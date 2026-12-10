//! SOPS through age without a key file (step K5, `docs/KEYD.md` section 4).
//!
//! The host's age identity is a `secret` item in keyd's vault whose value is
//! an age identity (`AGE-SECRET-KEY-1...`, or `AGE-SECRET-KEY-PQ-1...` for
//! age's ML-KEM-768 + X25519 hybrid). An `[[age]]` rule in `keyd.toml` says
//! which units and users may use it. keyd never hands the identity out:
//! callers send the recipient stanzas of an age file to `age.sock`, keyd
//! checks the caller, writes an audit record, unwraps and answers with the
//! file key only.
//!
//! The caller is `age-plugin-labterm` ([`plugin`]), which SOPS (or `age`,
//! `rage`) starts when its identity file holds `AGE-PLUGIN-LABTERM-1...`.
//! Recipients in `.sops.yaml` stay plain age recipients, so people and CI
//! encrypt as before.
//!
//! **CNSA note.** age wraps with X25519 or ML-KEM-768 + X25519 and
//! ChaCha20-Poly1305 around a 128-bit file key. That is not CNSA 2.0,
//! whatever keyd does: this removes the key file, not the algorithm gap
//! (a dated exception, see `docs/CNSA2.md`).

use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use age::Identity as _;
use age::secrecy::ExposeSecret;
use age_core::format::Stanza;
use labterm_crypto::encoding::{b64, unb64};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secrets::{SecretPolicy, Via, valid_name};

/// Largest request keyd reads (stanzas of a few files; an ML-KEM-768 stanza
/// is about 1.5 KiB).
const MAX_REQUEST: usize = 64 * 1024;
/// Files per request at most.
const MAX_FILES: usize = 64;
/// Stanzas per file at most.
const MAX_STANZAS: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// The plugin name: binary `age-plugin-labterm`, identities
/// `AGE-PLUGIN-LABTERM-1...`.
pub const PLUGIN_NAME: &str = "labterm";

/// An age identity as keyd holds it.
enum AgeIdentity {
    X25519(age::x25519::Identity),
    Pq(age::pq::Identity),
}

impl AgeIdentity {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Ok(i) = age::pq::Identity::from_str(s) {
            return Some(Self::Pq(i));
        }
        age::x25519::Identity::from_str(s).ok().map(Self::X25519)
    }

    fn recipient(&self) -> String {
        match self {
            Self::X25519(i) => i.to_public().to_string(),
            Self::Pq(i) => i.to_public().to_string(),
        }
    }

    fn unwrap(
        &self,
        stanzas: &[Stanza],
    ) -> Option<std::result::Result<age_core::format::FileKey, age::DecryptError>> {
        match self {
            Self::X25519(i) => i.unwrap_stanzas(stanzas),
            Self::Pq(i) => i.unwrap_stanzas(stanzas),
        }
    }
}

/// The public recipient of an identity value, or `None` if the value is
/// not an age identity.
pub fn recipient_of(value: &str) -> Option<String> {
    AgeIdentity::parse(value).map(|i| i.recipient())
}

/// One stanza on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireStanza {
    /// Stanza type (`X25519`, `mlkem768x25519`, ...).
    pub tag: String,
    /// Its arguments.
    pub args: Vec<String>,
    /// Body, base64.
    pub body: String,
}

impl From<&Stanza> for WireStanza {
    fn from(s: &Stanza) -> Self {
        Self {
            tag: s.tag.clone(),
            args: s.args.clone(),
            body: b64(&s.body),
        }
    }
}

/// A request on `age.sock`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnwrapRequest {
    /// Name of the identity item.
    pub identity: String,
    /// The recipient stanzas of each file.
    pub files: Vec<Vec<WireStanza>>,
}

/// The answer: one entry per file, the file key (base64) when this identity
/// opened it.
#[derive(Default, Serialize, Deserialize)]
pub struct UnwrapResponse {
    /// File keys, in request order; `None` where no stanza matched.
    #[serde(default)]
    pub file_keys: Vec<Option<String>>,
    /// Why there are none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl std::fmt::Debug for UnwrapResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnwrapResponse")
            .field("files", &self.file_keys.len())
            .field("error", &self.error)
            .finish()
    }
}

/// Answer `req` for `peer`: the policy decides (and audits) before keyd
/// touches the identity.
pub fn unwrap(
    policy: &SecretPolicy,
    peer: &labterm_core::agent_server::Peer,
    req: &UnwrapRequest,
) -> UnwrapResponse {
    let refuse = |e: String| UnwrapResponse {
        file_keys: vec![],
        error: Some(e),
    };
    if !valid_name(&req.identity)
        || req.files.len() > MAX_FILES
        || req.files.iter().any(|f| f.len() > MAX_STANZAS)
    {
        return refuse("bad request".into());
    }
    let mut files = Vec::with_capacity(req.files.len());
    for f in &req.files {
        let mut stanzas = Vec::with_capacity(f.len());
        for s in f {
            let Ok(body) = unb64(&s.body) else {
                return refuse("bad request".into());
            };
            stanzas.push(Stanza {
                tag: s.tag.clone(),
                args: s.args.clone(),
                body,
            });
        }
        files.push(stanzas);
    }
    let value = match policy.read(peer, Via::Socket, &req.identity) {
        Ok(v) => v,
        Err(e) => return refuse(e),
    };
    let Some(identity) = AgeIdentity::parse(&value) else {
        return refuse(format!("{} is not an age identity", req.identity));
    };
    drop(value);
    let file_keys = files
        .iter()
        .map(|stanzas| match identity.unwrap(stanzas) {
            Some(Ok(key)) => Some(b64(key.expose_secret())),
            _ => None,
        })
        .collect();
    UnwrapResponse {
        file_keys,
        error: None,
    }
}

/// `age.sock`. Dropping it stops it and removes the file.
#[derive(Debug)]
pub struct AgeServer {
    task: tokio::task::JoinHandle<()>,
    path: std::path::PathBuf,
}

impl Drop for AgeServer {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

impl AgeServer {
    /// Listen on `path` with `mode` (shared with the callers' group, never
    /// other users).
    #[cfg(unix)]
    pub fn bind(path: &Path, mode: u32, policy: Arc<SecretPolicy>) -> Result<Self> {
        if mode & 0o007 != 0 {
            return Err(Error::Config(
                "age socket must not be open to other users".into(),
            ));
        }
        let listener = crate::secrets::bind_socket(path, mode)?;
        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        tokio::spawn(serve(stream, policy.clone()));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "age socket accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok(Self {
            task,
            path: path.to_path_buf(),
        })
    }
}

#[cfg(unix)]
async fn serve(stream: tokio::net::UnixStream, policy: Arc<SecretPolicy>) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let peer = labterm_core::agent_server::unix_peer(&stream);
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(read.take(MAX_REQUEST as u64));
    let got = tokio::time::timeout(IO_TIMEOUT, reader.read_line(&mut line)).await;
    let response = match (got, serde_json::from_str::<UnwrapRequest>(line.trim_end())) {
        (Ok(Ok(_)), Ok(req)) => unwrap(&policy, &peer, &req),
        _ => UnwrapResponse {
            file_keys: vec![],
            error: Some("bad request".into()),
        },
    };
    let mut out = Zeroizing::new(serde_json::to_vec(&response).unwrap_or_default());
    drop(Zeroizing::new(response.file_keys));
    out.push(b'\n');
    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        write.write_all(&out).await?;
        write.shutdown().await
    })
    .await;
}

/// Ask keyd on `socket` to unwrap `files` with `identity`.
#[cfg(unix)]
pub async fn ask(socket: &Path, identity: &str, files: &[Vec<Stanza>]) -> Result<UnwrapResponse> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = UnwrapRequest {
        identity: identity.into(),
        files: files
            .iter()
            .map(|f| f.iter().map(WireStanza::from).collect())
            .collect(),
    };
    let io = async {
        let mut stream = tokio::net::UnixStream::connect(socket).await?;
        let mut body = serde_json::to_vec(&req).map_err(std::io::Error::other)?;
        body.push(b'\n');
        stream.write_all(&body).await?;
        let mut buf = Zeroizing::new(Vec::new());
        stream.read_to_end(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    let buf = tokio::time::timeout(IO_TIMEOUT, io)
        .await
        .map_err(|_| Error::Secret("keyd did not answer".into()))?
        .map_err(|e| Error::Secret(format!("cannot reach keyd at {}: {e}", socket.display())))?;
    serde_json::from_slice(&buf).map_err(|_| Error::Secret("malformed answer from keyd".into()))
}

/// The identity line for an age identity file: `AGE-PLUGIN-LABTERM-1...`
/// naming the vault item. It holds no key material.
pub fn plugin_identity(item: &str) -> Result<String> {
    if !valid_name(item) {
        return Err(Error::Secret(format!("bad identity name {item:?}")));
    }
    Ok(age_core::primitives::bech32_encode(
        bech32::Hrp::parse_unchecked(&format!("AGE-PLUGIN-{}-", PLUGIN_NAME.to_uppercase())),
        item.as_bytes(),
    )
    .to_uppercase())
}

/// The age plugin state machine for `age-plugin-labterm`.
pub mod plugin {
    use std::collections::HashMap;
    use std::io;
    use std::path::PathBuf;

    use age_core::format::{FileKey, Stanza};
    use age_plugin::identity::{self, IdentityPluginV1};
    use age_plugin::recipient::{self, RecipientPluginV1};
    use age_plugin::{Callbacks, PluginHandler};

    use super::{PLUGIN_NAME, valid_name};

    /// Plugin handler: unwraps through keyd on `socket`.
    #[derive(Debug)]
    pub struct Handler {
        /// keyd's `age.sock`.
        pub socket: PathBuf,
    }

    impl PluginHandler for Handler {
        type RecipientV1 = NoRecipients;
        type IdentityV1 = Identities;

        fn recipient_v1(self) -> io::Result<Self::RecipientV1> {
            Ok(NoRecipients)
        }

        fn identity_v1(self) -> io::Result<Self::IdentityV1> {
            Ok(Identities {
                socket: self.socket,
                items: vec![],
            })
        }
    }

    /// Encrypting goes to plain age recipients; this plugin has none.
    #[derive(Debug)]
    pub struct NoRecipients;

    impl RecipientPluginV1 for NoRecipients {
        fn add_recipient(
            &mut self,
            index: usize,
            _plugin_name: &str,
            _bytes: &[u8],
        ) -> Result<(), recipient::Error> {
            Err(recipient::Error::Recipient {
                index,
                message: "labterm has no plugin recipients: encrypt to the age recipient".into(),
            })
        }

        fn add_identity(
            &mut self,
            index: usize,
            _plugin_name: &str,
            _bytes: &[u8],
        ) -> Result<(), recipient::Error> {
            Err(recipient::Error::Identity {
                index,
                message: "labterm identities only decrypt".into(),
            })
        }

        fn labels(&mut self) -> std::collections::HashSet<String> {
            Default::default()
        }

        fn wrap_file_keys(
            &mut self,
            _file_keys: Vec<FileKey>,
            _callbacks: impl Callbacks<recipient::Error>,
        ) -> io::Result<Result<Vec<Vec<Stanza>>, Vec<recipient::Error>>> {
            Ok(Err(vec![recipient::Error::Internal {
                message: "labterm has no plugin recipients".into(),
            }]))
        }
    }

    /// The identities age passed in, by item name.
    #[derive(Debug)]
    pub struct Identities {
        socket: PathBuf,
        items: Vec<(usize, String)>,
    }

    impl IdentityPluginV1 for Identities {
        fn add_identity(
            &mut self,
            index: usize,
            plugin_name: &str,
            bytes: &[u8],
        ) -> Result<(), identity::Error> {
            match std::str::from_utf8(bytes) {
                Ok(item) if plugin_name == PLUGIN_NAME && valid_name(item) => {
                    self.items.push((index, item.to_string()));
                    Ok(())
                }
                _ => Err(identity::Error::Identity {
                    index,
                    message: "not a labterm identity".into(),
                }),
            }
        }

        fn unwrap_file_keys(
            &mut self,
            files: Vec<Vec<Stanza>>,
            _callbacks: impl Callbacks<identity::Error>,
        ) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let mut out: HashMap<usize, Result<FileKey, Vec<identity::Error>>> = HashMap::new();
            let mut errors: Vec<identity::Error> = vec![];
            for (index, item) in &self.items {
                if out.len() == files.len() {
                    break;
                }
                match rt.block_on(super::ask(&self.socket, item, &files)) {
                    Ok(resp) if resp.error.is_none() => {
                        for (i, key) in resp.file_keys.iter().enumerate() {
                            if out.contains_key(&i) {
                                continue;
                            }
                            if let Some(key) = key.as_deref().and_then(decode_file_key) {
                                out.insert(i, Ok(key));
                            }
                        }
                    }
                    Ok(resp) => errors.push(identity::Error::Identity {
                        index: *index,
                        message: resp.error.unwrap_or_default(),
                    }),
                    Err(e) => errors.push(identity::Error::Identity {
                        index: *index,
                        message: e.to_string(),
                    }),
                }
            }
            // A file no identity opened is left out (age tries its other
            // identities); errors go to files nothing opened, so the user
            // sees why.
            if !errors.is_empty() {
                for i in 0..files.len() {
                    out.entry(i).or_insert_with(|| Err(clone_errors(&errors)));
                }
            }
            Ok(out)
        }
    }

    fn decode_file_key(b64: &str) -> Option<FileKey> {
        let bytes = zeroize::Zeroizing::new(labterm_crypto::encoding::unb64(b64).ok()?);
        let arr: [u8; 16] = bytes.as_slice().try_into().ok()?;
        Some(FileKey::new(Box::new(arr)))
    }

    fn clone_errors(errors: &[identity::Error]) -> Vec<identity::Error> {
        errors
            .iter()
            .map(|e| match e {
                identity::Error::Identity { index, message } => identity::Error::Identity {
                    index: *index,
                    message: message.clone(),
                },
                identity::Error::Internal { message } => identity::Error::Internal {
                    message: message.clone(),
                },
                identity::Error::Stanza {
                    file_index,
                    stanza_index,
                    message,
                } => identity::Error::Stanza {
                    file_index: *file_index,
                    stanza_index: *stanza_index,
                    message: message.clone(),
                },
            })
            .collect()
    }
}

#[cfg(all(test, unix))]
#[allow(deprecated)] // classic X25519 keys: what existing SOPS setups use
mod tests {
    use super::*;
    use crate::secrets::{SecretRule, SecretValue};
    use labterm_core::agent_rules::{AuditEvent, AuditRecord, AuditSink};
    use labterm_core::agent_server::Peer;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<(AuditEvent, String)>>);
    impl AuditSink for Recorder {
        fn record(&self, r: &AuditRecord) -> labterm_core::error::Result<()> {
            self.0.lock().unwrap().push((r.event, r.result.clone()));
            Ok(())
        }
    }

    fn peer(uid: u32) -> Peer {
        Peer {
            uid: Some(uid),
            ..Default::default()
        }
    }

    fn encrypt_to(recipient: &str, plain: &[u8]) -> Vec<u8> {
        match age::pq::Recipient::from_str(recipient) {
            Ok(r) => age::encrypt(&r, plain).unwrap(),
            Err(_) => {
                age::encrypt(&age::x25519::Recipient::from_str(recipient).unwrap(), plain).unwrap()
            }
        }
    }

    fn stanzas_of(file: &[u8]) -> Vec<Stanza> {
        // Header lines: "-> TAG args...\nBODY\n" until "---".
        let text = String::from_utf8_lossy(file);
        let mut out = vec![];
        let mut lines = text.lines().skip(1).peekable();
        while let Some(line) = lines.next() {
            let Some(rest) = line.strip_prefix("-> ") else {
                break;
            };
            let mut parts = rest.split(' ');
            let tag = parts.next().unwrap().to_string();
            let args = parts.map(String::from).collect();
            let mut body = String::new();
            while let Some(l) = lines.peek() {
                if l.starts_with("-> ") || l.starts_with("---") {
                    break;
                }
                body.push_str(lines.next().unwrap());
            }
            use base64ct::Encoding;
            let body = base64ct::Base64Unpadded::decode_vec(&body).unwrap();
            out.push(Stanza { tag, args, body });
        }
        out
    }

    fn setup(value: &str, uid: u32) -> (SecretPolicy, Arc<Recorder>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let sink = Arc::new(Recorder::default());
        let policy = SecretPolicy::with_passwd(
            vec![SecretRule {
                item: "sops-age".into(),
                units: vec![],
                uids: vec![labterm_core::agent_rules::UserSpec::Id(uid)],
                max_reads_per_minute: None,
            }],
            "",
            dir.path().join("deny"),
            sink.clone(),
        )
        .unwrap()
        .for_age();
        policy.set_values(vec![SecretValue::new("sops-age", value.into(), None)]);
        (policy, sink, dir)
    }

    #[test]
    fn unwraps_for_an_allowed_caller_only() {
        for identity in [
            age::x25519::Identity::generate().to_string(),
            age::pq::Identity::generate().to_string(),
        ] {
            let recipient = recipient_of(identity.expose_secret()).unwrap();
            let (policy, sink, _dir) = setup(identity.expose_secret(), 1000);
            let file = encrypt_to(&recipient, b"sops data key");
            let other = encrypt_to(
                &age::x25519::Identity::generate().to_public().to_string(),
                b"x",
            );
            let req = UnwrapRequest {
                identity: "sops-age".into(),
                files: vec![
                    stanzas_of(&file).iter().map(WireStanza::from).collect(),
                    stanzas_of(&other).iter().map(WireStanza::from).collect(),
                ],
            };
            let resp = unwrap(&policy, &peer(1000), &req);
            assert!(resp.error.is_none(), "{:?}", resp.error);
            assert!(
                resp.file_keys[0].is_some(),
                "opened the file for this recipient"
            );
            assert!(resp.file_keys[1].is_none(), "not the other one");
            // The key opens the file.
            let key = unb64(resp.file_keys[0].as_deref().unwrap()).unwrap();
            assert_eq!(key.len(), 16);

            let refused = unwrap(&policy, &peer(1001), &req);
            assert!(refused.file_keys.is_empty());
            assert_eq!(refused.error.as_deref(), Some("refused: caller"));
            let events: Vec<_> = sink.0.lock().unwrap().clone();
            assert_eq!(events[0], (AuditEvent::Unwrap, "ok".into()));
            assert_eq!(
                events[1],
                (AuditEvent::UnwrapRefused, "denied:caller".into())
            );
        }
    }

    #[test]
    fn refuses_odd_requests_and_non_identities() {
        let (policy, _sink, _dir) = setup("not an age key", 1000);
        let req = UnwrapRequest {
            identity: "sops-age".into(),
            files: vec![vec![]],
        };
        let resp = unwrap(&policy, &peer(1000), &req);
        assert!(resp.error.unwrap().contains("not an age identity"));
        let bad = UnwrapRequest {
            identity: "../x".into(),
            files: vec![],
        };
        assert_eq!(
            unwrap(&policy, &peer(1000), &bad).error.as_deref(),
            Some("bad request")
        );
        let many = UnwrapRequest {
            identity: "sops-age".into(),
            files: vec![vec![]; MAX_FILES + 1],
        };
        assert_eq!(
            unwrap(&policy, &peer(1000), &many).error.as_deref(),
            Some("bad request")
        );
    }

    #[test]
    fn plugin_identity_names_the_item() {
        let id = plugin_identity("sops-age").unwrap();
        assert!(id.starts_with("AGE-PLUGIN-LABTERM-1"), "{id}");
        assert!(plugin_identity("a b").is_err());
        assert!(recipient_of("AGE-SECRET-KEY-1nope").is_none());
    }

    #[tokio::test]
    async fn over_the_socket() {
        let identity = age::x25519::Identity::generate();
        let (policy, _sink, dir) = setup(identity.to_string().expose_secret(), unsafe {
            // SAFETY: getuid has no preconditions.
            libc::getuid()
        });
        let path = dir.path().join("age.sock");
        let _server = AgeServer::bind(&path, 0o660, Arc::new(policy)).unwrap();
        let file = encrypt_to(&identity.to_public().to_string(), b"hello");
        let resp = ask(&path, "sops-age", &[stanzas_of(&file)]).await.unwrap();
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert!(resp.file_keys[0].is_some());
        assert!(
            AgeServer::bind(&dir.path().join("x.sock"), 0o666, Arc::new(setup("x", 0).0)).is_err()
        );
    }
}
