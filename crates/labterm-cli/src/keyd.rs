//! The keyd daemon: an agent socket served under [`RulePolicy`], refreshed
//! from a [`KeySource`] on a timer.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use labterm_core::agent_rules::{AuditSink, RulePolicy, TracingSink};
use labterm_core::agent_server::{AgentServer, ServedKey};
use russh::keys::PublicKey;

use crate::config::Config;
use crate::error::Result;
use crate::secrets::{EXPIRY_WARNING_DAYS, SecretPolicy, SecretServer, SecretValue};
use crate::status::{self, AgeStatus, SecretStatus, ServedKeyStatus, Status};

/// What keyd reads from its vault on each refresh.
#[derive(Debug, Default)]
pub struct Loaded {
    /// SSH keys in the vault, by item label.
    pub keys: Vec<ServedKey>,
    /// Host keys pinned in the vault: the only hosts any key may sign in to.
    pub pins: Vec<PublicKey>,
    /// `secret` items in the vault, by name.
    pub secrets: Vec<SecretValue>,
}

/// Where keys come from. The vault sync implements this once enrolment
/// exists.
pub trait KeySource: Send + Sync + 'static {
    /// `false` until the host is enrolled.
    fn enrolled(&self) -> bool;

    /// How the enrolment is kept at rest, if known.
    fn protection(&self) -> Option<crate::seal::Protection> {
        None
    }

    /// Current keys and pins.
    fn load(&self) -> Pin<Box<dyn Future<Output = Result<Loaded>> + Send + '_>>;
}

/// The source of a host that is not enrolled: no keys, no pins.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotEnrolled;

impl KeySource for NotEnrolled {
    fn enrolled(&self) -> bool {
        false
    }

    fn load(&self) -> Pin<Box<dyn Future<Output = Result<Loaded>> + Send + '_>> {
        Box::pin(async { Ok(Loaded::default()) })
    }
}

/// Audit records go to the journal when there is one, else to the log.
pub fn default_sink() -> Arc<dyn AuditSink> {
    #[cfg(target_os = "linux")]
    {
        use labterm_core::agent_rules::JournaldSink;
        if std::path::Path::new(JournaldSink::SOCKET).exists() {
            match JournaldSink::new("labterm-keyd") {
                Ok(s) => return Arc::new(s),
                Err(e) => {
                    tracing::warn!(error = %e, "journal socket unusable; audit goes to the log")
                }
            }
        }
    }
    Arc::new(TracingSink)
}

/// A running keyd.
pub struct Keyd {
    config: Config,
    agent: AgentServer,
    policy: Arc<RulePolicy>,
    secrets: Arc<SecretPolicy>,
    _secret_server: SecretServer,
    age: Arc<SecretPolicy>,
    _age_server: crate::age::AgeServer,
    source: Arc<dyn KeySource>,
}

impl std::fmt::Debug for Keyd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyd")
            .field("socket", &self.agent.endpoint())
            .finish()
    }
}

impl Keyd {
    /// Build the policy, bind the socket and do a first refresh.
    #[cfg(unix)]
    pub async fn start(
        config: Config,
        source: Arc<dyn KeySource>,
        sink: Arc<dyn AuditSink>,
    ) -> Result<Self> {
        let policy = Arc::new(RulePolicy::new(config.key.clone(), sink.clone())?);
        let secrets = Arc::new(SecretPolicy::new(
            config.secret.clone(),
            config.keyd.deny_file.clone(),
            sink.clone(),
        )?);
        let age = Arc::new(
            SecretPolicy::new(config.age.clone(), config.keyd.deny_file.clone(), sink)?.for_age(),
        );
        std::fs::create_dir_all(&config.keyd.runtime_dir)?;
        let secret_server = SecretServer::bind(
            &config.credential_socket(),
            &config.secret_socket(),
            config.keyd.socket_mode,
            secrets.clone(),
        )?;
        let age_server = crate::age::AgeServer::bind(
            &config.age_socket(),
            config.keyd.socket_mode,
            age.clone(),
        )?;
        let agent = AgentServer::bind_unix_mode(
            &config.agent_socket(),
            config.keyd.socket_mode,
            policy.clone(),
        )
        .await?;
        let keyd = Self {
            config,
            agent,
            policy,
            secrets,
            _secret_server: secret_server,
            age,
            _age_server: age_server,
            source,
        };
        keyd.refresh().await;
        Ok(keyd)
    }

    /// Whether the deny file is there. Fails closed: anything but a clean
    /// "not found" (no permission, a broken link) counts as denied.
    pub fn denied(&self) -> bool {
        !matches!(self.config.keyd.deny_file.try_exists(), Ok(false))
    }

    /// Agent socket path.
    pub fn socket(&self) -> &str {
        self.agent.endpoint()
    }

    /// Reload keys and pins (or drop them all while the deny file exists),
    /// write the status file and return it.
    pub async fn refresh(&self) -> Status {
        let denied = self.denied();
        let (loaded, error) = if denied {
            (Loaded::default(), None)
        } else {
            match self.source.load().await {
                Ok(l) => (l, None),
                Err(e) => {
                    tracing::warn!(error = %e, "keyd refresh failed; keeping no keys");
                    (Loaded::default(), Some(e.to_string()))
                }
            }
        };
        // Offer only keys a rule names: the others could never sign.
        let keys: Vec<ServedKey> = loaded
            .keys
            .into_iter()
            .filter(|k| self.config.key.iter().any(|r| r.item == k.label))
            .collect();
        let missing = self
            .config
            .key
            .iter()
            .filter(|r| !keys.iter().any(|k| k.label == r.item))
            .map(|r| r.item.clone())
            .collect();
        let age_values: Vec<SecretValue> = loaded
            .secrets
            .iter()
            .filter(|v| self.age.has_rule(&v.name))
            .cloned()
            .collect();
        let age_identities: Vec<AgeStatus> = age_values
            .iter()
            .map(|v| AgeStatus {
                name: v.name.clone(),
                recipient: v.with_value(crate::age::recipient_of),
            })
            .collect();
        let missing_age = self
            .age
            .rule_names()
            .filter(|n| !age_identities.iter().any(|a| a.name == *n))
            .map(String::from)
            .collect();
        self.age.set_values(age_values);
        self.secrets.set_values(loaded.secrets);
        let today = time::OffsetDateTime::now_utc().date();
        self.secrets.warn_expiring(today);
        let held = self.secrets.held();
        let secrets = held
            .iter()
            .map(|(name, expires_on)| {
                let days = expires_on.map(|d| (d - today).whole_days());
                SecretStatus {
                    name: name.clone(),
                    expires_on: expires_on.map(|d| d.to_string()),
                    expiring: days.is_some_and(|d| (0..=EXPIRY_WARNING_DAYS).contains(&d)),
                    expired: days.is_some_and(|d| d < 0),
                }
            })
            .collect();
        let missing_secrets = self
            .secrets
            .rule_names()
            .filter(|n| !held.iter().any(|(h, _)| h == n))
            .map(String::from)
            .collect();
        let status = Status {
            version: env!("CARGO_PKG_VERSION").into(),
            enrolled: self.source.enrolled(),
            enrolment: self.source.protection().map(|p| p.as_str().into()),
            denied,
            socket: self.socket().into(),
            keys: keys
                .iter()
                .map(|k| ServedKeyStatus {
                    item: k.label.clone(),
                    algorithm: k.public().algorithm().as_str().into(),
                    fingerprint: k.fingerprint(),
                })
                .collect(),
            missing,
            pins: loaded.pins.len(),
            secrets,
            missing_secrets,
            age: age_identities,
            missing_age,
            updated_at: now(),
            error,
        };
        self.policy.set_pins(loaded.pins);
        self.agent.set_keys(keys).await;
        if let Err(e) = status::write(&self.config.status_file(), &status) {
            tracing::warn!(error = %e, "cannot write keyd status");
        }
        status
    }

    /// Refresh on the configured interval until SIGTERM or Ctrl-C.
    #[cfg(unix)]
    pub async fn run_until_stopped(self) -> Result<()> {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        let mut tick = tokio::time::interval(Duration::from_secs(self.config.keyd.refresh_seconds));
        tick.tick().await;
        // The deny file acts within a second, not at the next refresh.
        let mut watch = tokio::time::interval(Duration::from_secs(1));
        let mut denied = self.denied();
        loop {
            tokio::select! {
                _ = tick.tick() => { denied = self.refresh().await.denied; }
                _ = watch.tick() => {
                    if self.denied() != denied {
                        denied = self.refresh().await.denied;
                    }
                }
                _ = term.recv() => break,
                _ = tokio::signal::ctrl_c() => break,
            }
        }
        tracing::info!("labterm keyd stopping");
        let _ = std::fs::remove_file(self.config.status_file());
        Ok(())
    }
}

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::Mutex;

    use labterm_core::agent_rules::{Hosts, KeyRule, UserSpec};
    use russh::keys::PrivateKey;
    use russh::keys::agent::client::AgentClient;

    use super::*;
    use crate::config::KeydSection;

    struct Fixed(Mutex<Option<Loaded>>);
    impl KeySource for Fixed {
        fn enrolled(&self) -> bool {
            true
        }
        fn load(&self) -> Pin<Box<dyn Future<Output = Result<Loaded>> + Send + '_>> {
            let l = self.0.lock().unwrap().take();
            Box::pin(
                async move { l.ok_or_else(|| crate::Error::Status("vault unreachable".into())) },
            )
        }
    }

    fn key() -> PrivateKey {
        PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::EcdsaCurve::NistP384,
            },
        )
        .unwrap()
    }

    fn config(dir: &std::path::Path) -> Config {
        Config {
            keyd: KeydSection {
                runtime_dir: dir.join("run"),
                deny_file: dir.join("keyd.deny"),
                ..KeydSection::default()
            },
            secret: vec![],
            age: vec![],
            key: vec![KeyRule {
                item: "auto".into(),
                units: vec![],
                uids: vec![UserSpec::Id(0)],
                hosts: Hosts::Pins,
                unbound: false,
                max_signs_per_minute: None,
            }],
        }
    }

    #[tokio::test]
    async fn serves_named_keys_and_obeys_the_deny_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let host = key();
        let source = Arc::new(Fixed(Mutex::new(Some(Loaded {
            keys: vec![
                ServedKey::new("auto", key()),
                ServedKey::new("other", key()),
            ],
            pins: vec![host.public_key().clone()],
            secrets: vec![],
        }))));
        let keyd = Keyd::start(cfg.clone(), source.clone(), Arc::new(TracingSink))
            .await
            .unwrap();
        let st = status::read(&cfg.status_file()).unwrap();
        assert!(st.enrolled && !st.denied && st.error.is_none());
        assert_eq!(st.keys.len(), 1, "only the key a rule names");
        assert_eq!(st.keys[0].item, "auto");
        assert_eq!(st.keys[0].algorithm, "ecdsa-sha2-nistp384");
        assert_eq!(st.pins, 1);
        assert!(st.render().contains("running"));

        let mut client = AgentClient::connect_uds(keyd.socket()).await.unwrap();
        assert_eq!(client.request_identities().await.unwrap().len(), 1);

        // Deny file: nothing served.
        std::fs::write(&cfg.keyd.deny_file, "").unwrap();
        let st = keyd.refresh().await;
        assert!(st.denied && st.keys.is_empty() && st.pins == 0);
        assert!(client.request_identities().await.unwrap().is_empty());

        // Vault unreachable: keys dropped, error reported.
        std::fs::remove_file(&cfg.keyd.deny_file).unwrap();
        let st = keyd.refresh().await;
        assert!(st.keys.is_empty());
        assert_eq!(st.missing, vec!["auto".to_string()]);
        assert!(st.render().contains("vault unreachable"));
    }

    #[tokio::test]
    async fn not_enrolled_serves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let keyd = Keyd::start(cfg.clone(), Arc::new(NotEnrolled), Arc::new(TracingSink))
            .await
            .unwrap();
        let st = status::read(&cfg.status_file()).unwrap();
        assert!(!st.enrolled && st.keys.is_empty());
        assert!(st.render().contains("not enrolled"));
        drop(keyd);
        assert!(!cfg.agent_socket().exists(), "socket removed on drop");
    }
}
