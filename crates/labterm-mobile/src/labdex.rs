//! Labdex sources and the Lab screen on Android and iOS (docs/DASHBOARDS.md, "Labdex"): the
//! same reader as desktop (`labterm_client::labdex`); the app only draws the
//! [`DashboardItem`]. Lists never carry the token.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use labterm_client::labdex::{self, LabdexCard, LabdexForm};
use labterm_client::webproxy::{DirectDial, SshDial};
use labterm_core::model::{LabdexSource, ResolvedHost};
use labterm_core::ssh::{SshClient, SshTarget};
use labterm_core::store::Store;
use labterm_core::transport::TransportDial;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::clusters::{ClusterViewListener, DashboardItem};
use crate::connect::{
    ConnectStage, ConnectUi, Connector, PromptAnswer, PromptRequest, SecretCache, connect_resolved,
    stage_label,
};
use crate::error::{MobileError, Result};
use crate::settings::MobileSettings;

/// A Labdex source as the list and the editor show it (never the token).
#[derive(Debug, Clone, uniffi::Record)]
pub struct LabdexItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub url: String,
    pub has_token: bool,
    pub has_ca: bool,
    pub tls_server_name: Option<String>,
    /// The SSH host Labdex is reached through.
    pub host_id: Option<String>,
    pub host_label: Option<String>,
    /// VPN network Labdex is reached through.
    pub transport_id: Option<String>,
    pub notes: String,
}

impl From<LabdexCard> for LabdexItem {
    fn from(c: LabdexCard) -> Self {
        Self {
            id: c.id.to_string(),
            vault_id: c.vault_id.to_string(),
            label: c.label,
            url: c.url,
            has_token: c.has_token,
            has_ca: c.has_ca,
            tls_server_name: c.tls_server_name,
            host_id: c.host_id.map(|u| u.to_string()),
            host_label: c.host_label,
            transport_id: c.transport_id.map(|u| u.to_string()),
            notes: c.notes,
        }
    }
}

/// What the editor saves. `token: None` keeps the stored token; `ca_pem: Some("")` removes
/// the pinned CA, `None` keeps it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LabdexDraft {
    /// `None` creates a source.
    pub id: Option<String>,
    /// Vault for a new source (`None` = the personal vault).
    pub vault_id: Option<String>,
    pub label: String,
    pub url: String,
    pub token: Option<String>,
    pub ca_pem: Option<String>,
    pub tls_server_name: Option<String>,
    pub host_id: Option<String>,
    pub transport_id: Option<String>,
    pub notes: String,
}

fn opt_id(s: &Option<String>) -> Result<Option<Uuid>> {
    crate::dto::parse_opt_id(s)
}

pub(crate) fn list(store: &Store, vault_id: &Option<String>) -> Result<Vec<LabdexItem>> {
    Ok(labdex::list(store, opt_id(vault_id)?)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(crate) fn save(store: &Store, d: LabdexDraft) -> Result<LabdexItem> {
    let form = LabdexForm {
        id: opt_id(&d.id)?,
        vault_id: opt_id(&d.vault_id)?,
        label: d.label,
        url: d.url,
        token: d.token.filter(|t| !t.trim().is_empty()),
        ca_pem: d.ca_pem,
        tls_server_name: d.tls_server_name,
        host_id: opt_id(&d.host_id)?,
        transport_id: opt_id(&d.transport_id)?,
        notes: d.notes,
    };
    Ok(labdex::save(store, &form)?.into())
}

pub(crate) fn delete(store: &Store, id: Uuid) -> Result<()> {
    Ok(labdex::delete(store, id)?)
}

struct ViewUi {
    listener: Arc<dyn ClusterViewListener>,
}

impl ConnectUi for ViewUi {
    fn phase(&self, stage: ConnectStage, hop: Option<String>) {
        self.listener
            .on_connecting(stage_label(&stage, hop.as_deref()));
    }

    fn prompt(&self, prompt_id: u64, request: PromptRequest) {
        self.listener.on_prompt(prompt_id, request);
    }
}

type Ssh = (Arc<SshClient>, Vec<Arc<SshClient>>);

/// One open Lab screen. Reached through an SSH host, it keeps that connection between
/// reads. Drop-safe.
#[derive(uniffi::Object)]
pub struct LabdexView {
    store: Arc<Store>,
    settings: MobileSettings,
    conn: Arc<Connector>,
    source_id: Uuid,
    ssh: tokio::sync::Mutex<Option<Ssh>>,
    stopped: CancellationToken,
    reading: Mutex<()>,
    runtime: tokio::runtime::Handle,
}

pub(crate) struct LabdexLaunch {
    pub store: Arc<Store>,
    pub secrets: Arc<SecretCache>,
    pub settings: MobileSettings,
    pub source_id: Uuid,
    pub listener: Arc<dyn ClusterViewListener>,
    pub account: Option<Arc<crate::account::AccountRuntime>>,
}

fn host_name(v: &ResolvedHost) -> String {
    if v.host.data.label.is_empty() {
        v.host.data.address.clone()
    } else {
        v.host.data.label.clone()
    }
}

impl LabdexView {
    pub(crate) fn launch(runtime: tokio::runtime::Handle, l: LabdexLaunch) -> Arc<Self> {
        let conn = Arc::new(
            Connector::new(
                l.store.clone(),
                l.secrets,
                Arc::new(ViewUi {
                    listener: l.listener,
                }),
            )
            .with_account(l.account),
        );
        Arc::new(Self {
            store: l.store,
            settings: l.settings,
            conn,
            source_id: l.source_id,
            ssh: tokio::sync::Mutex::new(None),
            stopped: CancellationToken::new(),
            reading: Mutex::new(()),
            runtime,
        })
    }

    async fn ssh_to(&self, host: &ResolvedHost) -> Result<Ssh> {
        if host.protocol() != "ssh" {
            return Err(MobileError::invalid(
                "The host Labdex is reached through has no SSH section.",
            ));
        }
        let target = SshTarget {
            host: host.host.data.address.clone(),
            port: host.port(),
            username: host.username().unwrap_or_default(),
        };
        connect_resolved(&self.conn, &self.settings, target, Some(host)).await
    }

    async fn read_once(&self) -> Result<labterm_dash::Dashboard> {
        let entity = self.store.require::<LabdexSource>(self.source_id)?;
        let s = entity.data;
        let via = match s.host_id {
            Some(h) => Some(
                self.store
                    .resolve_host_to_connect(h, Some(entity.vault_id))?,
            ),
            None => None,
        };
        let mut ssh = self.ssh.lock().await;
        if let Some(v) = &via
            && ssh.is_none()
        {
            *ssh = Some(self.ssh_to(v).await?);
        }
        let (host, _) = labdex::target(&s)?;
        let (dial, label): (Arc<dyn TransportDial>, String) = match (&*ssh, &via) {
            (Some((client, _)), Some(v)) => (
                Arc::new(SshDial::through(client.clone(), &host_name(v), &host)),
                format!("{} through {}", s.label, host_name(v)),
            ),
            _ => match s.transport_id {
                Some(t) => {
                    let dial =
                        labterm_client::vpn::transport_dialer(&self.store, t).ok_or_else(|| {
                            MobileError::invalid(
                                "The Labdex source's VPN network isn't available here.",
                            )
                        })?;
                    let label = format!("{} via {}", s.label, dial.label());
                    (dial, label)
                }
                None => (
                    Arc::new(DirectDial {
                        pin: None,
                        // Labdex is dialed by its URL; both families race.
                        ip_version: Default::default(),
                    }),
                    s.label.clone(),
                ),
            },
        };
        let result = tokio::time::timeout(
            Duration::from_secs(60),
            labdex::read(dial.as_ref(), &s, &label),
        )
        .await
        .map_err(|_| MobileError::invalid("Labdex did not answer within 60 seconds."))
        .and_then(|r| r.map_err(MobileError::from));
        if result.is_err()
            && let Some((client, _)) = &*ssh
            && client.is_closed()
        {
            // The connection went away: the next read connects again.
            if let Some((c, _)) = ssh.take() {
                let _ = c.disconnect().await;
            }
        }
        result
    }
}

#[uniffi::export]
impl LabdexView {
    /// Read Labdex once (connecting the SSH host first, if any, with the usual prompts).
    /// Blocks up to about 60 seconds: call off the main thread, only while on screen.
    pub fn read(&self) -> Result<DashboardItem> {
        let _one = self.reading.lock().expect("reading poisoned");
        if self.stopped.is_cancelled() {
            return Err(MobileError::Cancelled);
        }
        self.runtime.block_on(async {
            tokio::select! {
                r = self.read_once() => r.map(Into::into).map_err(|e| self.conn.map_error(e)),
                _ = self.stopped.cancelled() => Err(MobileError::Cancelled),
            }
        })
    }

    /// Answer a prompt raised through the listener.
    pub fn answer(&self, prompt_id: u64, answer: PromptAnswer) -> bool {
        self.conn.answer(prompt_id, answer)
    }

    /// Close the SSH connection, if any.
    pub fn stop(&self) {
        self.conn.cancel_prompts();
        self.stopped.cancel();
        if let Ok(mut ssh) = self.ssh.try_lock()
            && let Some((client, _)) = ssh.take()
        {
            self.runtime.spawn(async move {
                let _ = client.disconnect().await;
            });
        }
    }
}

impl Drop for LabdexView {
    fn drop(&mut self) {
        self.stop();
    }
}
