//! A host's Docker dashboard on Android and iOS: one open view keeps the SSH connection
//! between reads, like [`crate::clusters::ClusterView`].

use std::sync::{Arc, Mutex};
use std::time::Duration;

use labterm_core::model::ResolvedHost;
use labterm_core::ssh::{SshClient, SshTarget};
use labterm_core::store::Store;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::clusters::{ClusterViewListener, DashboardItem};
use crate::connect::{
    ConnectStage, ConnectUi, Connector, PromptAnswer, PromptRequest, SecretCache, connect_resolved,
    stage_label,
};
use crate::error::{MobileError, Result};
use crate::settings::MobileSettings;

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

/// One open Docker dashboard. Drop-safe.
#[derive(uniffi::Object)]
pub struct DockerView {
    store: Arc<Store>,
    settings: MobileSettings,
    conn: Arc<Connector>,
    host_id: Uuid,
    ssh: tokio::sync::Mutex<Option<Ssh>>,
    stopped: CancellationToken,
    reading: Mutex<()>,
    runtime: tokio::runtime::Handle,
}

pub(crate) struct DockerLaunch {
    pub store: Arc<Store>,
    pub secrets: Arc<SecretCache>,
    pub settings: MobileSettings,
    pub host_id: Uuid,
    pub listener: Arc<dyn ClusterViewListener>,
    pub account: Option<Arc<crate::account::AccountRuntime>>,
}

impl DockerView {
    pub(crate) fn launch(runtime: tokio::runtime::Handle, l: DockerLaunch) -> Arc<Self> {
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
            host_id: l.host_id,
            ssh: tokio::sync::Mutex::new(None),
            stopped: CancellationToken::new(),
            reading: Mutex::new(()),
            runtime,
        })
    }

    async fn ssh_to(&self, host: &ResolvedHost) -> Result<Ssh> {
        if host.protocol() != "ssh" {
            return Err(MobileError::invalid(
                "The Docker dashboard reads over SSH; this host has no SSH section.",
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
        let vault = self
            .store
            .require::<labterm_core::model::Host>(self.host_id)?
            .vault_id;
        let host = self
            .store
            .resolve_host_to_connect(self.host_id, Some(vault))?;
        let d = host
            .host
            .data
            .docker
            .clone()
            .ok_or_else(|| MobileError::invalid("This host has no Docker section."))?;
        let name = if host.host.data.label.is_empty() {
            host.host.data.address.clone()
        } else {
            host.host.data.label.clone()
        };
        let mut ssh = self.ssh.lock().await;
        if ssh.is_none() {
            *ssh = Some(self.ssh_to(&host).await?);
        }
        let client = ssh
            .as_ref()
            .map(|(c, _)| c.clone())
            .expect("connected above");
        let result = tokio::time::timeout(
            Duration::from_secs(90),
            labterm_client::docker::read(&client, &d, &name),
        )
        .await
        .map_err(|_| MobileError::invalid("Docker did not answer within 90 seconds."))
        .and_then(|r| r.map_err(MobileError::from));
        if result.is_err() && client.is_closed() {
            // The connection went away: the next read connects again.
            if let Some((c, _)) = ssh.take() {
                let _ = c.disconnect().await;
            }
        }
        result
    }
}

#[uniffi::export]
impl DockerView {
    /// Read the engine once (connecting the host the first time, with the usual prompts).
    /// Blocks up to about 90 seconds: call off the main thread, only while on screen.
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

    /// Close the SSH connection.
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

impl Drop for DockerView {
    fn drop(&mut self) {
        self.stop();
    }
}
