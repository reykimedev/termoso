//! Wake-on-LAN for saved hosts: what to send and from where, and when a
//! connection to a host that is waking up is worth trying again. The shells
//! send the packet (from this device, or over SSH from the host's "wake
//! through" host) and run the retry loop with their own connect code.

use std::net::IpAddr;
use std::time::Duration;

use labterm_core::model::Host;
use labterm_core::store::Store;
use uuid::Uuid;

use crate::error::Result;

/// How long "wake before connecting" keeps trying: a machine coming out of
/// sleep or power-off takes from seconds to a couple of minutes to boot.
pub const WAKE_WAIT: Duration = Duration::from_secs(120);
/// Pause between connection attempts while the host wakes.
pub const RETRY_EVERY: Duration = Duration::from_secs(5);

/// How to wake one saved host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakePlan {
    pub mac: String,
    pub broadcast: Option<IpAddr>,
    pub port: Option<u16>,
    /// Send it over SSH from this host instead of from this device.
    pub via_host_id: Option<Uuid>,
    /// Wake before every connection, then retry until it answers.
    pub before_connect: bool,
}

impl WakePlan {
    /// The shell command for [`Self::via_host_id`].
    pub fn remote_command(&self) -> Result<String> {
        Ok(labterm_core::wol::remote_command(
            &self.mac,
            self.broadcast,
            self.port,
        )?)
    }

    /// Send it from this device; returns how many datagrams went out.
    pub async fn send_local(&self) -> Result<usize> {
        Ok(labterm_core::wol::wake_on(&self.mac, self.broadcast, self.port).await?)
    }
}

/// The host's plan, or `None` when it has no MAC address.
pub fn plan(store: &Store, host_id: Uuid) -> Result<Option<WakePlan>> {
    let host = store.require::<Host>(host_id)?;
    let Some(mac) = host
        .data
        .mac_address
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    else {
        return Ok(None);
    };
    labterm_core::wol::parse_mac(mac)?;
    let wol = host.data.wol.unwrap_or_default();
    Ok(Some(WakePlan {
        mac: mac.to_owned(),
        broadcast: labterm_core::wol::parse_broadcast(wol.broadcast.as_deref())?,
        port: wol.port,
        via_host_id: wol.via_host_id,
        before_connect: wol.before_connect,
    }))
}

/// Whether a failed attempt to a host that was just woken is worth another
/// try: it doesn't answer yet (timeout, unreachable, refused while sshd
/// starts). Wrong keys, sign-in and cancels stop at once.
pub fn retryable(kind: &str, message: &str) -> bool {
    if matches!(
        kind,
        "host_key_rejected"
            | "certificate_rejected"
            | "auth_failed"
            | "wrong_password"
            | "credential_not_linked"
            | "cancelled"
            | "needs_user"
            | "invalid"
            | "not_found"
            | "vault_locked"
    ) {
        return false;
    }
    let m = message.to_ascii_lowercase();
    [
        "timed out",
        "timeout",
        "refused",
        "unreachable",
        "no route",
        "host is down",
        "network is down",
        "reset by peer",
    ]
    .iter()
    .any(|n| m.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::model::HostWol;

    #[test]
    fn plan_reads_the_host() {
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let vault = store.local_vault().unwrap().id;
        let bare = store
            .insert(
                vault,
                &Host {
                    label: "nas".into(),
                    address: "192.0.2.10".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(plan(&store, bare).unwrap(), None);
        let via = Uuid::new_v4();
        let host = store
            .insert(
                vault,
                &Host {
                    label: "pc".into(),
                    address: "192.0.2.11".into(),
                    mac_address: Some("AA:BB:CC:DD:EE:FF".into()),
                    wol: Some(HostWol {
                        broadcast: Some("192.0.2.255".into()),
                        port: Some(7),
                        via_host_id: Some(via),
                        before_connect: true,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let p = plan(&store, host).unwrap().unwrap();
        assert_eq!(p.via_host_id, Some(via));
        assert!(p.before_connect);
        assert!(p.remote_command().unwrap().contains("-i 192.0.2.255 -p 7"));
    }

    #[test]
    fn only_not_yet_answering_is_retried() {
        assert!(retryable("ssh", "connection timed out"));
        assert!(retryable("io", "Connection refused (os error 111)"));
        assert!(retryable("io", "No route to host"));
        assert!(!retryable("auth_failed", "denied"));
        assert!(!retryable("host_key_rejected", ""));
        assert!(!retryable("cancelled", ""));
    }
}
