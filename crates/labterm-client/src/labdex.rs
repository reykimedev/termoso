//! Labdex sources ([`LabdexSource`] entities) and their read-only dashboard: the Lab panel
//! (#521, docs/DASHBOARDS.md).
//!
//! Lists never carry the token, only whether one is set. Reading only reads:
//! [`labterm_dash::labdex`] builds `GET`s only and refuses a token that may change Labdex.

use labterm_core::model::{Entity, Host, LabdexSource};
use labterm_core::store::Store;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};

/// Longest token Labterm stores; Labdex's are far shorter.
const MAX_TOKEN_LEN: usize = 512;
/// Largest pinned CA bundle.
const MAX_CA_LEN: usize = 256 * 1024;

/// A Labdex source as lists show it: never the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabdexCard {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub url: String,
    pub has_token: bool,
    pub has_ca: bool,
    pub tls_server_name: Option<String>,
    pub host_id: Option<Uuid>,
    /// Label of [`LabdexCard::host_id`], for "through …".
    pub host_label: Option<String>,
    pub transport_id: Option<Uuid>,
    pub notes: String,
}

/// What the editor sends. `token: None` (or empty) keeps the stored token when editing;
/// `ca_pem: Some("")` removes the pinned CA.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LabdexForm {
    #[serde(default)]
    pub id: Option<Uuid>,
    /// `None` = the personal vault (or the local one).
    #[serde(default)]
    pub vault_id: Option<Uuid>,
    pub label: String,
    pub url: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    #[serde(default)]
    pub host_id: Option<Uuid>,
    #[serde(default)]
    pub transport_id: Option<Uuid>,
    #[serde(default)]
    pub notes: String,
}

fn host_label(store: &Store, id: Option<Uuid>) -> Option<String> {
    let h = store.get::<Host>(id?).ok().flatten()?;
    Some(if h.data.label.is_empty() {
        h.data.address.clone()
    } else {
        h.data.label.clone()
    })
}

fn card(store: &Store, e: &Entity<LabdexSource>) -> LabdexCard {
    let d = &e.data;
    LabdexCard {
        id: e.id,
        vault_id: e.vault_id,
        label: d.label.clone(),
        url: d.url.clone(),
        has_token: d.token.as_deref().is_some_and(|t| !t.is_empty()),
        has_ca: d.ca_pem.as_deref().is_some_and(|c| !c.is_empty()),
        tls_server_name: d.tls_server_name.clone(),
        host_id: d.host_id,
        host_label: host_label(store, d.host_id),
        transport_id: d.transport_id,
        notes: d.notes.clone(),
    }
}

fn home_vault(store: &Store) -> Result<Uuid> {
    match store.personal_vault()? {
        Some(p) if p.unlocked => Ok(p.id),
        _ => Ok(store.local_vault()?.id),
    }
}

fn opt(s: &Option<String>) -> Option<String> {
    s.as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// Labdex sources of a vault (`None` = every unlocked vault), by label.
pub fn list(store: &Store, vault_id: Option<Uuid>) -> Result<Vec<LabdexCard>> {
    let mut items = store.list::<LabdexSource>(vault_id)?;
    items.sort_by(|a, b| {
        a.data.sort_order.cmp(&b.data.sort_order).then_with(|| {
            a.data
                .label
                .to_lowercase()
                .cmp(&b.data.label.to_lowercase())
        })
    });
    Ok(items.iter().map(|e| card(store, e)).collect())
}

pub fn get(store: &Store, id: Uuid) -> Result<LabdexCard> {
    Ok(card(store, &store.require::<LabdexSource>(id)?))
}

fn apply(store: &Store, d: &mut LabdexSource, form: &LabdexForm) -> Result<()> {
    let label = form.label.trim();
    if label.is_empty() {
        return Err(ClientError::invalid("Give the Labdex source a name."));
    }
    let url = form.url.trim().trim_end_matches('/').to_owned();
    let server = labterm_dash::api::server(&url)
        .map_err(|_| ClientError::invalid("Enter Labdex's address, starting with https://."))?;
    labterm_dash::labdex::requests(&server.prefix)
        .map_err(|e| ClientError::invalid(e.to_string()))?;
    if let Some(t) = opt(&form.token) {
        if t.len() > MAX_TOKEN_LEN || t.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ClientError::invalid(
                "That doesn't look like a Labdex token.",
            ));
        }
        if !t.starts_with("ldx_") {
            return Err(ClientError::invalid(
                "Labdex tokens start with ldx_. Create a read-only one under Settings, API tokens.",
            ));
        }
        d.token = Some(t);
    }
    match form.ca_pem.as_deref().map(str::trim) {
        None => {}
        Some("") => d.ca_pem = None,
        Some(ca) => {
            if ca.len() > MAX_CA_LEN || !ca.contains("-----BEGIN CERTIFICATE-----") {
                return Err(ClientError::invalid(
                    "Paste the CA as PEM (-----BEGIN CERTIFICATE-----).",
                ));
            }
            d.ca_pem = Some(ca.to_owned());
        }
    }
    if let Some(h) = form.host_id {
        store.require::<Host>(h)?;
    }
    if form.host_id.is_some() && form.transport_id.is_some() {
        return Err(ClientError::invalid(
            "Reach Labdex through an SSH host or a VPN network, not both.",
        ));
    }
    d.label = label.to_owned();
    d.url = url;
    d.tls_server_name = opt(&form.tls_server_name);
    d.host_id = form.host_id;
    d.transport_id = form.transport_id;
    d.notes = form.notes.trim().to_owned();
    Ok(())
}

/// Add or edit a Labdex source.
pub fn save(store: &Store, form: &LabdexForm) -> Result<LabdexCard> {
    let id = match form.id {
        Some(id) => {
            let mut d = store.require::<LabdexSource>(id)?.data;
            apply(store, &mut d, form)?;
            store.update(id, &d)?;
            id
        }
        None => {
            let mut d = LabdexSource::default();
            apply(store, &mut d, form)?;
            if d.token.is_none() {
                return Err(ClientError::invalid("Enter a read-only Labdex API token."));
            }
            let vault = match form.vault_id {
                Some(v) => v,
                None => home_vault(store)?,
            };
            store.insert(vault, &d)?
        }
    };
    get(store, id)
}

pub fn delete(store: &Store, id: Uuid) -> Result<()> {
    store.require::<LabdexSource>(id)?;
    store.delete(id)?;
    Ok(())
}

#[cfg(feature = "dashboards")]
pub use read::{read, target};

#[cfg(feature = "dashboards")]
mod read {
    use std::sync::Arc;
    use std::time::Duration;

    use labterm_core::model::LabdexSource;
    use labterm_core::transport::{BoxStream, TransportDial};
    use labterm_dash::labdex::{Inputs, render, requests};
    use labterm_dash::{Dashboard, api, http};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::client::TlsStream;
    use tokio_rustls::rustls::{self, RootCertStore, pki_types};

    use crate::error::{ClientError, Result};

    /// Largest answer read (a big inventory's host list).
    const MAX_BODY: usize = 16 * 1024 * 1024;

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn dash(e: labterm_dash::Error) -> ClientError {
        ClientError::invalid(e.to_string())
    }

    #[allow(deprecated)]
    fn ring_provider() -> rustls::crypto::CryptoProvider {
        rustls::crypto::ring::default_provider()
    }

    /// Host and port to dial for Labdex.
    pub fn target(s: &LabdexSource) -> Result<(String, u16)> {
        let srv = api::server(&s.url).map_err(dash)?;
        Ok((srv.host, srv.port))
    }

    fn tls_config(s: &LabdexSource) -> Result<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        match s.ca_pem.as_deref().filter(|c| !c.is_empty()) {
            Some(ca) => {
                for p in x509_parser::pem::Pem::iter_from_buffer(ca.as_bytes()).flatten() {
                    if p.label == "CERTIFICATE" {
                        roots
                            .add(pki_types::CertificateDer::from(p.contents))
                            .map_err(|e| {
                                ClientError::invalid(format!("the pinned CA is not usable: {e}"))
                            })?;
                    }
                }
                if roots.is_empty() {
                    return Err(ClientError::invalid("the pinned CA holds no certificate"));
                }
            }
            // A Labdex behind a public certificate (Let's Encrypt and the like).
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let provider = Arc::new(ring_provider());
        Ok(rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ClientError::invalid(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth())
    }

    async fn connect(
        dial: &dyn TransportDial,
        cfg: &Arc<rustls::ClientConfig>,
        s: &LabdexSource,
        srv: &api::Server,
    ) -> Result<TlsStream<BoxStream>> {
        let name = s
            .tls_server_name
            .clone()
            .unwrap_or_else(|| srv.host.clone());
        let server_name = pki_types::ServerName::try_from(name)
            .map_err(|_| ClientError::invalid("Labdex's server name is not valid"))?;
        let tcp = tokio::time::timeout(Duration::from_secs(20), dial.dial(&srv.host, srv.port))
            .await
            .map_err(|_| ClientError::invalid("Labdex did not answer within 20 seconds"))??;
        tokio::time::timeout(
            Duration::from_secs(20),
            tokio_rustls::TlsConnector::from(cfg.clone()).connect(server_name, tcp),
        )
        .await
        .map_err(|_| ClientError::invalid("the TLS handshake timed out"))?
        .map_err(|e| {
            ClientError::invalid(format!(
                "Labdex's certificate was not trusted, or TLS failed: {e}"
            ))
        })
    }

    async fn exchange(
        conn: &mut TlsStream<BoxStream>,
        buf: &mut Vec<u8>,
        req: &[u8],
    ) -> Result<http::Response> {
        conn.write_all(req).await?;
        conn.flush().await?;
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            if let Some((resp, used)) = http::parse(buf, false).map_err(dash)? {
                buf.drain(..used);
                return Ok(resp);
            }
            if buf.len() > MAX_BODY {
                return Err(ClientError::invalid("Labdex's answer is too large"));
            }
            let n = tokio::time::timeout(Duration::from_secs(60), conn.read(&mut chunk))
                .await
                .map_err(|_| ClientError::invalid("Labdex stopped answering"))??;
            if n == 0 {
                return match http::parse(buf, true).map_err(dash)? {
                    Some((resp, _)) => {
                        buf.clear();
                        Ok(resp)
                    }
                    None => Err(ClientError::invalid("Labdex closed the connection")),
                };
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Read the Labdex source through `dial`. The token is sent only after Labdex's certificate
    /// chained to a trusted CA, and the first answer stops the read if the token can write.
    pub async fn read(
        dial: &dyn TransportDial,
        s: &LabdexSource,
        source: &str,
    ) -> Result<Dashboard> {
        let token = s
            .token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ClientError::invalid("Enter a read-only Labdex API token first."))?;
        let srv = api::server(&s.url).map_err(dash)?;
        let cfg = Arc::new(tls_config(s)?);
        let mut conn = connect(dial, &cfg, s, &srv).await?;
        let mut buf = Vec::new();
        let mut inputs = Inputs::default();
        for r in requests(&srv.prefix).map_err(dash)? {
            let req = http::get_accept(&srv.authority, &r.path, Some(token), "application/json");
            let resp = match exchange(&mut conn, &mut buf, &req).await {
                Ok(resp) => resp,
                Err(_) => {
                    // A kept-alive connection Labdex dropped: one fresh try.
                    conn = connect(dial, &cfg, s, &srv).await?;
                    buf.clear();
                    exchange(&mut conn, &mut buf, &req).await?
                }
            };
            if resp.close {
                conn = connect(dial, &cfg, s, &srv).await?;
                buf.clear();
            }
            inputs.add(r.part, resp.status, &resp.body).map_err(dash)?;
        }
        Ok(render(&inputs, source, now()))
    }
}

#[cfg(test)]
mod tests {
    use labterm_core::labterm_crypto::keys::SymmetricKey;

    use super::*;

    fn form(url: &str, token: Option<&str>) -> LabdexForm {
        LabdexForm {
            label: "Home lab".into(),
            url: url.into(),
            token: token.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn save_list_edit_delete() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let a = save(
            &s,
            &form("https://labdex.example.com/", Some("ldx_abc_secretpart")),
        )
        .unwrap();
        assert_eq!(a.url, "https://labdex.example.com");
        assert!(a.has_token && !a.has_ca);
        let json = serde_json::to_string(&list(&s, None).unwrap()).unwrap();
        assert!(!json.contains("secretpart"), "lists never carry the token");

        // Editing without a token keeps it; an empty CA removes a pinned one.
        let b = save(
            &s,
            &LabdexForm {
                id: Some(a.id),
                ca_pem: Some("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----".into()),
                ..form("https://labdex.example.com/labdex", None)
            },
        )
        .unwrap();
        assert!(b.has_token && b.has_ca);
        let c = save(
            &s,
            &LabdexForm {
                id: Some(a.id),
                ca_pem: Some(String::new()),
                ..form("https://labdex.example.com/labdex", None)
            },
        )
        .unwrap();
        assert!(!c.has_ca);
        assert_eq!(
            s.require::<LabdexSource>(a.id)
                .unwrap()
                .data
                .token
                .as_deref(),
            Some("ldx_abc_secretpart")
        );
        delete(&s, a.id).unwrap();
        assert!(list(&s, None).unwrap().is_empty());
    }

    #[test]
    fn bad_input_is_refused() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        for f in [
            form("http://labdex.example.com", Some("ldx_a_b")),
            form("labdex.example.com", Some("ldx_a_b")),
            form("https://labdex.example.com/a?b=c", Some("ldx_a_b")),
            form("https://labdex.example.com", None),
            form("https://labdex.example.com", Some("glpat-xyz")),
            form("https://labdex.example.com", Some("ldx_a b")),
            LabdexForm {
                label: " ".into(),
                ..form("https://labdex.example.com", Some("ldx_a_b"))
            },
            LabdexForm {
                ca_pem: Some("not a pem".into()),
                ..form("https://labdex.example.com", Some("ldx_a_b"))
            },
            LabdexForm {
                host_id: Some(Uuid::new_v4()),
                ..form("https://labdex.example.com", Some("ldx_a_b"))
            },
        ] {
            assert!(save(&s, &f).is_err(), "{f:?}");
        }
    }
}
