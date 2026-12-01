//! Web links: the web UIs of a host (Proxmox on `https` 8006, a router on
//! `http` 80) that Labterm opens in its own browser tab, through the same
//! path the host's SSH connection takes (LAN, VPN network or SSH tunnel).
//!
//! Hosts, groups and tags each carry a list; a host gets the merged result
//! (see `Store::resolve_host`). A link never holds an address of its own:
//! it always points at the host, so a browser tab opened from it can only
//! reach that host. Logins are not part of a link; they stay in the vault's
//! identities.

use std::collections::HashSet;

use labterm_core::model::{Group, Host, Tag, WebLink};
use labterm_core::store::Store;
use labterm_proto::entities::{WEB_LINK_HTTP, WEB_LINK_HTTPS};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};

/// Most links one host, group or tag may carry: menus list them all.
pub const MAX_LINKS: usize = 32;
/// Longest label kept.
const MAX_LABEL: usize = 64;
/// Longest path kept.
const MAX_PATH: usize = 1024;

/// Ports "Find web UIs" tries: the scheme they usually speak (only a hint,
/// `webproxy::find` checks what answers) and the product that usually runs
/// there, as the suggested label.
pub const COMMON_PORTS: &[(u16, &str, &str)] = &[
    (443, WEB_LINK_HTTPS, ""),
    (80, WEB_LINK_HTTP, ""),
    (8006, WEB_LINK_HTTPS, "Proxmox VE"),
    (8007, WEB_LINK_HTTPS, "Proxmox Backup Server"),
    (8443, WEB_LINK_HTTPS, ""),
    (9443, WEB_LINK_HTTPS, "Portainer"),
    (8080, WEB_LINK_HTTP, ""),
    (3000, WEB_LINK_HTTP, "Grafana"),
    (9090, WEB_LINK_HTTPS, "Cockpit"),
    (8000, WEB_LINK_HTTP, ""),
    (5000, WEB_LINK_HTTP, ""),
    (5001, WEB_LINK_HTTPS, "Synology DSM"),
    (9000, WEB_LINK_HTTP, ""),
    (10000, WEB_LINK_HTTPS, "Webmin"),
];

/// Who a list of links belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Owner {
    Host(Uuid),
    Group(Uuid),
    Tag(Uuid),
}

/// A link as a host's menu shows it, with the address to open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebLinkView {
    /// Label, or `scheme port` when it has none.
    pub label: String,
    pub scheme: String,
    pub port: u16,
    pub path: String,
    pub via_ssh: bool,
    /// What the browser tab loads (`https://pve1.example.com:8006/`).
    pub url: String,
}

/// Check and tidy a list before it is stored: known schemes, a real port,
/// a path that starts with `/`, no two links on the same scheme and port
/// (the later one wins, as when merging), at most [`MAX_LINKS`].
pub fn normalize(links: Vec<WebLink>) -> Result<Vec<WebLink>> {
    let mut out: Vec<WebLink> = Vec::with_capacity(links.len());
    for mut l in links {
        l.scheme = l.scheme.trim().to_ascii_lowercase();
        if l.scheme != WEB_LINK_HTTPS && l.scheme != WEB_LINK_HTTP {
            return Err(ClientError::invalid(format!(
                "web link: unsupported scheme \"{}\" (use https or http)",
                l.scheme
            )));
        }
        if l.port == 0 {
            return Err(ClientError::invalid("web link: port must be 1-65535"));
        }
        l.label = l.label.trim().chars().take(MAX_LABEL).collect();
        let path = l.path.trim();
        l.path = if path.is_empty() || path == "/" {
            String::new()
        } else if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        if l.path.len() > MAX_PATH {
            return Err(ClientError::invalid("web link: path is too long"));
        }
        // The path is pasted into a URL after the host: anything that could
        // move the browser elsewhere (`//evil`, `\\`, controls) is refused.
        if l.path.starts_with("//")
            || l.path.contains('\\')
            || l.path.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ClientError::invalid("web link: invalid path"));
        }
        if l.hidden {
            // A hidden link only names what it hides.
            l.label.clear();
            l.path.clear();
            l.via_ssh = false;
            l.cert_pins.clear();
        }
        l.cert_pins = crate::webcert::normalize(std::mem::take(&mut l.cert_pins))?;
        out.retain(|e| !(e.scheme == l.scheme && e.port == l.port));
        out.push(l);
    }
    if out.len() > MAX_LINKS {
        return Err(ClientError::invalid(format!(
            "at most {MAX_LINKS} web links"
        )));
    }
    Ok(out)
}

/// The host part of a URL for `address`: IPv6 literals in brackets.
pub(crate) fn url_host(address: &str) -> String {
    let a = address.trim().trim_start_matches('[').trim_end_matches(']');
    if a.contains(':') {
        format!("[{a}]")
    } else {
        a.to_owned()
    }
}

/// What a host's browser tab may load: the host's own name on the link
/// ports the tab was opened with. Anything else (another site, a link out
/// to docs) goes to the system browser instead.
#[derive(Debug, Clone)]
pub struct Scope {
    host: String,
    ports: HashSet<(String, u16)>,
}

impl Scope {
    pub fn new(address: &str) -> Self {
        Self {
            host: bare_host(address),
            ports: HashSet::new(),
        }
    }

    pub fn allow(&mut self, scheme: &str, port: u16) {
        self.ports.insert((scheme.to_owned(), port));
    }

    pub fn allows(&self, url: &url::Url) -> bool {
        if url.scheme() == "about" {
            return true;
        }
        let Some(h) = url.host_str() else {
            return false;
        };
        let Some(port) = url.port_or_known_default() else {
            return false;
        };
        bare_host(h) == self.host && self.ports.contains(&(url.scheme().to_owned(), port))
    }

    /// [`Scope::allows`] for a URL as text; unparsable is out of scope.
    pub fn allows_str(&self, url: &str) -> bool {
        url::Url::parse(url).is_ok_and(|u| self.allows(&u))
    }
}

fn bare_host(h: &str) -> String {
    h.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// The address the browser tab opens for `link` on a host at `address`.
/// Through SSH the tab still shows the host's name: the proxy sends it to
/// the tunnel, and certificates are checked against that name.
pub fn url(address: &str, link: &WebLink) -> String {
    let default_port = match link.scheme.as_str() {
        WEB_LINK_HTTPS => 443,
        _ => 80,
    };
    let port = if link.port == default_port {
        String::new()
    } else {
        format!(":{}", link.port)
    };
    let path = if link.path.is_empty() {
        "/"
    } else {
        &link.path
    };
    format!("{}://{}{port}{path}", link.scheme, url_host(address))
}

fn view(address: &str, l: &WebLink) -> WebLinkView {
    WebLinkView {
        label: if l.label.is_empty() {
            format!("{} {}", l.scheme, l.port)
        } else {
            l.label.clone()
        },
        scheme: l.scheme.clone(),
        port: l.port,
        path: if l.path.is_empty() {
            "/".into()
        } else {
            l.path.clone()
        },
        via_ssh: l.via_ssh,
        url: url(address, l),
    }
}

/// The links a host's menu offers: its own merged with its tags' and
/// groups'.
pub fn effective(store: &Store, host_id: Uuid) -> Result<Vec<WebLinkView>> {
    let r = store.resolve_host(host_id)?;
    Ok(views(&r.host.data.address, &r.web_links))
}

/// Menu entries for a host at `address` with these (merged) links.
pub fn views(address: &str, links: &[WebLink]) -> Vec<WebLinkView> {
    links.iter().map(|l| view(address, l)).collect()
}

/// The links stored on a host, group or tag itself, for its editor.
pub fn own(store: &Store, owner: Owner) -> Result<Vec<WebLink>> {
    Ok(match owner {
        Owner::Host(id) => store.require::<Host>(id)?.data.web_links,
        Owner::Group(id) => store.require::<Group>(id)?.data.web_links,
        Owner::Tag(id) => store.require::<Tag>(id)?.data.web_links,
    })
}

/// Replace the links stored on a host, group or tag.
pub fn set(store: &Store, owner: Owner, links: Vec<WebLink>) -> Result<Vec<WebLink>> {
    let links = normalize(links)?;
    match owner {
        Owner::Host(id) => {
            let mut d = store.require::<Host>(id)?.data;
            d.web_links = links.clone();
            store.update(id, &d)?;
        }
        Owner::Group(id) => {
            let mut d = store.require::<Group>(id)?.data;
            d.web_links = links.clone();
            store.update(id, &d)?;
        }
        Owner::Tag(id) => {
            let mut d = store.require::<Tag>(id)?.data;
            d.web_links = links.clone();
            store.update(id, &d)?;
        }
    }
    Ok(links)
}

/// The pins the tab of `host_id` trusts on `port`: its merged HTTPS link's.
pub fn pins(store: &Store, host_id: Uuid, port: u16) -> Result<Vec<String>> {
    let r = store.resolve_host(host_id)?;
    Ok(r.web_links
        .into_iter()
        .find(|l| l.scheme == WEB_LINK_HTTPS && l.port == port)
        .map(|l| l.cert_pins)
        .unwrap_or_default())
}

/// Trust `pin` on the host's HTTPS link at `port`. A link the host only
/// inherits is copied onto the host with the pin, so the group's or tag's
/// link (and its other hosts) stay as they are.
pub fn add_pin(store: &Store, host_id: Uuid, port: u16, pin: &str) -> Result<()> {
    let pin = crate::webcert::normalize(vec![pin.to_owned()])?.remove(0);
    let mut own = own(store, Owner::Host(host_id))?;
    match own
        .iter_mut()
        .find(|l| l.scheme == WEB_LINK_HTTPS && l.port == port && !l.hidden)
    {
        Some(l) => l.cert_pins.push(pin),
        None => {
            let r = store.resolve_host(host_id)?;
            let mut l = r
                .web_links
                .into_iter()
                .find(|l| l.scheme == WEB_LINK_HTTPS && l.port == port)
                .ok_or_else(|| ClientError::invalid("this host has no such web link"))?;
            l.cert_pins.push(pin);
            own.push(l);
        }
    }
    set(store, Owner::Host(host_id), own)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_crypto::keys::SymmetricKey;

    fn link(scheme: &str, port: u16) -> WebLink {
        WebLink {
            scheme: scheme.into(),
            port,
            ..Default::default()
        }
    }

    #[test]
    fn normalize_tidies_and_refuses() {
        let got = normalize(vec![
            WebLink {
                label: "  PVE ".into(),
                path: "ui".into(),
                ..link(" HTTPS ", 8006)
            },
            WebLink {
                label: "Proxmox".into(),
                ..link("https", 8006)
            },
            WebLink {
                path: "/".into(),
                ..link("http", 80)
            },
        ])
        .unwrap();
        // The later Proxmox link replaced the first one on https 8006.
        assert_eq!(got.len(), 2);
        assert_eq!(
            (got[0].label.as_str(), got[0].path.as_str()),
            ("Proxmox", "")
        );
        assert_eq!((got[1].scheme.as_str(), got[1].path.as_str()), ("http", ""));
        let one = normalize(vec![WebLink {
            label: "  PVE ".into(),
            path: "ui".into(),
            ..link(" HTTPS ", 8006)
        }])
        .unwrap();
        assert_eq!(
            (
                one[0].scheme.as_str(),
                one[0].label.as_str(),
                one[0].path.as_str()
            ),
            ("https", "PVE", "/ui")
        );

        assert!(normalize(vec![link("ftp", 21)]).is_err());
        assert!(normalize(vec![link("https", 0)]).is_err());
        for bad in ["//evil.example.com", "/a b", "/a\\b", "/a\nb"] {
            let l = WebLink {
                path: bad.into(),
                ..link("https", 443)
            };
            assert!(normalize(vec![l]).is_err(), "{bad}");
        }
        let many: Vec<WebLink> = (1..=40).map(|p| link("http", p)).collect();
        assert!(normalize(many).is_err());
    }

    #[test]
    fn scope() {
        let mut s = Scope::new("PVE1.example.com");
        s.allow("https", 8006);
        s.allow("http", 80);
        assert!(s.allows_str("https://pve1.example.com:8006/#v1"));
        assert!(s.allows_str("https://pve1.example.com.:8006/"));
        assert!(s.allows_str("http://pve1.example.com/x"));
        assert!(s.allows_str("about:blank"));
        assert!(!s.allows_str("https://pve1.example.com/"));
        assert!(!s.allows_str("https://evil.example.com:8006/"));
        assert!(!s.allows_str("http://pve1.example.com:8006/"));
        assert!(!s.allows_str("javascript:alert(1)"));
        assert!(!s.allows_str("not a url"));
        let mut v6 = Scope::new("2001:db8::1");
        v6.allow("https", 443);
        assert!(v6.allows_str("https://[2001:db8::1]/"));
    }

    #[test]
    fn urls() {
        let mut l = link("https", 8006);
        assert_eq!(
            url("pve1.example.com", &l),
            "https://pve1.example.com:8006/"
        );
        l.path = "/#v1".into();
        assert_eq!(url("192.0.2.10", &l), "https://192.0.2.10:8006/#v1");
        assert_eq!(
            url("2001:db8::1", &link("http", 80)),
            "http://[2001:db8::1]/"
        );
        assert_eq!(
            url("[2001:db8::1]", &link("https", 443)),
            "https://[2001:db8::1]/"
        );
    }

    #[test]
    fn set_and_effective() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let v = s.local_vault().unwrap().id;
        let g = s
            .insert(
                v,
                &Group {
                    label: "Lab".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let h = s
            .insert(
                v,
                &Host {
                    label: "pve1".into(),
                    address: "pve1.example.com".into(),
                    group_id: Some(g),
                    ..Default::default()
                },
            )
            .unwrap();
        set(
            &s,
            Owner::Group(g),
            vec![WebLink {
                label: "Proxmox".into(),
                ..link("https", 8006)
            }],
        )
        .unwrap();
        set(&s, Owner::Host(h), vec![link("http", 3000)]).unwrap();
        assert_eq!(own(&s, Owner::Host(h)).unwrap().len(), 1);
        let got = effective(&s, h).unwrap();
        let urls: Vec<&str> = got.iter().map(|l| l.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://pve1.example.com:8006/",
                "http://pve1.example.com:3000/"
            ]
        );
        assert_eq!(got[1].label, "http 3000");

        // Pinning an inherited link copies it onto the host; the group's
        // link stays unpinned.
        let pin = format!("sha256/{}", "A".repeat(43) + "=");
        add_pin(&s, h, 8006, &pin).unwrap();
        assert_eq!(pins(&s, h, 8006).unwrap(), vec![pin.clone()]);
        assert!(own(&s, Owner::Group(g)).unwrap()[0].cert_pins.is_empty());
        let mine = own(&s, Owner::Host(h)).unwrap();
        assert_eq!(mine.len(), 2);
        assert_eq!(mine[1].label, "Proxmox");
        add_pin(&s, h, 8006, &pin).unwrap();
        assert_eq!(pins(&s, h, 8006).unwrap().len(), 1);
        assert!(add_pin(&s, h, 3000, &pin).is_err());
    }
}
