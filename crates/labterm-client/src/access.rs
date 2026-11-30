//! Applies the member's team access rules (`labterm_core::acl`) to lists:
//! hosts the rules hide are left out, and so are groups with nothing
//! visible below them, and so are keys and credentials the rules hide.
//! Personal and local vaults are never touched.

use std::collections::{HashMap, HashSet};

use labterm_core::acl::{Access, ItemRules, VaultRules};
use labterm_core::model::{Entity, Group, Host, KnownHost, PfRule};
use labterm_core::store::Store;
use uuid::Uuid;

use crate::error::Result;

/// Rules per vault, loaded once per list.
#[derive(Default)]
pub struct Visibility {
    vaults: HashMap<Uuid, VaultRules>,
}

impl Visibility {
    fn rules(&mut self, store: &Store, vault_id: Uuid) -> Result<&VaultRules> {
        if let std::collections::hash_map::Entry::Vacant(e) = self.vaults.entry(vault_id) {
            e.insert(VaultRules::load(store, vault_id)?);
        }
        Ok(&self.vaults[&vault_id])
    }

    /// The host shows in lists.
    pub fn host(&mut self, store: &Store, host: &Entity<Host>) -> Result<bool> {
        Ok(self.rules(store, host.vault_id)?.host_visible(host))
    }

    /// Ids of the groups that show: not hidden by a rule, or holding a host
    /// that shows (a host rule can open one host in a hidden group).
    pub fn groups(
        &mut self,
        store: &Store,
        groups: &[Entity<Group>],
        visible_hosts: &[&Entity<Host>],
    ) -> Result<HashSet<Uuid>> {
        let parents: HashMap<Uuid, Option<Uuid>> =
            groups.iter().map(|g| (g.id, g.data.parent_id)).collect();
        let mut out = HashSet::new();
        for h in visible_hosts {
            let mut cursor = h.data.group_id;
            while let Some(gid) = cursor {
                if !out.insert(gid) || out.len() > groups.len() {
                    break;
                }
                cursor = parents.get(&gid).copied().flatten();
            }
        }
        for g in groups {
            if self.rules(store, g.vault_id)?.group(Some(g.id)) != Some(Access::None) {
                out.insert(g.id);
            }
        }
        Ok(out)
    }
}

impl Visibility {
    /// A port forward rule follows its host: it shows when the host shows.
    pub fn forward(&mut self, store: &Store, rule: &Entity<PfRule>) -> Result<bool> {
        match store.get::<Host>(rule.data.host_id)? {
            Some(h) => self.host(store, &h),
            None => Ok(true),
        }
    }
}

/// Refuse to create, change, copy or delete a port forward rule when the
/// member may not open its host's settings: a rule is part of the host's
/// setup. Starting a rule only needs connect access.
pub fn check_forward(store: &Store, host_id: Uuid) -> Result<()> {
    if let Some(host) = store.get::<Host>(host_id)? {
        labterm_core::acl::check_host_settings(store, &host)?;
    }
    Ok(())
}

/// Hides pinned host keys that would give away hidden hosts: an entry of a
/// team vault is left out when its address belongs only to hosts the rules
/// hide in that vault.
#[derive(Default)]
pub struct KnownHostsFilter {
    hidden: HashMap<Uuid, HashSet<String>>,
}

/// `host`, `[host]:port` or `[host]` → `host`, lowercased.
fn known_host_address(hostname: &str) -> String {
    let h = hostname.trim();
    let h = match h.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => h,
    };
    h.to_ascii_lowercase()
}

impl KnownHostsFilter {
    fn hidden(&mut self, store: &Store, vault_id: Uuid) -> Result<&HashSet<String>> {
        if let std::collections::hash_map::Entry::Vacant(e) = self.hidden.entry(vault_id) {
            let rules = VaultRules::load(store, vault_id)?;
            let mut hidden = HashSet::new();
            let mut shown = HashSet::new();
            for h in store.list::<Host>(Some(vault_id))? {
                let addr = h.data.address.trim().to_ascii_lowercase();
                if rules.host_visible(&h) {
                    shown.insert(addr);
                } else {
                    hidden.insert(addr);
                }
            }
            hidden.retain(|a| !shown.contains(a));
            e.insert(hidden);
        }
        Ok(&self.hidden[&vault_id])
    }

    pub fn visible(&mut self, store: &Store, entry: &Entity<KnownHost>) -> Result<bool> {
        let addr = known_host_address(&entry.data.hostname);
        Ok(!self.hidden(store, entry.vault_id)?.contains(&addr))
    }
}

/// Key and credential rules per vault, loaded once per list.
#[derive(Default)]
pub struct Items {
    vaults: HashMap<Uuid, ItemRules>,
}

impl Items {
    fn rules(&mut self, store: &Store, vault_id: Uuid) -> Result<&ItemRules> {
        if let std::collections::hash_map::Entry::Vacant(e) = self.vaults.entry(vault_id) {
            e.insert(ItemRules::load(store, vault_id)?);
        }
        Ok(&self.vaults[&vault_id])
    }

    /// `None` when the item is hidden, else the limit to show on its card
    /// (`connect` / `read`, `None` = vault access).
    pub fn access(
        &mut self,
        store: &Store,
        vault_id: Uuid,
        id: Uuid,
    ) -> Result<Option<Option<String>>> {
        Ok(match self.rules(store, vault_id)?.access(id) {
            Some(Access::None) => None,
            Some(a) => Some(Some(a.as_str().to_string())),
            None => Some(None),
        })
    }

    /// The item's secrets may leave the device (backups, exports).
    pub fn readable(&mut self, store: &Store, vault_id: Uuid, id: Uuid) -> Result<bool> {
        Ok(self.rules(store, vault_id)?.readable(id))
    }
}

/// Ids a backup of `vault_id` leaves out: hosts the member may not read
/// (with their settings, port forwards, snippet and tag links), groups the
/// rules hide, keys and credentials whose secrets the member may not read
/// (with their certificates), and snippets the member may only run. Empty
/// outside team vaults with rules.
pub fn backup_excluded(store: &Store, vault_id: Uuid) -> Result<HashSet<Uuid>> {
    use labterm_core::model::{HostSnippet, Identity, Snippet, SshCertificate, SshKey, TagHost};
    let hosts_rules = VaultRules::load(store, vault_id)?;
    let items = ItemRules::load(store, vault_id)?;
    let mut out = HashSet::new();
    let v = Some(vault_id);
    let hosts = store.list::<Host>(v)?;
    let mut visible = Vec::new();
    for h in &hosts {
        if hosts_rules.host_visible(h) {
            visible.push(h);
        }
        if !hosts_rules.host_settings_open(h) {
            out.insert(h.id);
            out.extend(
                [
                    h.data.ssh_config_id,
                    h.data.telnet_config_id,
                    h.data.webdav_config_id,
                    h.data.s3_config_id,
                    h.data.serial_config_id,
                ]
                .into_iter()
                .flatten(),
            );
        }
    }
    let groups = store.list::<Group>(v)?;
    let shown = Visibility::default().groups(store, &groups, &visible)?;
    for g in &groups {
        if !shown.contains(&g.id) {
            out.insert(g.id);
            out.extend(
                [g.data.ssh_config_id, g.data.telnet_config_id]
                    .into_iter()
                    .flatten(),
            );
        }
    }
    for r in store.list::<PfRule>(v)? {
        if out.contains(&r.data.host_id) {
            out.insert(r.id);
        }
    }
    // Snippets whose script the member may not open, with their host links.
    let snippet_rules = labterm_core::acl::SnippetRules::load(store, vault_id)?;
    for sn in store.list::<Snippet>(v)? {
        if matches!(
            snippet_rules.snippet(&sn),
            Some(Access::None | Access::Connect)
        ) {
            out.insert(sn.id);
        }
    }
    for l in store.list::<HostSnippet>(v)? {
        if out.contains(&l.data.host_id) || out.contains(&l.data.snippet_id) {
            out.insert(l.id);
        }
    }
    for l in store.list::<TagHost>(v)? {
        if out.contains(&l.data.host_id) {
            out.insert(l.id);
        }
    }
    for i in store.list::<Identity>(v)? {
        if !items.readable(i.id) {
            out.insert(i.id);
        }
    }
    for k in store.list::<SshKey>(v)? {
        if !items.readable(k.id) {
            out.insert(k.id);
        }
    }
    for c in store.list::<SshCertificate>(v)? {
        if c.data.ssh_key_id.is_some_and(|k| out.contains(&k)) {
            out.insert(c.id);
        }
    }
    Ok(out)
}

/// [`crate::hosts::form`] for the host editor: refused when the member may
/// only connect to the host. Internal callers keep using `hosts::form`.
pub fn host_form(store: &Store, id: Uuid) -> Result<crate::hosts::HostForm> {
    let host = store.require::<Host>(id)?;
    labterm_core::acl::check_host_settings(store, &host)?;
    crate::hosts::form(store, id)
}

/// [`crate::hosts::group_form`] for the group editor, refused like
/// [`host_form`]: a group hands its credentials down.
pub fn group_form(store: &Store, id: Uuid) -> Result<crate::hosts::GroupForm> {
    let group = store.require::<Group>(id)?;
    labterm_core::acl::check_group_settings(store, &group)?;
    crate::hosts::group_form(store, id)
}

#[cfg(test)]
mod tests {
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::store::LocalVaultKind;
    use labterm_proto::team::MyAclRule;
    use labterm_proto::vault::VaultRole;

    use super::*;

    fn rule(vault: Uuid, entity: Uuid, kind: &str, mode: &str) -> MyAclRule {
        MyAclRule {
            vault_id: vault,
            entity_id: entity,
            entity_kind: kind.into(),
            mode: mode.into(),
        }
    }

    #[test]
    fn hidden_items_leave_lists_and_connect_only_closes_editors() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let v = Uuid::new_v4();
        s.upsert_vault(
            v,
            LocalVaultKind::Team,
            "Ops",
            Some(Uuid::new_v4()),
            VaultRole::Editor,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        let group = |label: &str, parent: Option<Uuid>| {
            s.insert(
                v,
                &Group {
                    label: label.into(),
                    parent_id: parent,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let secret = group("secret", None);
        let ops = group("ops", None);
        let host = |label: &str, group: Uuid| {
            s.insert(
                v,
                &Host {
                    label: label.into(),
                    address: format!("{label}.example.com"),
                    group_id: Some(group),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let vault_db = host("vault-db", secret);
        let bastion = host("bastion", secret);
        let web = host("web", ops);

        labterm_core::acl::remember(
            &s,
            &[
                rule(v, secret, "group", "none"),
                rule(v, bastion, "host", "connect"),
                rule(v, ops, "group", "connect"),
            ],
        )
        .unwrap();

        let cards: Vec<Uuid> = crate::hosts::cards(&s, Some(v))
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert!(!cards.contains(&vault_db));
        assert!(cards.contains(&bastion) && cards.contains(&web));

        // The hidden group stays as the path to the one host a rule opens,
        // and counts only that host.
        let groups = crate::hosts::groups(&s, Some(v)).unwrap();
        let g = groups.iter().find(|g| g.id == secret).unwrap();
        assert_eq!(g.host_count, 1);

        let overview = crate::policy_view::vault_policy(&s, v).unwrap();
        assert!(overview.hosts.iter().all(|h| h.host_id != vault_db));

        assert!(host_form(&s, web).is_err());
        assert!(group_form(&s, ops).is_err());
        assert!(host_form(&s, vault_db).is_err());
        assert!(s.resolve_host_to_connect(vault_db, None).is_err());
        assert!(s.resolve_host_to_connect(web, None).is_ok());

        labterm_core::acl::remember(&s, &[]).unwrap();
        assert!(host_form(&s, web).is_ok());
        assert_eq!(crate::hosts::cards(&s, Some(v)).unwrap().len(), 3);
    }

    #[test]
    fn forwards_and_known_hosts_follow_their_host() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let v = Uuid::new_v4();
        s.upsert_vault(
            v,
            LocalVaultKind::Team,
            "Ops",
            Some(Uuid::new_v4()),
            VaultRole::Editor,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        let host = |label: &str, address: &str| {
            s.insert(
                v,
                &Host {
                    label: label.into(),
                    address: address.into(),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let db = host("db", "db.example.com");
        let web = host("web", "web.example.com");
        // Two hosts on one address: the visible one keeps its pin listed.
        host("shared-hidden", "192.0.2.10");
        host("shared-open", "192.0.2.10");
        let fwd = |host_id: Uuid| {
            s.insert(
                v,
                &PfRule {
                    label: "pg".into(),
                    host_id,
                    kind: "local".into(),
                    local_port: 5432,
                    remote_host: "localhost".into(),
                    remote_port: 5432,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let db_fwd = fwd(db);
        let web_fwd = fwd(web);
        let pin = |hostname: &str| {
            s.insert(
                v,
                &KnownHost {
                    hostname: hostname.into(),
                    key_type: "ssh-ed25519".into(),
                    public_key: "AAAA".into(),
                    fingerprint: String::new(),
                },
            )
            .unwrap()
        };
        let db_pin = pin("[db.example.com]:2222");
        let web_pin = pin("web.example.com");
        let shared_pin = pin("192.0.2.10");

        let hidden_shared = s
            .list::<Host>(Some(v))
            .unwrap()
            .into_iter()
            .find(|h| h.data.label == "shared-hidden")
            .unwrap()
            .id;
        labterm_core::acl::remember(
            &s,
            &[
                rule(v, db, "host", "none"),
                rule(v, hidden_shared, "host", "none"),
                rule(v, web, "host", "connect"),
            ],
        )
        .unwrap();

        let mut vis = Visibility::default();
        let shown = |vis: &mut Visibility, id: Uuid| {
            vis.forward(&s, &s.require::<PfRule>(id).unwrap()).unwrap()
        };
        assert!(!shown(&mut vis, db_fwd));
        assert!(shown(&mut vis, web_fwd));
        // Connect access runs a rule but does not change it.
        assert!(check_forward(&s, web).is_err());
        assert!(check_forward(&s, db).is_err());

        let mut kh = KnownHostsFilter::default();
        let mut listed = |id: Uuid| {
            kh.visible(&s, &s.require::<KnownHost>(id).unwrap())
                .unwrap()
        };
        assert!(!listed(db_pin));
        assert!(listed(web_pin));
        assert!(listed(shared_pin));

        labterm_core::acl::remember(&s, &[]).unwrap();
        assert!(check_forward(&s, web).is_ok());
        assert!(
            Visibility::default()
                .forward(&s, &s.require::<PfRule>(db_fwd).unwrap())
                .unwrap()
        );
    }
}
