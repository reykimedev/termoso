//! The caller's team access rules (`GET /acl/me`), cached in the encrypted
//! store metadata so they hold offline, and applied to hosts and groups of
//! team vaults: `none` hides an item, `connect` lets the member connect
//! without opening the item's settings or credentials, `read` shows
//! everything but the server refuses changes, `edit` is full access.
//!
//! This is order inside a vault, not secrecy: every member holds the vault
//! key and a modified client can read everything. The server resolves who a
//! rule applies to (member > IdP group > role, owners and admins never
//! restricted); clients apply group → host inheritance: a host rule beats
//! the nearest group rule, and an item without a rule keeps vault access.
//!
//! Keys and credentials (identities) take their access from two places: a
//! rule of their own, and the hosts and groups that use them (a key that a
//! connect-only host uses is connect-only too). The strictest wins; see
//! [`ItemRules`]. Snippets take their own rule or their package's
//! ([`SnippetRules`]).

use std::collections::HashMap;

use labterm_proto::team::MyAclRule;
use uuid::Uuid;

use crate::api::ApiClient;
use crate::error::{CoreError, Result};
use crate::model::{
    Entity, Group, Host, Identity, S3Config, Snippet, SnippetPackage, SshConfig, SshKey,
    TelnetConfig, WebDavConfig,
};
use crate::store::{LocalVaultKind, Store};

const META: &str = "acl_me";

/// What a rule allows, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    /// Hidden.
    None,
    /// Connect, but not open the settings or credentials.
    Connect,
    /// See everything, change nothing.
    Read,
    /// Full access.
    Edit,
}

impl Access {
    fn parse(mode: &str) -> Self {
        match mode {
            "edit" => Access::Edit,
            "read" => Access::Read,
            "connect" => Access::Connect,
            // Unknown modes from a newer server: the strictest reading.
            _ => Access::None,
        }
    }

    /// The `none` / `connect` / `read` / `edit` name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Access::None => "none",
            Access::Connect => "connect",
            Access::Read => "read",
            Access::Edit => "edit",
        }
    }
}

/// Every cached rule.
pub fn cached(store: &Store) -> Result<Vec<MyAclRule>> {
    Ok(match store.secret_meta(META)? {
        Some(json) => serde_json::from_str(&json).unwrap_or_default(),
        None => Vec::new(),
    })
}

/// Replace the cache.
pub fn remember(store: &Store, rules: &[MyAclRule]) -> Result<()> {
    store.set_secret_meta(META, &serde_json::to_string(rules)?)
}

/// Pull `GET /acl/me` and refresh the cache. On an error the previous copy
/// stays in place.
pub async fn refresh(api: &ApiClient, store: &Store) -> Result<()> {
    let r = api.acl_me().await?;
    remember(store, &r.rules)
}

/// Drop the cache (sign-out).
pub fn clear(store: &Store) -> Result<()> {
    store.delete_meta(META)
}

/// The rules of one team vault, by entity id; empty for other vaults.
pub struct VaultRules {
    team: bool,
    modes: HashMap<Uuid, Access>,
    parents: HashMap<Uuid, Option<Uuid>>,
}

impl VaultRules {
    /// Load the rules and the group tree of `vault_id`.
    pub fn load(store: &Store, vault_id: Uuid) -> Result<Self> {
        let team = store
            .vault(vault_id)
            .is_ok_and(|v| v.kind == LocalVaultKind::Team);
        if !team {
            return Ok(Self::open());
        }
        let modes: HashMap<Uuid, Access> = cached(store)?
            .into_iter()
            .filter(|r| r.vault_id == vault_id)
            .map(|r| (r.entity_id, Access::parse(&r.mode)))
            .collect();
        let parents = if modes.is_empty() {
            HashMap::new()
        } else {
            store
                .list::<Group>(Some(vault_id))?
                .into_iter()
                .map(|g| (g.id, g.data.parent_id))
                .collect()
        };
        Ok(Self {
            team,
            modes,
            parents,
        })
    }

    /// No rules at all (personal and local vaults).
    pub fn open() -> Self {
        Self {
            team: false,
            modes: HashMap::new(),
            parents: HashMap::new(),
        }
    }

    /// The nearest rule from `group_id` up to the root.
    pub fn group(&self, group_id: Option<Uuid>) -> Option<Access> {
        let mut cursor = group_id;
        let mut hops = 0;
        while let Some(gid) = cursor {
            if let Some(m) = self.modes.get(&gid) {
                return Some(*m);
            }
            hops += 1;
            if hops > 64 {
                break;
            }
            cursor = self.parents.get(&gid).copied().flatten();
        }
        None
    }

    /// A host's access: its own rule, else the nearest group rule; `None`
    /// when no rule applies (the vault role decides).
    pub fn host(&self, host: &Entity<Host>) -> Option<Access> {
        if !self.team {
            return None;
        }
        self.modes
            .get(&host.id)
            .copied()
            .or_else(|| self.group(host.data.group_id))
    }

    /// The host shows in lists.
    pub fn host_visible(&self, host: &Entity<Host>) -> bool {
        self.host(host) != Some(Access::None)
    }

    /// The host's settings and credentials may be opened.
    pub fn host_settings_open(&self, host: &Entity<Host>) -> bool {
        !matches!(self.host(host), Some(Access::None | Access::Connect))
    }

    /// The group's settings (and the credentials it hands down) may be opened.
    pub fn group_settings_open(&self, group_id: Uuid) -> bool {
        !self.team
            || !matches!(
                self.group(Some(group_id)),
                Some(Access::None | Access::Connect)
            )
    }
}

/// Refuse to open a host's settings when the member's access is connect
/// only or hidden.
pub fn check_host_settings(store: &Store, host: &Entity<Host>) -> Result<()> {
    let rules = VaultRules::load(store, host.vault_id)?;
    if rules.host_settings_open(host) {
        return Ok(());
    }
    Err(CoreError::Invalid(
        "your access to this host lets you connect, not open its settings".into(),
    ))
}

/// Refuse to open a group's settings when the member's access is connect
/// only or hidden.
pub fn check_group_settings(store: &Store, group: &Entity<Group>) -> Result<()> {
    let rules = VaultRules::load(store, group.vault_id)?;
    if rules.group_settings_open(group.id) {
        return Ok(());
    }
    Err(CoreError::Invalid(
        "your access to this group lets you connect to its hosts, not open its settings".into(),
    ))
}

/// Refuse to connect to a host the member's access hides.
pub fn check_connect(store: &Store, host: &Entity<Host>) -> Result<()> {
    let rules = VaultRules::load(store, host.vault_id)?;
    if rules.host_visible(host) {
        return Ok(());
    }
    Err(CoreError::Invalid(
        "your team's access rules hide this host from you".into(),
    ))
}

/// Effective access to the keys and credentials of one team vault: the
/// stricter of an item's own rule and the strictest rule among the hosts and
/// groups that use it. Using an item never widens access, so a member can't
/// open a connect-only key by pointing a new host at it. An item stays
/// visible (as connect-only) while any host that uses it is visible. Items
/// in personal or local vaults are never limited.
pub struct ItemRules {
    /// Only items below full access are listed.
    access: HashMap<Uuid, Access>,
    /// Own rules, for refusing a connection through a hidden item.
    own: HashMap<Uuid, Access>,
}

/// How an item is used: the strictest rule among its users, and whether
/// any user shows.
#[derive(Clone, Copy)]
struct Uses {
    strictest: Access,
    any_visible: bool,
}

impl Uses {
    const OPEN: Uses = Uses {
        strictest: Access::Edit,
        any_visible: true,
    };

    fn add(&mut self, a: Access) {
        self.strictest = self.strictest.min(a);
        self.any_visible |= a != Access::None;
    }

    fn access(self) -> Access {
        match self.strictest {
            Access::None if self.any_visible => Access::Connect,
            a => a,
        }
    }
}

/// Record that `id` is used under access `a`.
fn note(map: &mut HashMap<Uuid, Uses>, id: Option<Uuid>, a: Access) {
    if let Some(id) = id {
        map.entry(id)
            .or_insert(Uses {
                strictest: Access::Edit,
                any_visible: false,
            })
            .add(a);
    }
}

impl ItemRules {
    /// Load the rules of `vault_id` and walk who uses each item.
    pub fn load(store: &Store, vault_id: Uuid) -> Result<Self> {
        let rules = VaultRules::load(store, vault_id)?;
        if !rules.team || rules.modes.is_empty() {
            return Ok(Self::open());
        }
        let v = Some(vault_id);
        let own: HashMap<Uuid, Access> = cached(store)?
            .into_iter()
            .filter(|r| {
                r.vault_id == vault_id && matches!(r.entity_kind.as_str(), "ssh_key" | "identity")
            })
            .map(|r| (r.entity_id, Access::parse(&r.mode)))
            .collect();

        // Config id → how its owners are ruled. Tags carry no rules.
        let mut configs: HashMap<Uuid, Uses> = HashMap::new();
        for h in store.list::<Host>(v)? {
            let a = rules.host(&h).unwrap_or(Access::Edit);
            for id in [
                h.data.ssh_config_id,
                h.data.telnet_config_id,
                h.data.webdav_config_id,
                h.data.s3_config_id,
            ] {
                note(&mut configs, id, a);
            }
        }
        for g in store.list::<Group>(v)? {
            let a = rules.group(Some(g.id)).unwrap_or(Access::Edit);
            note(&mut configs, g.data.ssh_config_id, a);
            note(&mut configs, g.data.telnet_config_id, a);
        }
        let config = |id: Uuid| configs.get(&id).copied().unwrap_or(Uses::OPEN).access();

        // Identity / key id → how its users are ruled.
        let mut used: HashMap<Uuid, Uses> = HashMap::new();
        for c in store.list::<SshConfig>(v)? {
            note(&mut used, c.data.identity_id, config(c.id));
            note(&mut used, c.data.oidc_key_id, config(c.id));
        }
        for c in store.list::<TelnetConfig>(v)? {
            note(&mut used, c.data.identity_id, config(c.id));
        }
        for c in store.list::<WebDavConfig>(v)? {
            note(&mut used, c.data.identity_id, config(c.id));
        }
        for c in store.list::<S3Config>(v)? {
            note(&mut used, c.data.identity_id, config(c.id));
        }

        let effective = |id: Uuid, used: &HashMap<Uuid, Uses>| {
            let from_users = used.get(&id).copied().unwrap_or(Uses::OPEN).access();
            own.get(&id)
                .copied()
                .unwrap_or(Access::Edit)
                .min(from_users)
        };
        let mut access = HashMap::new();
        for i in store.list::<Identity>(v)? {
            let a = effective(i.id, &used);
            // A key is as limited as the credentials that hold it.
            note(&mut used, i.data.ssh_key_id, a);
            if a < Access::Edit {
                access.insert(i.id, a);
            }
        }
        for k in store.list::<SshKey>(v)? {
            let a = effective(k.id, &used);
            if a < Access::Edit {
                access.insert(k.id, a);
            }
        }
        Ok(Self { access, own })
    }

    /// No restrictions (personal and local vaults, no rules).
    pub fn open() -> Self {
        Self {
            access: HashMap::new(),
            own: HashMap::new(),
        }
    }

    /// The item's effective access; `None` = vault access.
    pub fn access(&self, id: Uuid) -> Option<Access> {
        self.access.get(&id).copied()
    }

    /// The item shows on the Keys and Credentials pages and in pickers.
    pub fn visible(&self, id: Uuid) -> bool {
        self.access(id) != Some(Access::None)
    }

    /// The item's secrets may be read: private key export, copy to another
    /// vault, backups.
    pub fn readable(&self, id: Uuid) -> bool {
        !matches!(self.access(id), Some(Access::None | Access::Connect))
    }

    /// The item may be changed or deleted.
    pub fn editable(&self, id: Uuid) -> bool {
        self.access(id).is_none()
    }

    /// The item's own rule hides it, so nothing may connect with it.
    pub fn hidden_by_own_rule(&self, id: Uuid) -> bool {
        self.own.get(&id) == Some(&Access::None)
    }
}

/// What a refused keychain operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemUse {
    /// Read its secrets (export, copy to another vault).
    Read,
    /// Change or delete it.
    Edit,
}

/// Refuse `need` on the key or credential `id` of `vault_id` when the
/// member's access doesn't allow it.
pub fn check_item(store: &Store, vault_id: Uuid, id: Uuid, need: ItemUse) -> Result<()> {
    let rules = ItemRules::load(store, vault_id)?;
    let ok = match need {
        ItemUse::Read => rules.readable(id),
        ItemUse::Edit => rules.editable(id),
    };
    if ok {
        return Ok(());
    }
    Err(CoreError::Invalid(match (rules.access(id), need) {
        (Some(Access::None), _) => "your team's access rules hide this item from you".into(),
        (_, ItemUse::Read) => {
            "your access to this item lets you connect with it, not read or export it".into()
        }
        (_, ItemUse::Edit) => "your access to this item doesn't let you change it".into(),
    }))
}

/// Refuse a connection whose team credentials a rule of their own hides.
pub fn check_credentials(store: &Store, r: &crate::model::ResolvedHost) -> Result<()> {
    let ids = [
        r.identity.as_ref().map(|e| (e.vault_id, e.id)),
        r.key.as_ref().map(|e| (e.vault_id, e.id)),
        r.webdav_identity.as_ref().map(|e| (e.vault_id, e.id)),
        r.s3_identity.as_ref().map(|e| (e.vault_id, e.id)),
    ];
    let mut loaded: HashMap<Uuid, ItemRules> = HashMap::new();
    for (vault_id, id) in ids.into_iter().flatten() {
        if let std::collections::hash_map::Entry::Vacant(e) = loaded.entry(vault_id) {
            e.insert(ItemRules::load(store, vault_id)?);
        }
        if loaded[&vault_id].hidden_by_own_rule(id) {
            return Err(CoreError::Invalid(
                "your team's access rules hide the credentials this host uses".into(),
            ));
        }
    }
    Ok(())
}

/// Rules on the snippets and snippet packages of one team vault: a
/// snippet's own rule, else the nearest package rule up the tree. `none`
/// hides, `connect` runs without opening or changing it, `read` opens
/// without changing it.
pub struct SnippetRules {
    modes: HashMap<Uuid, Access>,
    parents: HashMap<Uuid, Option<Uuid>>,
}

impl SnippetRules {
    /// Load the rules and the package tree of `vault_id`.
    pub fn load(store: &Store, vault_id: Uuid) -> Result<Self> {
        let team = store
            .vault(vault_id)
            .is_ok_and(|v| v.kind == LocalVaultKind::Team);
        if !team {
            return Ok(Self::open());
        }
        let modes: HashMap<Uuid, Access> = cached(store)?
            .into_iter()
            .filter(|r| {
                r.vault_id == vault_id
                    && matches!(r.entity_kind.as_str(), "snippet" | "snippet_package")
            })
            .map(|r| (r.entity_id, Access::parse(&r.mode)))
            .collect();
        let parents = if modes.is_empty() {
            HashMap::new()
        } else {
            store
                .list::<SnippetPackage>(Some(vault_id))?
                .into_iter()
                .map(|p| (p.id, p.data.parent_id))
                .collect()
        };
        Ok(Self { modes, parents })
    }

    /// No rules (personal and local vaults).
    pub fn open() -> Self {
        Self {
            modes: HashMap::new(),
            parents: HashMap::new(),
        }
    }

    /// The nearest rule from `package_id` up to the root.
    pub fn package(&self, package_id: Option<Uuid>) -> Option<Access> {
        let mut cursor = package_id;
        for _ in 0..64 {
            let id = cursor?;
            if let Some(m) = self.modes.get(&id) {
                return Some(*m);
            }
            cursor = self.parents.get(&id).copied().flatten();
        }
        None
    }

    /// A snippet's access: its own rule, else the nearest package rule.
    pub fn snippet(&self, s: &Entity<Snippet>) -> Option<Access> {
        self.modes
            .get(&s.id)
            .copied()
            .or_else(|| self.package(s.data.package_id))
    }
}

/// Refuse `need` on a snippet: `Read` opens its script in the editor,
/// `Edit` changes, moves or deletes it.
pub fn check_snippet(store: &Store, s: &Entity<Snippet>, need: ItemUse) -> Result<()> {
    let a = SnippetRules::load(store, s.vault_id)?.snippet(s);
    check_access(a, need)
}

/// Refuse `need` on a snippet package: `Read` copies it with its
/// snippets, `Edit` changes it or what's inside.
pub fn check_package(store: &Store, p: &Entity<SnippetPackage>, need: ItemUse) -> Result<()> {
    let a = SnippetRules::load(store, p.vault_id)?.package(Some(p.id));
    check_access(a, need)
}

fn check_access(a: Option<Access>, need: ItemUse) -> Result<()> {
    let ok = matches!(
        (a, need),
        (None | Some(Access::Edit), _) | (Some(Access::Read), ItemUse::Read)
    );
    if ok {
        return Ok(());
    }
    Err(CoreError::Invalid(match (a, need) {
        (Some(Access::None), _) => "your team's access rules hide this item from you".into(),
        (_, ItemUse::Read) => "your access to this item lets you use it, not open it".into(),
        (_, ItemUse::Edit) => "your access to this item doesn't let you change it".into(),
    }))
}

#[cfg(test)]
mod tests {
    use labterm_crypto::keys::SymmetricKey;
    use labterm_proto::vault::VaultRole;

    use super::*;
    use crate::model::{Identity, SshConfig, SshKey};

    fn rule(vault: Uuid, entity: Uuid, kind: &str, mode: &str) -> MyAclRule {
        MyAclRule {
            vault_id: vault,
            entity_id: entity,
            entity_kind: kind.into(),
            mode: mode.into(),
        }
    }

    fn setup(kind: LocalVaultKind) -> (Store, Uuid, Uuid, Uuid, Uuid) {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let v = Uuid::new_v4();
        let team = (kind == LocalVaultKind::Team).then(Uuid::new_v4);
        s.upsert_vault(
            v,
            kind,
            "V",
            team,
            VaultRole::Editor,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        let root = s
            .insert(
                v,
                &Group {
                    label: "root".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let leaf = s
            .insert(
                v,
                &Group {
                    label: "leaf".into(),
                    parent_id: Some(root),
                    ..Default::default()
                },
            )
            .unwrap();
        let host = s
            .insert(
                v,
                &Host {
                    label: "db".into(),
                    address: "db.example.com".into(),
                    group_id: Some(leaf),
                    ..Default::default()
                },
            )
            .unwrap();
        (s, v, root, leaf, host)
    }

    #[test]
    fn group_rules_inherit_and_host_rules_win() {
        let (s, v, root, leaf, host) = setup(LocalVaultKind::Team);
        let h = s.require::<Host>(host).unwrap();
        assert_eq!(VaultRules::load(&s, v).unwrap().host(&h), None);

        remember(&s, &[rule(v, root, "group", "none")]).unwrap();
        let r = VaultRules::load(&s, v).unwrap();
        assert_eq!(r.host(&h), Some(Access::None));
        assert!(!r.host_visible(&h));
        assert!(check_connect(&s, &h).is_err());

        remember(
            &s,
            &[
                rule(v, root, "group", "none"),
                rule(v, leaf, "group", "connect"),
            ],
        )
        .unwrap();
        let r = VaultRules::load(&s, v).unwrap();
        assert_eq!(r.host(&h), Some(Access::Connect));
        assert!(r.host_visible(&h) && !r.host_settings_open(&h));
        assert!(check_host_settings(&s, &h).is_err());
        assert!(check_connect(&s, &h).is_ok());
        let g = s.require::<Group>(leaf).unwrap();
        assert!(check_group_settings(&s, &g).is_err());

        remember(
            &s,
            &[
                rule(v, root, "group", "none"),
                rule(v, host, "host", "read"),
            ],
        )
        .unwrap();
        let r = VaultRules::load(&s, v).unwrap();
        assert_eq!(r.host(&h), Some(Access::Read));
        assert!(r.host_settings_open(&h));
    }

    #[test]
    fn rules_never_touch_personal_vaults() {
        let (s, v, root, _, host) = setup(LocalVaultKind::Personal);
        remember(&s, &[rule(v, root, "group", "none")]).unwrap();
        let h = s.require::<Host>(host).unwrap();
        assert!(VaultRules::load(&s, v).unwrap().host_visible(&h));
        assert!(check_host_settings(&s, &h).is_ok());
    }

    #[test]
    fn keys_and_credentials_take_the_stricter_of_own_and_host_rules() {
        let (s, v, _root, _leaf, db) = setup(LocalVaultKind::Team);
        let key = |label: &str| {
            s.insert(
                v,
                &SshKey {
                    label: label.into(),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let ident = |label: &str, key: Uuid| {
            s.insert(
                v,
                &Identity {
                    label: label.into(),
                    username: "admin".into(),
                    ssh_key_id: Some(key),
                    is_visible: true,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let config = |identity: Uuid| {
            s.insert(
                v,
                &SshConfig {
                    identity_id: Some(identity),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let db_key = key("db");
        let db_login = ident("db", db_key);
        let shared_key = key("shared");
        let shared_login = ident("shared", shared_key);
        let spare_key = key("spare");
        let spare_login = ident("spare", spare_key);

        // db uses its own login, web the shared one; db's group is hidden, db
        // itself connect-only.
        let mut h = s.require::<Host>(db).unwrap();
        h.data.ssh_config_id = Some(config(db_login));
        s.update(db, &h.data).unwrap();
        let web = s
            .insert(
                v,
                &Host {
                    label: "web".into(),
                    address: "web.example.com".into(),
                    ssh_config_id: Some(config(shared_login)),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut g = s.require::<Group>(_leaf).unwrap();
        g.data.ssh_config_id = Some(config(shared_login));
        s.update(_leaf, &g.data).unwrap();

        remember(
            &s,
            &[
                rule(v, _leaf, "group", "none"),
                rule(v, db, "host", "connect"),
                rule(v, spare_key, "ssh_key", "none"),
                rule(v, spare_login, "identity", "read"),
            ],
        )
        .unwrap();
        let r = ItemRules::load(&s, v).unwrap();
        // Only a connect-only host uses db's login and key.
        assert_eq!(r.access(db_login), Some(Access::Connect));
        assert_eq!(r.access(db_key), Some(Access::Connect));
        assert!(r.visible(db_key) && !r.readable(db_key));
        assert!(check_item(&s, v, db_key, ItemUse::Read).is_err());
        // A hidden group uses the shared login too: the strictest use wins,
        // but web still shows it, so it stays listed as connect-only.
        assert_eq!(r.access(shared_login), Some(Access::Connect));
        assert_eq!(r.access(shared_key), Some(Access::Connect));
        assert!(check_item(&s, v, shared_key, ItemUse::Edit).is_err());
        // Pointing a new credential at a limited key doesn't open it.
        let mine = ident("mine", db_key);
        let r = ItemRules::load(&s, v).unwrap();
        assert_eq!(r.access(mine), None);
        assert_eq!(r.access(db_key), Some(Access::Connect));
        // An item only hidden hosts use is hidden.
        let hidden_login = ident("hidden", spare_key);
        let lone = s
            .insert(
                v,
                &Host {
                    label: "lone".into(),
                    address: "lone.example.com".into(),
                    group_id: Some(_leaf),
                    ssh_config_id: Some(config(hidden_login)),
                    ..Default::default()
                },
            )
            .unwrap();
        let r = ItemRules::load(&s, v).unwrap();
        assert!(!r.visible(hidden_login));
        s.delete(lone).unwrap();
        // Own rules: read on the login, none on its key; the stricter holds.
        assert_eq!(r.access(spare_login), Some(Access::Read));
        assert!(r.readable(spare_login) && !r.editable(spare_login));
        assert_eq!(r.access(spare_key), Some(Access::None));
        assert!(!r.visible(spare_key));

        // Connecting through a credential its own rule hides is refused.
        assert!(s.resolve_host_to_connect(web, None).is_ok());
        let mut h = s.require::<Host>(web).unwrap();
        h.data.ssh_config_id = Some(config(spare_login));
        s.update(web, &h.data).unwrap();
        assert!(s.resolve_host_to_connect(web, None).is_err());

        // Personal vaults never carry rules.
        let (p, pv, ..) = setup(LocalVaultKind::Personal);
        remember(&p, &[rule(pv, spare_key, "ssh_key", "none")]).unwrap();
        assert_eq!(ItemRules::load(&p, pv).unwrap().access(spare_key), None);
    }

    #[test]
    fn unknown_modes_read_as_hidden() {
        assert_eq!(Access::parse("later"), Access::None);
    }
}
