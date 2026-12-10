//! Move or copy hosts and whole groups into another vault (personal ↔ team,
//! team ↔ team).
//!
//! Records are copied raw and re-encrypted under the target vault's key. They
//! get new ids: entity ids are a global key on the server, and the old ones
//! stay behind as tombstones. Everything a copied record points at goes
//! through [`Transfer::dep`], which reuses what already lives in the target
//! vault, copies it along, or unlinks it. The preview ([`plan`]) runs the same
//! code without writing, so it lists exactly what [`apply`] will do.

use std::collections::{BTreeMap, HashMap, HashSet};

use labterm_core::acl::{Access, VaultRules};
use labterm_core::model::{
    Cluster, ColorScheme, Entity, Group, Host, HostChain, HostOverlay, HostSnippet, Identity,
    KnownHost, PfRule, PortKnocking, Proxy, S3Config, SerialConfig, Snippet, SshCertificate,
    SshConfig, Tag, TelnetConfig, Transport, WebDavConfig, WebLinkItem,
};
use labterm_core::store::{EntityFilter, LocalVaultKind, Store};
use labterm_proto::entities::{OVERLAY_SCOPE_CREDENTIAL, OVERLAY_SCOPE_GROUP, OVERLAY_SCOPE_HOST};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::{hosts, keychain, snippets};

/// Copy leaves the originals; move deletes them once the copies are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferMode {
    /// Keep the originals.
    Copy,
    /// Delete the originals afterwards.
    Move,
}

/// What to move or copy, and where to.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferRequest {
    /// Hosts (each lands in `group_id`).
    #[serde(default)]
    pub host_ids: Vec<Uuid>,
    /// Groups, each with its sub-groups and hosts.
    #[serde(default)]
    pub group_ids: Vec<Uuid>,
    /// Target vault.
    pub vault_id: Uuid,
    /// Group in the target vault to put the items in; `None` = top level.
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// Copy or move.
    pub mode: TransferMode,
    /// Logins travel too: identities, keys, passwords. Off = everyone sets
    /// their own login in the target vault.
    pub with_credentials: bool,
}

/// Why a transfer cannot run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Blocker {
    /// Nothing selected, or the items are gone.
    Nothing,
    /// The items already live in the target vault.
    SameVault,
    /// The items come from more than one vault.
    MixedVaults,
    /// The target vault is locked.
    TargetLocked,
    /// You can only view the target vault (or the target group).
    TargetReadOnly,
    /// The target group is not in the target vault.
    TargetGroup,
    /// Moving needs edit rights on the source vault.
    SourceReadOnly,
    /// Your access lets you connect, not open the settings.
    ConnectOnly,
    /// A host inside the selection is hidden from you.
    Hidden,
    /// In a restricted group (its own key): it can't change vaults yet, and
    /// copying it out would leak it.
    Restricted,
    /// A cluster can't go into a restricted group yet: its token or key
    /// would stay under the vault key.
    Cluster,
    /// A web link can't go into a restricted group yet.
    WebLink,
}

/// One reason the transfer is refused.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Blocked {
    /// The item, when the reason is about one item.
    pub id: Option<Uuid>,
    /// Its label (empty for hidden items).
    pub label: String,
    /// Why.
    pub reason: Blocker,
}

/// What happens to something the moved items use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepAction {
    /// Already in the target vault: the copies point at it.
    Reuse,
    /// Copied into the target vault.
    Copy,
    /// A login left out (transfer without credentials).
    LeaveOut,
    /// Exists only in the source vault and is not copied: the link is dropped.
    Unlink,
    /// Belongs to a moved host and moves with it (port forwarding rules).
    MoveAlong,
    /// Your personal overlay now points at the moved item.
    Rewrite,
    /// Your personal overlay is removed: overlays only apply to team vaults.
    Remove,
    /// Stays in the source vault and still points at a moved host.
    Breaks,
}

/// Something the transfer touches besides the hosts and groups themselves.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Dependency {
    /// Entity kind (`identity`, `ssh_key`, `snippet`, `proxy`, `host_chain`,
    /// `port_knocking`, `transport`, `color_scheme`, `tag`, `pf_rule`,
    /// `host_overlay`).
    pub kind: String,
    /// Entity id (source side).
    pub id: Uuid,
    /// Display label.
    pub label: String,
    /// What happens to it.
    pub action: DepAction,
}

/// The preview of a transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferPlan {
    /// The vault the items come from.
    pub source_vault_id: Option<Uuid>,
    /// Target vault.
    pub target_vault_id: Uuid,
    /// Hosts that go (including those inside the groups).
    pub hosts: u32,
    /// Groups that go (including sub-groups).
    pub groups: u32,
    /// Clusters inside the groups that go.
    #[serde(default)]
    pub clusters: u32,
    /// Web links inside the groups that go.
    #[serde(default)]
    pub web_links: u32,
    /// Non-empty = the transfer is refused.
    pub blocked: Vec<Blocked>,
    /// What else is copied, reused, unlinked or rewritten.
    pub dependencies: Vec<Dependency>,
}

/// Old and new id of a transferred host or group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdPair {
    /// Id in the source vault.
    pub from: Uuid,
    /// Id in the target vault.
    pub to: Uuid,
}

/// The outcome of [`apply`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferResult {
    /// Hosts, in request order first, then the ones inside groups.
    pub hosts: Vec<IdPair>,
    /// Groups, parents before children.
    pub groups: Vec<IdPair>,
    /// What was done.
    pub plan: TransferPlan,
}

/// Preview a transfer: what goes, what comes along, what is refused.
pub fn plan(store: &Store, req: &TransferRequest) -> Result<TransferPlan> {
    let mut t = Transfer::new(store, req, true)?;
    if t.blocked.is_empty() {
        t.run()?;
    }
    Ok(t.into_plan())
}

/// Run a transfer. Refused as a whole when the preview has blockers; on an
/// error halfway, the records written so far are removed again.
pub fn apply(store: &Store, req: &TransferRequest) -> Result<TransferResult> {
    let mut t = Transfer::new(store, req, false)?;
    if let Some(b) = t.blocked.first() {
        return Err(ClientError::invalid(blocker_message(b)));
    }
    let before: HashSet<Uuid> = vault_ids(store, req.vault_id)?;
    if let Err(e) = t.run() {
        for id in vault_ids(store, req.vault_id)?.difference(&before) {
            let _ = store.delete(*id);
        }
        return Err(e);
    }
    let hosts = t
        .hosts
        .iter()
        .map(|h| IdPair {
            from: h.id,
            to: t.ids[&h.id],
        })
        .collect();
    let groups = t
        .groups
        .iter()
        .map(|g| IdPair {
            from: g.id,
            to: t.ids[&g.id],
        })
        .collect();
    Ok(TransferResult {
        hosts,
        groups,
        plan: t.into_plan(),
    })
}

/// Restrict a group: move it, its sub-groups and hosts into the restricted
/// group `collection_id` of the same vault. Like a move to another vault they
/// get new ids (the old ones become tombstones, which tells everyone else's
/// apps to drop their copy), and what they use from the vault-wide part is
/// copied in, so nothing in the restricted group points outside it. The
/// group lands at the top level of the vault.
///
/// `collection_id` `None` previews restricting into a new group.
pub fn restrict_plan(
    store: &Store,
    group_id: Uuid,
    collection_id: Option<Uuid>,
) -> Result<TransferPlan> {
    let req = restrict_request(store, group_id)?;
    // A new group holds nothing yet, so the preview copies everything in.
    let into = collection_id.unwrap_or_else(Uuid::nil);
    let mut t = Transfer::with_target(store, &req, Some(into), true)?;
    if let Some(c) = collection_id {
        t.check_restrict(c)?;
    }
    if t.blocked.is_empty() {
        t.run()?;
    }
    Ok(t.into_plan())
}

/// Run [`restrict_plan`]. Refused as a whole when it has blockers; on an
/// error halfway, the records written so far are removed again.
pub fn restrict_apply(
    store: &Store,
    group_id: Uuid,
    collection_id: Uuid,
) -> Result<TransferResult> {
    let req = restrict_request(store, group_id)?;
    let mut t = Transfer::with_target(store, &req, Some(collection_id), false)?;
    t.check_restrict(collection_id)?;
    if let Some(b) = t.blocked.first() {
        return Err(ClientError::invalid(blocker_message(b)));
    }
    let before: HashSet<Uuid> = vault_ids(store, req.vault_id)?;
    if let Err(e) = t.run() {
        for id in vault_ids(store, req.vault_id)?.difference(&before) {
            let _ = store.delete(*id);
        }
        return Err(e);
    }
    let pairs = |list: &[Uuid]| -> Vec<IdPair> {
        list.iter()
            .map(|id| IdPair {
                from: *id,
                to: t.ids[id],
            })
            .collect()
    };
    let hosts = pairs(&t.hosts.iter().map(|h| h.id).collect::<Vec<_>>());
    let groups = pairs(&t.groups.iter().map(|g| g.id).collect::<Vec<_>>());
    Ok(TransferResult {
        hosts,
        groups,
        plan: t.into_plan(),
    })
}

/// Make a restricted group from `group_id`: create it on the server with you
/// as its manager, move the group in while no sync pass runs, then sync.
/// Refused before anything changes when the preview has blockers.
pub async fn restrict_group(
    engine: &labterm_core::sync::SyncEngine,
    store: &Store,
    group_id: Uuid,
) -> Result<TransferResult> {
    let g = store
        .get::<Group>(group_id)?
        .ok_or_else(|| ClientError::invalid("this group no longer exists"))?;
    let plan = restrict_plan(store, group_id, None)?;
    if let Some(b) = plan.blocked.first() {
        return Err(ClientError::invalid(blocker_message(b)));
    }
    let collection_id = engine.create_collection(g.vault_id, &g.data.label).await?;
    let result = engine
        .paused(|| restrict_apply(store, group_id, collection_id))
        .await?;
    // The move is complete locally; a failed sync retries on the next pass.
    let _ = engine.sync_once().await;
    Ok(result)
}

fn restrict_request(store: &Store, group_id: Uuid) -> Result<TransferRequest> {
    let g = store
        .get::<Group>(group_id)?
        .ok_or_else(|| ClientError::invalid("this group no longer exists"))?;
    Ok(TransferRequest {
        host_ids: Vec::new(),
        group_ids: vec![group_id],
        vault_id: g.vault_id,
        group_id: None,
        mode: TransferMode::Move,
        with_credentials: true,
    })
}

fn vault_ids(store: &Store, vault_id: Uuid) -> Result<HashSet<Uuid>> {
    Ok(store
        .rows(&EntityFilter {
            vault_id: Some(vault_id),
            ..Default::default()
        })?
        .into_iter()
        .map(|r| r.id)
        .collect())
}

fn blocker_message(b: &Blocked) -> String {
    let what = if b.label.is_empty() {
        String::new()
    } else {
        format!("“{}”: ", b.label)
    };
    let why = match b.reason {
        Blocker::Nothing => "nothing to move",
        Blocker::SameVault => "already in this vault",
        Blocker::MixedVaults => "the items come from different vaults",
        Blocker::TargetLocked => "target vault is locked",
        Blocker::TargetReadOnly => "you can only view the target",
        Blocker::TargetGroup => "the target group is in another vault",
        Blocker::SourceReadOnly => "moving needs edit rights on the source vault",
        Blocker::ConnectOnly => "your access lets you connect, not move or copy it",
        Blocker::Hidden => "the selection holds hosts hidden from you",
        Blocker::Restricted => "items in a restricted group can't change vaults",
        Blocker::Cluster => "clusters can't go into a restricted group yet",
        Blocker::WebLink => "web links can't go into a restricted group yet",
    };
    format!("{what}{why}")
}

struct Transfer<'a> {
    store: &'a Store,
    req: &'a TransferRequest,
    /// Restrict: the items move into this restricted group of their own
    /// vault instead of into another vault.
    into: Option<Uuid>,
    dry: bool,
    src: Option<Uuid>,
    /// Groups that go, parents first.
    groups: Vec<Entity<Group>>,
    /// Hosts that go: the requested ones first, then those inside groups.
    hosts: Vec<Entity<Host>>,
    /// Clusters inside the groups that go.
    clusters: Vec<Entity<Cluster>>,
    /// Web links inside the groups that go.
    links: Vec<Entity<WebLinkItem>>,
    /// New ids of the hosts, clusters and groups, chosen up front so jump chains can
    /// point at hosts not written yet.
    ids: HashMap<Uuid, Uuid>,
    /// Decided dependencies: source id → id in the target vault (`None` = unlinked).
    done: HashMap<Uuid, Option<Uuid>>,
    /// Target-vault tags by lower-case label.
    tags: Option<HashMap<String, Uuid>>,
    blocked: Vec<Blocked>,
    deps: BTreeMap<(u8, String, Uuid), Dependency>,
}

impl<'a> Transfer<'a> {
    fn new(store: &'a Store, req: &'a TransferRequest, dry: bool) -> Result<Self> {
        Self::with_target(store, req, None, dry)
    }

    fn with_target(
        store: &'a Store,
        req: &'a TransferRequest,
        into: Option<Uuid>,
        dry: bool,
    ) -> Result<Self> {
        let mut t = Self {
            store,
            req,
            into,
            dry,
            src: None,
            groups: Vec::new(),
            hosts: Vec::new(),
            clusters: Vec::new(),
            links: Vec::new(),
            ids: HashMap::new(),
            done: HashMap::new(),
            tags: None,
            blocked: Vec::new(),
            deps: BTreeMap::new(),
        };
        t.select()?;
        if t.blocked.is_empty() {
            t.check()?;
        }
        Ok(t)
    }

    fn block(&mut self, id: Option<Uuid>, label: &str, reason: Blocker) {
        self.blocked.push(Blocked {
            id,
            label: label.to_string(),
            reason,
        });
    }

    /// Collect the hosts and groups that go.
    fn select(&mut self) -> Result<()> {
        let store = self.store;
        let mut roots: Vec<Entity<Group>> = Vec::new();
        for id in &self.req.group_ids {
            if let Some(g) = store.get::<Group>(*id)? {
                roots.push(g);
            }
        }
        let mut loose: Vec<Entity<Host>> = Vec::new();
        for id in &self.req.host_ids {
            if let Some(h) = store.get::<Host>(*id)? {
                loose.push(h);
            }
        }
        let mut vaults: Vec<Uuid> = roots
            .iter()
            .map(|g| g.vault_id)
            .chain(loose.iter().map(|h| h.vault_id))
            .collect();
        vaults.sort();
        vaults.dedup();
        let src = match vaults.as_slice() {
            [] => {
                self.block(None, "", Blocker::Nothing);
                return Ok(());
            }
            [one] => *one,
            _ => {
                self.block(None, "", Blocker::MixedVaults);
                return Ok(());
            }
        };
        self.src = Some(src);
        if src == self.req.vault_id && self.into.is_none() {
            self.block(None, "", Blocker::SameVault);
            return Ok(());
        }

        let all_groups: Vec<Entity<Group>> = store.list(Some(src))?;
        let mut children: HashMap<Uuid, Vec<&Entity<Group>>> = HashMap::new();
        for g in &all_groups {
            if let Some(p) = g.data.parent_id {
                children.entry(p).or_default().push(g);
            }
        }
        // A selected group inside another selected group goes with its parent.
        let selected: HashSet<Uuid> = roots.iter().map(|g| g.id).collect();
        let parents: HashMap<Uuid, Option<Uuid>> = all_groups
            .iter()
            .map(|g| (g.id, g.data.parent_id))
            .collect();
        let inside_selected = |gid: Uuid| {
            let mut cursor = parents.get(&gid).copied().flatten();
            let mut hops = 0;
            while let Some(p) = cursor {
                if selected.contains(&p) {
                    return true;
                }
                hops += 1;
                if hops > parents.len() {
                    break;
                }
                cursor = parents.get(&p).copied().flatten();
            }
            false
        };
        let mut seen = HashSet::new();
        for root in roots.iter().filter(|g| !inside_selected(g.id)) {
            let mut queue = vec![root.clone()];
            while let Some(g) = queue.pop() {
                if !seen.insert(g.id) {
                    continue;
                }
                for c in children.get(&g.id).into_iter().flatten() {
                    queue.insert(0, (*c).clone());
                }
                self.groups.push(g);
            }
        }
        let group_set: HashSet<Uuid> = self.groups.iter().map(|g| g.id).collect();
        let mut host_set = HashSet::new();
        for h in loose {
            if h.data.group_id.is_some_and(|g| group_set.contains(&g)) {
                continue;
            }
            if host_set.insert(h.id) {
                self.hosts.push(h);
            }
        }
        for h in store.list::<Host>(Some(src))? {
            if h.data.group_id.is_some_and(|g| group_set.contains(&g)) && host_set.insert(h.id) {
                self.hosts.push(h);
            }
        }
        for c in store.list::<Cluster>(Some(src))? {
            if c.data.group_id.is_some_and(|g| group_set.contains(&g)) {
                self.clusters.push(c);
            }
        }
        for w in store.list::<WebLinkItem>(Some(src))? {
            if w.data.group_id.is_some_and(|g| group_set.contains(&g)) {
                self.links.push(w);
            }
        }
        for g in &self.groups {
            self.ids.insert(g.id, Uuid::new_v4());
        }
        for h in &self.hosts {
            self.ids.insert(h.id, Uuid::new_v4());
        }
        for c in &self.clusters {
            self.ids.insert(c.id, Uuid::new_v4());
        }
        for w in &self.links {
            self.ids.insert(w.id, Uuid::new_v4());
        }
        Ok(())
    }

    /// Roles and access rules on both sides.
    fn check(&mut self) -> Result<()> {
        let store = self.store;
        let Some(src) = self.src else {
            return Ok(());
        };
        let target = store.vault(self.req.vault_id)?;
        if !target.unlocked {
            self.block(None, &target.name, Blocker::TargetLocked);
        } else if !target.role.can_write() {
            self.block(None, &target.name, Blocker::TargetReadOnly);
        }
        if let Some(gid) = self.req.group_id {
            match store.get::<Group>(gid)? {
                Some(g) if g.vault_id == self.req.vault_id && self.in_target(gid)? => {
                    if !VaultRules::load(store, g.vault_id)?.group_settings_open(g.id) {
                        self.block(Some(g.id), &g.data.label, Blocker::TargetReadOnly);
                    }
                }
                _ => self.block(Some(gid), "", Blocker::TargetGroup),
            }
        }
        let source = store.vault(src)?;
        // Team policy `export = deny`: its data doesn't leave the team's
        // vaults this way either (a personal vault can be backed up freely).
        if labterm_core::policy::export_to_denied(store, src, target.id)? {
            return Err(ClientError::invalid(
                labterm_core::policy::Denied::Export.message(),
            ));
        }
        if self.req.mode == TransferMode::Move && !source.role.can_write() {
            self.block(None, &source.name, Blocker::SourceReadOnly);
        }
        let rules = VaultRules::load(store, src)?;
        let mut hidden = false;
        let mut refused = Vec::new();
        for h in &self.hosts {
            if !rules.host_visible(h) {
                hidden = true;
            } else if !rules.host_settings_open(h) {
                refused.push((h.id, h.data.label.clone()));
            }
        }
        for g in &self.groups {
            if !rules.group_settings_open(g.id) {
                refused.push((g.id, g.data.label.clone()));
            }
        }
        if self
            .clusters
            .iter()
            .any(|c| rules.group(c.data.group_id) == Some(Access::None))
            || self
                .links
                .iter()
                .any(|w| rules.group(w.data.group_id) == Some(Access::None))
        {
            hidden = true;
        }
        for (id, label) in refused {
            self.block(Some(id), &label, Blocker::ConnectOnly);
        }
        if hidden {
            self.block(None, "", Blocker::Hidden);
        }
        let mut restricted = Vec::new();
        for (id, label) in self
            .groups
            .iter()
            .map(|g| (g.id, &g.data.label))
            .chain(self.hosts.iter().map(|h| (h.id, &h.data.label)))
            .chain(self.clusters.iter().map(|c| (c.id, &c.data.label)))
            .chain(self.links.iter().map(|w| (w.id, &w.data.label)))
            .chain(
                self.req
                    .group_id
                    .iter()
                    .filter(|_| self.into.is_none())
                    .map(|g| (*g, &target.name)),
            )
        {
            if store.row(id)?.is_some_and(|r| r.collection_id.is_some()) {
                restricted.push((id, label.clone()));
            }
        }
        for (id, label) in restricted {
            self.block(Some(id), &label, Blocker::Restricted);
        }
        // Into a restricted group, or a group of the target that is one.
        let into_restricted =
            self.into.is_some() || crate::clusters::group_restricted(store, self.req.group_id)?;
        if into_restricted {
            let clusters: Vec<_> = self
                .clusters
                .iter()
                .map(|c| (c.id, c.data.label.clone()))
                .collect();
            for (id, label) in clusters {
                self.block(Some(id), &label, Blocker::Cluster);
            }
            let links: Vec<_> = self
                .links
                .iter()
                .map(|w| (w.id, w.data.label.clone()))
                .collect();
            for (id, label) in links {
                self.block(Some(id), &label, Blocker::WebLink);
            }
        }
        Ok(())
    }

    /// Restrict only: you edit the restricted group and hold its key.
    fn check_restrict(&mut self, collection_id: Uuid) -> Result<()> {
        let store = self.store;
        let ours = store
            .collections(self.req.vault_id)?
            .into_iter()
            .find(|c| c.id == collection_id);
        let can_edit = matches!(
            store.my_collection_access(collection_id)?,
            Some((labterm_core::labterm_crypto::memberlog::Mode::Edit, _))
        );
        if !ours.is_some_and(|c| c.unlocked) || !can_edit {
            let name = store.vault(self.req.vault_id)?.name;
            self.block(None, &name, Blocker::TargetReadOnly);
        }
        Ok(())
    }

    fn into_plan(self) -> TransferPlan {
        TransferPlan {
            source_vault_id: self.src,
            target_vault_id: self.req.vault_id,
            hosts: self.hosts.len() as u32,
            groups: self.groups.len() as u32,
            clusters: self.clusters.len() as u32,
            web_links: self.links.len() as u32,
            blocked: self.blocked,
            dependencies: self.deps.into_values().collect(),
        }
    }

    fn note(&mut self, kind: &str, id: Uuid, label: String, action: DepAction) {
        let rank = match action {
            DepAction::Copy => 0,
            DepAction::Reuse => 1,
            DepAction::MoveAlong => 2,
            DepAction::LeaveOut => 3,
            DepAction::Unlink => 4,
            DepAction::Rewrite => 5,
            DepAction::Remove => 6,
            DepAction::Breaks => 7,
        };
        self.deps
            .entry((rank, kind.to_string(), id))
            .or_insert(Dependency {
                kind: kind.to_string(),
                id,
                label,
                action,
            });
    }

    fn label_of(&self, id: Uuid) -> Result<String> {
        // A row we can't open (another restricted group) shows without a label.
        let Ok(Some(e)) = self.store.get_any(id) else {
            return Ok(String::new());
        };
        let d = &e.data;
        let text = |k: &str| d.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        Ok(match text("label") {
            l if !l.is_empty() => l,
            _ => match text("name") {
                n if !n.is_empty() => n,
                _ => {
                    let host = text("host");
                    match d.get("port").and_then(|p| p.as_u64()) {
                        Some(p) if !host.is_empty() => format!("{host}:{p}"),
                        _ => host,
                    }
                }
            },
        })
    }

    /// The id something the copies point at gets in the target vault:
    /// reused, copied along, or `None` (unlinked / left out).
    fn dep(&mut self, kind: &str, id: Option<Uuid>) -> Result<Option<Uuid>> {
        let Some(id) = id else {
            return Ok(None);
        };
        // "None" on purpose (`EXPLICIT_NONE`) means the same in every vault.
        if id.is_nil() {
            return Ok(Some(id));
        }
        if let Some(done) = self.done.get(&id) {
            return Ok(*done);
        }
        let store = self.store;
        let dst = self.req.vault_id;
        let Some(row) = store.row(id)? else {
            return Ok(None);
        };
        let label = self.label_of(id)?;
        if row.vault_id == dst && row.collection_id == self.into {
            self.note(kind, id, label, DepAction::Reuse);
            self.done.insert(id, Some(id));
            return Ok(Some(id));
        }
        if row.vault_id != self.src.unwrap_or_default() || row.collection_id.is_some() {
            // A restricted group's item never leaves it.
            if row.collection_id.is_some() {
                self.note(kind, id, label, DepAction::Unlink);
            }
            // Points into a third vault (never resolved there): drop it.
            self.done.insert(id, None);
            return Ok(None);
        }
        let creds = self.req.with_credentials;
        let out = match kind {
            "ssh_key" if !creds => {
                self.note(kind, id, label, DepAction::LeaveOut);
                None
            }
            "ssh_key" => {
                self.note(kind, id, label, DepAction::Copy);
                if self.dry {
                    Some(Uuid::nil())
                } else {
                    Some(keychain::copy_key_into(store, id, dst, self.into, false)?)
                }
            }
            "identity" => {
                let i = store.require::<Identity>(id)?;
                // A member credential holds no secret: it always travels,
                // so the moved hosts keep asking for the same login.
                let creds = creds || (i.data.per_member && i.data.is_visible);
                if !creds {
                    if i.data.is_visible {
                        self.note(kind, id, label, DepAction::LeaveOut);
                    }
                    None
                } else if i.data.is_visible {
                    // Copy its key first so the preview lists it; the identity copy
                    // then finds the same key in the target vault.
                    self.dep("ssh_key", i.data.ssh_key_id)?;
                    self.note(kind, id, label, DepAction::Copy);
                    if self.dry {
                        Some(Uuid::nil())
                    } else {
                        Some(keychain::copy_identity_into(
                            store, id, dst, self.into, false,
                        )?)
                    }
                } else {
                    // An inline login belongs to its host or group: copied, not listed.
                    let mut data = i.data.clone();
                    data.ssh_key_id = self.dep("ssh_key", i.data.ssh_key_id)?;
                    data.ssh_certificate_id = self.certificate_of(data.ssh_key_id)?;
                    data.external_id = None;
                    self.write(&data)?
                }
            }
            "snippet" => {
                let s = store.require::<Snippet>(id)?;
                let mut same = None;
                for o in store.list::<Snippet>(Some(dst))? {
                    if o.data.label == s.data.label
                        && o.data.script == s.data.script
                        && self.in_target(o.id)?
                    {
                        same = Some(o);
                        break;
                    }
                }
                if let Some(o) = same {
                    self.note(kind, id, label, DepAction::Reuse);
                    Some(o.id)
                } else {
                    self.note(kind, id, label, DepAction::Copy);
                    if self.dry {
                        Some(Uuid::nil())
                    } else {
                        Some(match self.into {
                            Some(c) => snippets::copy_into_collection(store, id, c)?,
                            None => snippets::copy_to_vault(store, id, dst, false)?.id,
                        })
                    }
                }
            }
            "proxy" => {
                let p = store.require::<Proxy>(id)?;
                self.note(kind, id, label, DepAction::Copy);
                let mut data = p.data.clone();
                data.identity_id = self.dep("identity", p.data.identity_id)?;
                if !creds {
                    data.username = None;
                    data.password = None;
                }
                self.write(&data)?
            }
            "port_knocking" => {
                let k = store.require::<PortKnocking>(id)?;
                self.note(kind, id, label, DepAction::Copy);
                self.write(&k.data)?
            }
            "color_scheme" => {
                let c = store.require::<ColorScheme>(id)?;
                self.note(kind, id, label, DepAction::Copy);
                self.write(&c.data)?
            }
            "host_chain" => {
                let c = store.require::<HostChain>(id)?;
                let mapped: Option<Vec<Uuid>> = c
                    .data
                    .host_ids
                    .iter()
                    .map(|h| self.ids.get(h).copied())
                    .collect();
                match mapped {
                    // Every jump host goes too: the chain follows them.
                    Some(host_ids) if !host_ids.is_empty() => {
                        self.note(kind, id, label, DepAction::Copy);
                        self.write(&HostChain {
                            host_ids,
                            ..c.data.clone()
                        })?
                    }
                    _ => {
                        self.note(kind, id, label, DepAction::Unlink);
                        None
                    }
                }
            }
            // Restrict copies the VPN network too: nothing in a restricted group
            // points outside it. Members sign in to the copy once.
            "transport" if self.into.is_some() => {
                let t = store.require::<Transport>(id)?;
                self.note(kind, id, label, DepAction::Copy);
                self.write(&t.data)?
            }
            // VPN networks, OpenID providers and the like are set up per vault.
            _ => {
                self.note(kind, id, label, DepAction::Unlink);
                None
            }
        };
        self.done.insert(id, out);
        Ok(out)
    }

    /// Insert into the target vault (a placeholder id in the preview).
    fn write<T: labterm_core::model::Payload>(&self, data: &T) -> Result<Option<Uuid>> {
        if self.dry {
            return Ok(Some(Uuid::nil()));
        }
        let id = Uuid::new_v4();
        self.put(id, data)?;
        Ok(Some(id))
    }

    fn put<T: labterm_core::model::Payload>(&self, id: Uuid, data: &T) -> Result<()> {
        if self.dry {
            return Ok(());
        }
        match self.into {
            Some(c) => self
                .store
                .put_in_collection(self.req.vault_id, c, id, data)?,
            None => self.store.put_with_id(self.req.vault_id, id, data)?,
        }
        Ok(())
    }

    /// Whether an item of the target vault is on the target's side: in the
    /// restricted group when restricting, vault-wide otherwise.
    fn in_target(&self, id: Uuid) -> Result<bool> {
        Ok(self
            .store
            .row(id)?
            .is_some_and(|r| r.collection_id == self.into))
    }

    fn certificate_of(&self, key: Option<Uuid>) -> Result<Option<Uuid>> {
        let Some(key) = key.filter(|k| !k.is_nil()) else {
            return Ok(None);
        };
        for c in self.store.list::<SshCertificate>(Some(self.req.vault_id))? {
            if c.data.ssh_key_id == Some(key) && self.in_target(c.id)? {
                return Ok(Some(c.id));
            }
        }
        Ok(None)
    }

    fn scheme(&mut self, scheme: &Option<String>) -> Result<Option<String>> {
        let Some(s) = scheme else {
            return Ok(None);
        };
        // Built-in schemes go by name; custom ones are entities.
        match Uuid::parse_str(s) {
            Ok(id) if self.store.get::<ColorScheme>(id)?.is_some() => {
                Ok(self.dep("color_scheme", Some(id))?.map(|n| n.to_string()))
            }
            _ => Ok(Some(s.clone())),
        }
    }

    fn tag(&mut self, id: Uuid) -> Result<Option<Uuid>> {
        let store = self.store;
        let Some(src) = store.get::<Tag>(id)? else {
            return Ok(None);
        };
        if src.vault_id == self.req.vault_id && self.in_target(id)? {
            return Ok(Some(id));
        }
        if self.tags.is_none() {
            let mut tags = HashMap::new();
            for t in store.list::<Tag>(Some(self.req.vault_id))? {
                if self.in_target(t.id)? {
                    tags.insert(t.data.label.to_lowercase(), t.id);
                }
            }
            self.tags = Some(tags);
        }
        let key = src.data.label.to_lowercase();
        if let Some(existing) = self.tags.as_ref().and_then(|m| m.get(&key)) {
            let existing = *existing;
            self.note("tag", id, src.data.label.clone(), DepAction::Reuse);
            return Ok(Some(existing));
        }
        self.note("tag", id, src.data.label.clone(), DepAction::Copy);
        // Tag-level SSH defaults stay with the source vault's tag.
        let new = self.write(&Tag {
            ssh_config_id: None,
            ..src.data.clone()
        })?;
        if let (Some(n), Some(m)) = (new, self.tags.as_mut()) {
            m.insert(key, n);
        }
        Ok(new)
    }

    fn ssh_config(&mut self, id: Option<Uuid>) -> Result<Option<Uuid>> {
        let Some(cfg) = id
            .map(|i| self.store.get::<SshConfig>(i))
            .transpose()?
            .flatten()
        else {
            return Ok(None);
        };
        let mut c = cfg.data.clone();
        c.identity_id = self.dep("identity", c.identity_id)?;
        c.oidc_key_id = self.dep("ssh_key", c.oidc_key_id)?;
        c.host_chain_id = self.dep("host_chain", c.host_chain_id)?;
        c.proxy_id = self.dep("proxy", c.proxy_id)?;
        c.port_knocking_id = self.dep("port_knocking", c.port_knocking_id)?;
        c.transport_id = self.dep("transport", c.transport_id)?;
        c.color_scheme = self.scheme(&c.color_scheme)?;
        self.write(&c)
    }

    fn telnet_config(&mut self, id: Option<Uuid>) -> Result<Option<Uuid>> {
        let Some(cfg) = id
            .map(|i| self.store.get::<TelnetConfig>(i))
            .transpose()?
            .flatten()
        else {
            return Ok(None);
        };
        let mut c = cfg.data.clone();
        c.identity_id = self.dep("identity", c.identity_id)?;
        c.color_scheme = self.scheme(&c.color_scheme)?;
        self.write(&c)
    }

    fn copy_group(&mut self, g: &Entity<Group>) -> Result<()> {
        let mut data = g.data.clone();
        data.parent_id = match g.data.parent_id.and_then(|p| self.ids.get(&p)) {
            Some(p) => Some(*p),
            None => self.req.group_id,
        };
        data.ssh_config_id = self.ssh_config(g.data.ssh_config_id)?;
        data.telnet_config_id = self.telnet_config(g.data.telnet_config_id)?;
        if self.req.mode == TransferMode::Copy {
            data.external_id = None;
        }
        self.put(self.ids[&g.id], &data)
    }

    fn copy_host(&mut self, h: &Entity<Host>) -> Result<()> {
        let store = self.store;
        let mut data = h.data.clone();
        data.group_id = match h.data.group_id.and_then(|p| self.ids.get(&p)) {
            Some(p) => Some(*p),
            None => self.req.group_id,
        };
        data.ssh_config_id = self.ssh_config(h.data.ssh_config_id)?;
        data.telnet_config_id = self.telnet_config(h.data.telnet_config_id)?;
        data.webdav_config_id = match h.data.webdav_config_id {
            Some(i) => match store.get::<WebDavConfig>(i)? {
                Some(c) => {
                    let mut c = c.data.clone();
                    c.identity_id = self.dep("identity", c.identity_id)?;
                    self.write(&c)?
                }
                None => None,
            },
            None => None,
        };
        data.s3_config_id = match h.data.s3_config_id {
            Some(i) => match store.get::<S3Config>(i)? {
                Some(c) => {
                    let mut c = c.data.clone();
                    c.identity_id = self.dep("identity", c.identity_id)?;
                    self.write(&c)?
                }
                None => None,
            },
            None => None,
        };
        data.serial_config_id = match h.data.serial_config_id {
            Some(i) => match store.get::<SerialConfig>(i)? {
                Some(c) => self.write(&c.data)?,
                None => None,
            },
            None => None,
        };
        data.startup_snippet_id = self.dep("snippet", h.data.startup_snippet_id)?;
        let mut tags = Vec::new();
        for t in store.host_tag_ids(h)? {
            if let Some(n) = self.tag(t)? {
                tags.push(n);
            }
        }
        data.tag_ids = tags;
        if self.req.mode == TransferMode::Copy {
            data.external_id = None;
            data.cloud_instance_id = None;
        }
        self.put(self.ids[&h.id], &data)
    }

    fn copy_cluster(&mut self, c: &Entity<Cluster>) -> Result<()> {
        let mut data = c.data.clone();
        data.group_id = match c.data.group_id.and_then(|p| self.ids.get(&p)) {
            Some(p) => Some(*p),
            None => self.req.group_id,
        };
        // The SSH host it reads through: the moved copy, one already in the target, or unlinked.
        data.host_id = match c.data.host_id {
            Some(h) => match self.ids.get(&h) {
                Some(n) => Some(*n),
                None => self.dep("host", Some(h))?,
            },
            None => None,
        };
        data.transport_id = self.dep("transport", c.data.transport_id)?;
        for t in &mut data.tools {
            t.host_id = match t.host_id {
                Some(h) => match self.ids.get(&h) {
                    Some(n) => Some(*n),
                    None => self.dep("host", Some(h))?,
                },
                None => None,
            };
        }
        let mut tags = Vec::new();
        for t in &c.data.tag_ids {
            if let Some(n) = self.tag(*t)? {
                tags.push(n);
            }
        }
        data.tag_ids = tags;
        if !self.req.with_credentials {
            data.token = None;
            data.client_cert_pem = None;
            data.client_key_pem = None;
        }
        self.put(self.ids[&c.id], &data)
    }

    fn copy_link(&mut self, w: &Entity<WebLinkItem>) -> Result<()> {
        let mut data = w.data.clone();
        data.group_id = match w.data.group_id.and_then(|p| self.ids.get(&p)) {
            Some(p) => Some(*p),
            None => self.req.group_id,
        };
        // Each route keeps its place; one whose host or network doesn't come
        // along and has no match in the target is dropped (the editor shows
        // the rest, and an empty list means direct).
        let mut routes = Vec::new();
        for r in &w.data.routes {
            let mut r = r.clone();
            match r.kind.as_str() {
                labterm_proto::entities::WEB_ROUTE_SSH => {
                    r.host_id = match r.host_id {
                        Some(h) => match self.ids.get(&h) {
                            Some(n) => Some(*n),
                            None => self.dep("host", Some(h))?,
                        },
                        None => None,
                    };
                    if r.host_id.is_none() {
                        continue;
                    }
                }
                labterm_proto::entities::WEB_ROUTE_VPN => {
                    r.transport_id = self.dep("transport", r.transport_id)?;
                    if r.transport_id.is_none() {
                        continue;
                    }
                }
                _ => {}
            }
            routes.push(r);
        }
        data.routes = routes;
        let mut tags = Vec::new();
        for t in &w.data.tag_ids {
            if let Some(n) = self.tag(*t)? {
                tags.push(n);
            }
        }
        data.tag_ids = tags;
        self.put(self.ids[&w.id], &data)
    }

    /// Port forwarding rules and snippet targets of moved hosts go along;
    /// jump chains left behind are reported.
    fn host_links(&mut self) -> Result<()> {
        let store = self.store;
        let Some(src) = self.src else {
            return Ok(());
        };
        for r in store.list::<PfRule>(Some(src))? {
            if let Some(new_host) = self.ids.get(&r.data.host_id).copied() {
                self.note("pf_rule", r.id, r.data.label.clone(), DepAction::MoveAlong);
                self.write(&PfRule {
                    host_id: new_host,
                    ..r.data.clone()
                })?;
                if !self.dry {
                    store.delete(r.id)?;
                }
            }
        }
        for hs in store.list::<HostSnippet>(Some(src))? {
            if let Some(new_host) = self.ids.get(&hs.data.host_id).copied()
                && let Some(snippet) = self.dep("snippet", Some(hs.data.snippet_id))?
            {
                self.write(&HostSnippet {
                    host_id: new_host,
                    snippet_id: snippet,
                    sort_order: hs.data.sort_order,
                })?;
            }
        }
        for c in store.list::<HostChain>(Some(src))? {
            if c.data.host_ids.iter().any(|h| self.ids.contains_key(h)) {
                self.note("host_chain", c.id, c.data.label.clone(), DepAction::Breaks);
            }
        }
        Ok(())
    }

    /// Your personal overlays follow a moved team host or group into another
    /// team vault; they never travel into a team vault themselves.
    fn overlays(&mut self) -> Result<()> {
        let store = self.store;
        let Some(src) = self.src else {
            return Ok(());
        };
        let to_team = store.vault(self.req.vault_id)?.kind == LocalVaultKind::Team;
        for v in store.vaults()? {
            if v.kind == LocalVaultKind::Team || !v.unlocked {
                continue;
            }
            for o in store.list::<HostOverlay>(Some(v.id))? {
                if o.data.target_vault_id == src && o.data.scope == OVERLAY_SCOPE_CREDENTIAL {
                    self.copy_credential_link(&o, to_team)?;
                    continue;
                }
                if o.data.target_vault_id != src
                    || !matches!(
                        o.data.scope.as_str(),
                        OVERLAY_SCOPE_HOST | OVERLAY_SCOPE_GROUP
                    )
                {
                    continue;
                }
                let Some(new) = o.data.target_id.and_then(|t| self.ids.get(&t).copied()) else {
                    continue;
                };
                if to_team {
                    self.note(
                        "host_overlay",
                        o.id,
                        o.data.label.clone(),
                        DepAction::Rewrite,
                    );
                    if !self.dry {
                        store.update(
                            o.id,
                            &HostOverlay {
                                target_vault_id: self.req.vault_id,
                                target_id: Some(new),
                                ..o.data.clone()
                            },
                        )?;
                    }
                } else {
                    self.note(
                        "host_overlay",
                        o.id,
                        o.data.label.clone(),
                        DepAction::Remove,
                    );
                    if !self.dry {
                        store.delete(o.id)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// A link to a member credential the moved hosts use gets a twin for
    /// the copy in the target, so the moved hosts keep your credential. The
    /// original stays: the member credential and its other hosts stay too.
    fn copy_credential_link(&mut self, o: &Entity<HostOverlay>, to_team: bool) -> Result<()> {
        let Some(Some(new)) = o.data.target_id.and_then(|t| self.done.get(&t).copied()) else {
            return Ok(());
        };
        if !to_team || o.data.target_id == Some(new) {
            return Ok(());
        }
        self.note("host_overlay", o.id, o.data.label.clone(), DepAction::Copy);
        if self.dry {
            return Ok(());
        }
        let store = self.store;
        let dst = self.req.vault_id;
        let exists = store
            .overlays_for_vault(dst)?
            .iter()
            .any(|x| x.data.scope == OVERLAY_SCOPE_CREDENTIAL && x.data.target_id == Some(new));
        if !exists {
            store.insert(
                o.vault_id,
                &HostOverlay {
                    target_vault_id: dst,
                    target_id: Some(new),
                    ..o.data.clone()
                },
            )?;
        }
        Ok(())
    }

    /// Restrict: pinned host keys of the moved hosts are copied into the
    /// group, since only pins in the group (or your personal vault) count
    /// for its hosts. The vault-wide pins stay for other hosts.
    fn pins(&mut self) -> Result<()> {
        if self.into.is_none() {
            return Ok(());
        }
        let Some(src) = self.src else {
            return Ok(());
        };
        let addresses: HashSet<String> = self
            .hosts
            .iter()
            .map(|h| h.data.address.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty())
            .collect();
        for k in self.store.list::<KnownHost>(Some(src))? {
            if self.in_target(k.id)? {
                continue;
            }
            let name = k.data.hostname.to_ascii_lowercase();
            let host = match name.strip_prefix('[').and_then(|r| r.split_once("]:")) {
                Some((h, _)) => h.to_string(),
                None => name,
            };
            if addresses.contains(&host) {
                self.note("known_host", k.id, k.data.hostname.clone(), DepAction::Copy);
                self.write(&k.data)?;
            }
        }
        Ok(())
    }

    fn run(&mut self) -> Result<()> {
        for g in self.groups.clone() {
            self.copy_group(&g)?;
        }
        for h in self.hosts.clone() {
            self.copy_host(&h)?;
        }
        for c in self.clusters.clone() {
            self.copy_cluster(&c)?;
        }
        for w in self.links.clone() {
            self.copy_link(&w)?;
        }
        self.pins()?;
        if self.req.mode == TransferMode::Copy {
            return Ok(());
        }
        self.host_links()?;
        self.overlays()?;
        if self.dry {
            return Ok(());
        }
        let group_set: HashSet<Uuid> = self.groups.iter().map(|g| g.id).collect();
        for h in &self.hosts {
            hosts::delete(self.store, h.id)?;
        }
        for g in &self.groups {
            if !g.data.parent_id.is_some_and(|p| group_set.contains(&p)) {
                hosts::delete_group_recursive(self.store, g.id)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::model::{SshKey, WebRoute};
    use labterm_proto::team::MyAclRule;
    use labterm_proto::vault::VaultRole;

    use super::*;

    fn vault(s: &Store, kind: LocalVaultKind, role: VaultRole) -> Uuid {
        let v = Uuid::new_v4();
        s.upsert_vault(
            v,
            kind,
            "v",
            (kind == LocalVaultKind::Team).then(Uuid::new_v4),
            role,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        v
    }

    fn setup() -> (Store, Uuid, Uuid) {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let personal = vault(&s, LocalVaultKind::Personal, VaultRole::Manager);
        let team = vault(&s, LocalVaultKind::Team, VaultRole::Editor);
        (s, personal, team)
    }

    fn host(s: &Store, v: Uuid, label: &str, group: Option<Uuid>, password: &str) -> Uuid {
        let key = s
            .insert(
                v,
                &SshKey {
                    label: format!("{label} key"),
                    private_key: format!("PRIVATE {label}"),
                    ..Default::default()
                },
            )
            .unwrap();
        let identity = s
            .insert(
                v,
                &Identity {
                    label: label.into(),
                    username: "root".into(),
                    password: Some(password.into()),
                    ssh_key_id: Some(key),
                    is_visible: false,
                    ..Default::default()
                },
            )
            .unwrap();
        let cfg = s
            .insert(
                v,
                &SshConfig {
                    identity_id: Some(identity),
                    ..Default::default()
                },
            )
            .unwrap();
        s.insert(
            v,
            &Host {
                label: label.into(),
                address: format!("{label}.example.com"),
                group_id: group,
                ssh_config_id: Some(cfg),
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn group(s: &Store, v: Uuid, label: &str, parent: Option<Uuid>) -> Uuid {
        s.insert(
            v,
            &Group {
                label: label.into(),
                parent_id: parent,
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn req(groups: Vec<Uuid>, hosts: Vec<Uuid>, to: Uuid, mode: TransferMode) -> TransferRequest {
        TransferRequest {
            host_ids: hosts,
            group_ids: groups,
            vault_id: to,
            group_id: None,
            mode,
            with_credentials: true,
        }
    }

    #[test]
    fn moves_a_group_tree_with_logins_and_keeps_references() {
        let (s, personal, team) = setup();
        let prod = group(&s, personal, "prod", None);
        let db = group(&s, personal, "db", Some(prod));
        let web = host(&s, personal, "web", Some(prod), "pw1");
        let pg = host(&s, personal, "pg", Some(db), "pw2");
        let chain = s
            .insert(
                personal,
                &HostChain {
                    label: "via web".into(),
                    host_ids: vec![web],
                },
            )
            .unwrap();
        let mut pg_host = s.require::<Host>(pg).unwrap();
        let mut cfg = s
            .require::<SshConfig>(pg_host.data.ssh_config_id.unwrap())
            .unwrap();
        cfg.data.host_chain_id = Some(chain);
        s.update(cfg.id, &cfg.data).unwrap();
        s.insert(
            personal,
            &PfRule {
                label: "db tunnel".into(),
                host_id: pg,
                kind: "local".into(),
                local_port: 5432,
                ..Default::default()
            },
        )
        .unwrap();

        let r = req(vec![prod], vec![], team, TransferMode::Move);
        let p = plan(&s, &r).unwrap();
        assert!(p.blocked.is_empty(), "{:?}", p.blocked);
        assert_eq!((p.hosts, p.groups), (2, 2));
        assert!(
            p.dependencies
                .iter()
                .any(|d| d.kind == "host_chain" && d.action == DepAction::Copy)
        );
        // The preview wrote nothing.
        assert!(s.list::<Host>(Some(team)).unwrap().is_empty());

        let out = apply(&s, &r).unwrap();
        assert!(s.list::<Host>(Some(personal)).unwrap().is_empty());
        assert!(s.list::<Group>(Some(personal)).unwrap().is_empty());
        assert!(s.list::<PfRule>(Some(personal)).unwrap().is_empty());
        let new_pg = out.hosts.iter().find(|p| p.from == pg).unwrap().to;
        let new_web = out.hosts.iter().find(|p| p.from == web).unwrap().to;
        let new_db = out.groups.iter().find(|p| p.from == db).unwrap().to;
        pg_host = s.require::<Host>(new_pg).unwrap();
        assert_eq!(pg_host.vault_id, team);
        assert_eq!(pg_host.data.group_id, Some(new_db));
        // Every reference resolves inside the team vault.
        let resolved = s.resolve_host_in(new_pg, Some(team)).unwrap();
        assert_eq!(
            resolved.identity.unwrap().data.password.as_deref(),
            Some("pw2")
        );
        let cfg = s
            .require::<SshConfig>(pg_host.data.ssh_config_id.unwrap())
            .unwrap();
        let chain = s
            .require::<HostChain>(cfg.data.host_chain_id.unwrap())
            .unwrap();
        assert_eq!(chain.vault_id, team);
        assert_eq!(chain.data.host_ids, vec![new_web]);
        let rules = s.list::<PfRule>(Some(team)).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].data.host_id, new_pg);
    }

    #[test]
    fn without_credentials_logins_stay_behind() {
        let (s, personal, team) = setup();
        let web = host(&s, personal, "web", None, "pw");
        let r = TransferRequest {
            with_credentials: false,
            ..req(vec![], vec![web], team, TransferMode::Copy)
        };
        let out = apply(&s, &r).unwrap();
        let h = s.require::<Host>(out.hosts[0].to).unwrap();
        let cfg = s
            .require::<SshConfig>(h.data.ssh_config_id.unwrap())
            .unwrap();
        assert_eq!(cfg.data.identity_id, None);
        assert!(s.list::<SshKey>(Some(team)).unwrap().is_empty());
        assert!(s.list::<Identity>(Some(team)).unwrap().is_empty());
        // Copy keeps the original.
        assert!(s.get::<Host>(web).unwrap().is_some());
    }

    #[test]
    fn export_deny_keeps_team_data_in_the_team() {
        let (s, personal, team) = setup();
        let h = host(&s, team, "db", None, "pw");
        let team_id = s.vault(team).unwrap().team_id.unwrap();
        let policies = serde_json::from_value(serde_json::json!({
            "mfa": "off", "local_keys": "allow", "session_ttl_hours": null, "sso_only": false,
            "sso_provider": null, "sso_domains": [], "device_approval": false, "export": "deny",
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        let cached = vec![labterm_core::policy::CachedPolicies {
            team_id,
            policies,
            fetched_at: time::OffsetDateTime::now_utc(),
        }];
        s.set_secret_meta("team_policies", &serde_json::to_string(&cached).unwrap())
            .unwrap();
        for mode in [TransferMode::Copy, TransferMode::Move] {
            let r = req(vec![], vec![h], personal, mode);
            assert!(plan(&s, &r).is_err());
            assert!(apply(&s, &r).is_err());
        }
        assert!(s.list::<Host>(Some(personal)).unwrap().is_empty());
        // Single keys, credentials and snippets copied on their own, too.
        let key = s
            .insert(
                team,
                &SshKey {
                    label: "k".into(),
                    private_key: "PRIVATE k".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(crate::keychain::copy_to_vault(&s, key, personal, false).is_err());
        let ident = s
            .insert(
                team,
                &Identity {
                    label: "i".into(),
                    username: "root".into(),
                    is_visible: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(crate::keychain::copy_identity_to_vault(&s, ident, personal, false).is_err());
        let snippet = s
            .insert(
                team,
                &labterm_core::model::Snippet {
                    label: "s".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(crate::snippets::copy_to_vault(&s, snippet, personal, false).is_err());
        assert!(s.list::<SshKey>(Some(personal)).unwrap().is_empty());
        // Into the team's vault is not an export.
        let web = host(&s, personal, "web", None, "pw");
        apply(&s, &req(vec![], vec![web], team, TransferMode::Copy)).unwrap();
    }

    #[test]
    fn connect_only_and_read_only_are_refused() {
        let (s, personal, team) = setup();
        let ops = group(&s, team, "ops", None);
        let h = host(&s, team, "db", Some(ops), "pw");
        labterm_core::acl::remember(
            &s,
            &[MyAclRule {
                vault_id: team,
                entity_id: ops,
                entity_kind: "group".into(),
                mode: "connect".into(),
            }],
        )
        .unwrap();
        let p = plan(&s, &req(vec![], vec![h], personal, TransferMode::Copy)).unwrap();
        assert!(p.blocked.iter().any(|b| b.reason == Blocker::ConnectOnly));
        assert!(apply(&s, &req(vec![ops], vec![], personal, TransferMode::Copy)).is_err());
        assert!(s.list::<Host>(Some(personal)).unwrap().is_empty());

        let viewer = Uuid::new_v4();
        let key = SymmetricKey::generate();
        let team_id = Some(Uuid::new_v4());
        for role in [VaultRole::Editor, VaultRole::Viewer] {
            s.upsert_vault(
                viewer,
                LocalVaultKind::Team,
                "ro",
                team_id,
                role,
                Some(&key),
                1,
            )
            .unwrap();
            if role == VaultRole::Editor {
                // Written while still an editor.
                host(&s, viewer, "ro", None, "pw");
            }
        }
        let v = s.list::<Host>(Some(viewer)).unwrap()[0].id;
        let p = plan(&s, &req(vec![], vec![v], personal, TransferMode::Move)).unwrap();
        assert!(
            p.blocked
                .iter()
                .any(|b| b.reason == Blocker::SourceReadOnly)
        );
        let p = plan(&s, &req(vec![], vec![v], viewer, TransferMode::Copy)).unwrap();
        assert!(p.blocked.iter().any(|b| b.reason == Blocker::SameVault));
    }

    #[test]
    fn overlays_follow_into_team_vaults_and_go_when_leaving_them() {
        let (s, personal, team) = setup();
        let other = vault(&s, LocalVaultKind::Team, VaultRole::Editor);
        let h = host(&s, team, "db", None, "pw");
        let o = s
            .insert(
                personal,
                &HostOverlay {
                    label: "mine".into(),
                    target_vault_id: team,
                    scope: OVERLAY_SCOPE_HOST.into(),
                    target_id: Some(h),
                    ..Default::default()
                },
            )
            .unwrap();
        let out = apply(&s, &req(vec![], vec![h], other, TransferMode::Move)).unwrap();
        let moved = s.require::<HostOverlay>(o).unwrap();
        assert_eq!(moved.vault_id, personal);
        assert_eq!(moved.data.target_vault_id, other);
        assert_eq!(moved.data.target_id, Some(out.hosts[0].to));
        // Overlays never land in a team vault.
        assert!(s.list::<HostOverlay>(Some(other)).unwrap().is_empty());

        let back = apply(
            &s,
            &req(vec![], vec![out.hosts[0].to], personal, TransferMode::Move),
        )
        .unwrap();
        assert!(s.get::<HostOverlay>(o).unwrap().is_none());
        assert!(
            back.plan
                .dependencies
                .iter()
                .any(|d| d.action == DepAction::Remove)
        );
    }

    #[test]
    fn credential_links_get_a_twin_when_hosts_move_with_a_member_credential() {
        let (s, personal, team) = setup();
        let other = vault(&s, LocalVaultKind::Team, VaultRole::Editor);
        let member = s
            .insert(
                team,
                &Identity {
                    label: "Ops login".into(),
                    per_member: true,
                    is_visible: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let cfg = s
            .insert(
                team,
                &SshConfig {
                    identity_id: Some(member),
                    ..Default::default()
                },
            )
            .unwrap();
        let h = s
            .insert(
                team,
                &Host {
                    label: "db".into(),
                    address: "db.example.com".into(),
                    ssh_config_id: Some(cfg),
                    ..Default::default()
                },
            )
            .unwrap();
        let link = s
            .insert(
                personal,
                &HostOverlay {
                    target_vault_id: team,
                    scope: OVERLAY_SCOPE_CREDENTIAL.into(),
                    target_id: Some(member),
                    identity_id: Some(Uuid::new_v4()),
                    ..Default::default()
                },
            )
            .unwrap();
        // Logins are left out, but a member credential holds no secret and travels.
        let mut r = req(vec![], vec![h], other, TransferMode::Move);
        r.with_credentials = false;
        let out = apply(&s, &r).unwrap();
        let moved = s.resolve_host_in(out.hosts[0].to, Some(other)).unwrap();
        let copy = moved.identity.unwrap();
        assert!(copy.data.per_member);
        assert_eq!(copy.vault_id, other);
        // The original link stays; a twin follows the copy.
        assert_eq!(
            s.require::<HostOverlay>(link).unwrap().data.target_id,
            Some(member)
        );
        let twin = s.overlays_for_vault(other).unwrap();
        assert_eq!(twin.len(), 1);
        assert_eq!(twin[0].vault_id, personal);
        assert_eq!(twin[0].data.target_id, Some(copy.id));
    }

    #[test]
    fn shared_items_are_reused_or_unlinked() {
        let (s, personal, team) = setup();
        let snippet = s
            .insert(
                team,
                &Snippet {
                    label: "uptime".into(),
                    script: "uptime".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        s.insert(
            personal,
            &Snippet {
                label: "uptime".into(),
                script: "uptime".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let src_snippet = s
            .list::<Snippet>(Some(personal))
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .id;
        let vpn = s
            .insert(
                personal,
                &Transport {
                    label: "home".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let h = host(&s, personal, "web", None, "pw");
        let mut e = s.require::<Host>(h).unwrap();
        e.data.startup_snippet_id = Some(src_snippet);
        s.update(h, &e.data).unwrap();
        let mut cfg = s
            .require::<SshConfig>(e.data.ssh_config_id.unwrap())
            .unwrap();
        cfg.data.transport_id = Some(vpn);
        s.update(cfg.id, &cfg.data).unwrap();

        let out = apply(&s, &req(vec![], vec![h], team, TransferMode::Copy)).unwrap();
        let n = s.require::<Host>(out.hosts[0].to).unwrap();
        assert_eq!(n.data.startup_snippet_id, Some(snippet));
        let cfg = s
            .require::<SshConfig>(n.data.ssh_config_id.unwrap())
            .unwrap();
        assert_eq!(cfg.data.transport_id, None);
        assert!(
            out.plan
                .dependencies
                .iter()
                .any(|d| d.kind == "transport" && d.action == DepAction::Unlink)
        );
    }

    /// A team vault with a signed-in account and a restricted group in it.
    fn restricted_setup() -> (Store, Uuid, Uuid) {
        use labterm_core::labterm_crypto::keys::KeyPair;
        use labterm_core::store::StoredAccount;
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let key = KeyPair::generate();
        let acc = StoredAccount {
            server_url: "https://sync.example.com".into(),
            user_id: Uuid::new_v4(),
            email: "a@example.com".into(),
            display_name: None,
            avatar: None,
            is_admin: false,
            device_id: Uuid::new_v4(),
            public_key: key.public_b64(),
            key_version: 1,
            history_cursor: 0,
            logs_cursor: 0,
            signed_in_at: time::OffsetDateTime::now_utc(),
        };
        s.save_account(&acc, "tok", &key).unwrap();
        let team = vault(&s, LocalVaultKind::Team, VaultRole::Editor);
        let c = s.create_collection(team).unwrap().id;
        (s, team, c)
    }

    #[test]
    fn restrict_moves_a_group_into_a_restricted_group_and_copies_what_it_uses() {
        let (s, team, c) = restricted_setup();
        let parent = s
            .insert(
                team,
                &Group {
                    label: "Sites".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let g = s
            .insert(
                team,
                &Group {
                    label: "Prod".into(),
                    parent_id: Some(parent),
                    ..Default::default()
                },
            )
            .unwrap();
        let h = host(&s, team, "db", Some(g), "pw");
        // A shared proxy the host uses, and a pinned key for its address.
        let proxy = s
            .insert(
                team,
                &Proxy {
                    kind: "socks5".into(),
                    host: "bastion.example.com".into(),
                    port: 1080,
                    ..Default::default()
                },
            )
            .unwrap();
        let cfg_id = s.require::<Host>(h).unwrap().data.ssh_config_id.unwrap();
        let mut cfg = s.require::<SshConfig>(cfg_id).unwrap().data;
        cfg.proxy_id = Some(proxy);
        s.update(cfg_id, &cfg).unwrap();
        let pin = s
            .insert(
                team,
                &KnownHost {
                    hostname: "db.example.com".into(),
                    key_type: "ssh-ed25519".into(),
                    public_key: "AAAA".into(),
                    fingerprint: "SHA256:x".into(),
                },
            )
            .unwrap();

        let plan = restrict_plan(&s, g, None).unwrap();
        assert!(plan.blocked.is_empty(), "{:?}", plan.blocked);
        assert_eq!((plan.hosts, plan.groups), (1, 1));
        assert!(
            plan.dependencies
                .iter()
                .any(|d| d.kind == "proxy" && d.action == DepAction::Copy)
        );
        assert!(
            plan.dependencies
                .iter()
                .any(|d| d.kind == "known_host" && d.id == pin)
        );

        let r = restrict_apply(&s, g, c).unwrap();
        let (new_g, new_h) = (r.groups[0].to, r.hosts[0].to);
        // The originals are gone; the copies live in the restricted group.
        assert!(s.get::<Group>(g).unwrap().is_none());
        assert!(s.get::<Host>(h).unwrap().is_none());
        let in_c = |id: Uuid| s.row(id).unwrap().unwrap().collection_id == Some(c);
        assert!(in_c(new_g) && in_c(new_h));
        // Top level: nothing in the restricted group points outside it.
        let ng = s.require::<Group>(new_g).unwrap();
        assert_eq!(ng.data.parent_id, None);
        let nh = s.require::<Host>(new_h).unwrap();
        assert_eq!(nh.data.group_id, Some(new_g));
        let ncfg = s
            .require::<SshConfig>(nh.data.ssh_config_id.unwrap())
            .unwrap();
        assert!(in_c(ncfg.id));
        let nproxy = ncfg.data.proxy_id.unwrap();
        assert!(nproxy != proxy && in_c(nproxy));
        let ident = s
            .require::<Identity>(ncfg.data.identity_id.unwrap())
            .unwrap();
        assert!(in_c(ident.id) && in_c(ident.data.ssh_key_id.unwrap()));
        // Shared items and the vault-wide pin stay for everyone else.
        assert!(s.get::<Proxy>(proxy).unwrap().is_some());
        assert!(!in_c(pin));
        let pins: Vec<_> = s
            .list::<KnownHost>(Some(team))
            .unwrap()
            .into_iter()
            .filter(|k| k.data.hostname == "db.example.com")
            .collect();
        assert_eq!(pins.len(), 2);
        assert!(pins.iter().any(|k| in_c(k.id)));
        // The parent stays vault-wide.
        assert!(s.get::<Group>(parent).unwrap().is_some() && !in_c(parent));

        // A second restrict reuses what is already inside.
        let g2 = s
            .insert(
                team,
                &Group {
                    label: "Stage".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let h2 = host(&s, team, "web", Some(g2), "pw");
        let cfg2 = s.require::<Host>(h2).unwrap().data.ssh_config_id.unwrap();
        let mut c2 = s.require::<SshConfig>(cfg2).unwrap().data;
        c2.proxy_id = Some(nproxy);
        s.update(cfg2, &c2).unwrap();
        // A vault-wide host pointing into the group is refused elsewhere; here
        // the copy simply reuses the group's own proxy.
        let r2 = restrict_apply(&s, g2, c).unwrap();
        let nh2 = s.require::<Host>(r2.hosts[0].to).unwrap();
        let ncfg2 = s
            .require::<SshConfig>(nh2.data.ssh_config_id.unwrap())
            .unwrap();
        assert_eq!(ncfg2.data.proxy_id, Some(nproxy));
    }

    #[test]
    fn restrict_needs_edit_rights_in_the_restricted_group() {
        let (s, team, _) = restricted_setup();
        let g = s
            .insert(
                team,
                &Group {
                    label: "Prod".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        // A group id that isn't one of ours.
        let plan = restrict_plan(&s, g, Some(Uuid::new_v4())).unwrap();
        assert!(
            plan.blocked
                .iter()
                .any(|b| b.reason == Blocker::TargetReadOnly)
        );
        assert!(restrict_apply(&s, g, Uuid::new_v4()).is_err());
        assert!(s.get::<Group>(g).unwrap().is_some());
    }

    fn cluster(s: &Store, v: Uuid, label: &str, group: Option<Uuid>, via: Option<Uuid>) -> Uuid {
        s.insert(
            v,
            &Cluster {
                label: label.into(),
                source: labterm_core::model::CLUSTER_SOURCE_API.into(),
                server: "https://k8s.example.com:6443".into(),
                auth: labterm_core::model::CLUSTER_AUTH_TOKEN.into(),
                token: Some("tok".into()),
                host_id: via,
                group_id: group,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn clusters_move_with_their_group() {
        let (s, personal, team) = setup();
        let g = group(&s, personal, "Lab", None);
        let sub = group(&s, personal, "Kube", Some(g));
        let bastion = host(&s, personal, "bastion", Some(g), "pw");
        let outside = host(&s, personal, "outside", None, "pw");
        let c1 = cluster(&s, personal, "k3s", Some(sub), Some(bastion));
        let c2 = cluster(&s, personal, "eks", Some(g), Some(outside));

        let r = req(vec![g], vec![], team, TransferMode::Move);
        let p = plan(&s, &r).unwrap();
        assert!(p.blocked.is_empty(), "{:?}", p.blocked);
        assert_eq!(p.clusters, 2);
        let out = apply(&s, &r).unwrap();
        assert!(s.get::<Cluster>(c1).unwrap().is_none());
        assert!(s.get::<Cluster>(c2).unwrap().is_none());

        let new_sub = out.groups.iter().find(|x| x.from == sub).unwrap().to;
        let new_g = out.groups.iter().find(|x| x.from == g).unwrap().to;
        let new_bastion = out.hosts.iter().find(|x| x.from == bastion).unwrap().to;
        let moved: Vec<Entity<Cluster>> = s.list(Some(team)).unwrap();
        assert_eq!(moved.len(), 2);
        let k3s = moved.iter().find(|c| c.data.label == "k3s").unwrap();
        assert_eq!(k3s.data.group_id, Some(new_sub));
        assert_eq!(k3s.data.host_id, Some(new_bastion));
        assert_eq!(k3s.data.token.as_deref(), Some("tok"));
        let eks = moved.iter().find(|c| c.data.label == "eks").unwrap();
        assert_eq!(eks.data.group_id, Some(new_g));
        // Its SSH host stayed in the personal vault: the link is dropped.
        assert_eq!(eks.data.host_id, None);
    }

    #[test]
    fn clusters_copy_without_credentials() {
        let (s, personal, team) = setup();
        let g = group(&s, personal, "Lab", None);
        let c = cluster(&s, personal, "k3s", Some(g), None);
        let mut r = req(vec![g], vec![], team, TransferMode::Copy);
        r.with_credentials = false;
        apply(&s, &r).unwrap();
        assert!(s.get::<Cluster>(c).unwrap().is_some());
        let copied: Vec<Entity<Cluster>> = s.list(Some(team)).unwrap();
        assert_eq!(copied.len(), 1);
        assert_eq!(copied[0].data.token, None);
    }

    fn web_link(s: &Store, v: Uuid, label: &str, group: Option<Uuid>, via: &[Uuid]) -> Uuid {
        let mut routes = vec![WebRoute {
            kind: labterm_proto::entities::WEB_ROUTE_DIRECT.into(),
            ..WebRoute::default()
        }];
        routes.extend(via.iter().map(|h| WebRoute {
            kind: labterm_proto::entities::WEB_ROUTE_SSH.into(),
            host_id: Some(*h),
            ..WebRoute::default()
        }));
        s.insert(
            v,
            &WebLinkItem {
                label: label.into(),
                url: "https://grafana.example.com/".into(),
                routes,
                group_id: group,
                ..WebLinkItem::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn web_links_move_with_their_group() {
        let (s, personal, team) = setup();
        let g = group(&s, personal, "Lab", None);
        let bastion = host(&s, personal, "bastion", Some(g), "pw");
        let outside = host(&s, personal, "outside", None, "pw");
        let w = web_link(&s, personal, "grafana", Some(g), &[outside, bastion]);

        let r = req(vec![g], vec![], team, TransferMode::Move);
        let p = plan(&s, &r).unwrap();
        assert!(p.blocked.is_empty(), "{:?}", p.blocked);
        assert_eq!(p.web_links, 1);
        let out = apply(&s, &r).unwrap();
        assert!(s.get::<WebLinkItem>(w).unwrap().is_none());
        let new_g = out.groups.iter().find(|x| x.from == g).unwrap().to;
        let new_bastion = out.hosts.iter().find(|x| x.from == bastion).unwrap().to;
        let moved: Vec<Entity<WebLinkItem>> = s.list(Some(team)).unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].data.group_id, Some(new_g));
        // Direct stays, the host left behind drops out, the moved one is relinked.
        let r = &moved[0].data.routes;
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].kind, "direct");
        assert_eq!(r[1].host_id, Some(new_bastion));
    }

    #[test]
    fn restrict_refuses_a_group_with_web_links() {
        let (s, team, c) = restricted_setup();
        let g = group(&s, team, "Prod", None);
        let w = web_link(&s, team, "grafana", Some(g), &[]);
        let p = restrict_plan(&s, g, Some(c)).unwrap();
        assert!(
            p.blocked
                .iter()
                .any(|b| b.reason == Blocker::WebLink && b.id == Some(w))
        );
        assert!(restrict_apply(&s, g, c).is_err());
        assert!(s.get::<WebLinkItem>(w).unwrap().is_some());
    }

    #[test]
    fn restrict_refuses_a_group_with_clusters() {
        let (s, team, c) = restricted_setup();
        let g = group(&s, team, "Prod", None);
        let k = cluster(&s, team, "k3s", Some(g), None);
        let p = restrict_plan(&s, g, Some(c)).unwrap();
        assert!(
            p.blocked
                .iter()
                .any(|b| b.reason == Blocker::Cluster && b.id == Some(k))
        );
        assert!(restrict_apply(&s, g, c).is_err());
        assert!(s.get::<Cluster>(k).unwrap().is_some());
    }

    #[test]
    fn a_cluster_cant_be_saved_into_a_restricted_group() {
        let (s, team, c) = restricted_setup();
        let g = group(&s, team, "Prod", None);
        let out = restrict_apply(&s, g, c).unwrap();
        let restricted = out.groups[0].to;
        let form = crate::clusters::ClusterForm {
            vault_id: Some(team),
            label: "k3s".into(),
            source: labterm_core::model::CLUSTER_SOURCE_API.into(),
            server: "https://k8s.example.com:6443".into(),
            group_id: Some(restricted),
            ..Default::default()
        };
        assert!(crate::clusters::save(&s, &form).is_err());
        let k = cluster(&s, team, "k3s", None, None);
        assert!(crate::items::move_to_group(&s, &[k], Some(restricted)).is_err());
        assert_eq!(s.require::<Cluster>(k).unwrap().data.group_id, None);
    }
}
