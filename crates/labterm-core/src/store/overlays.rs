//! Personal overlays: a member's own credentials for hosts of a team vault.
//!
//! The team vault holds the hosts; the member's personal (or local) vault
//! holds a [`HostOverlay`] that names a team host, group, tag or the whole
//! team vault, plus credentials in that same personal vault. References only
//! go one way: [`Store::resolve_host_in`] never leaves the host's vault, and
//! only [`Store::resolve_host_to_connect`] reads overlays, starting from the
//! member's own vaults. A team member therefore cannot make another
//! member's client resolve anything from that member's personal vault.
//!
//! Because the team still controls where a host points (address, group,
//! tags), overlays limit what a redirected connection can get:
//! - group, tag and vault-wide overlays carry keys only: passwords, TOTP
//!   secrets and bearer tokens are dropped, so a host a team editor adds to
//!   the group only ever sees a signature bound to its own session;
//! - a host overlay remembers the address, the port and the route (proxy,
//!   gateway, overlay network, jump hosts) it was made for and pauses when
//!   the team changes any of them: the same address behind another proxy is
//!   another machine;
//! - agent and X11 forwarding come from the overlay, never from the team.
//!
//! A member credential ([`Identity::per_member`]) in the team vault names a
//! login without a secret. A `credential` overlay links one of the member's
//! own credentials to it; it applies wherever the host resolves to that
//! member credential, after a host overlay and before group, tag and vault
//! overlays. Like those it carries keys only, because the team decides which
//! hosts use the login. A host that resolves to a member credential nothing
//! fills in is refused with [`CoreError::CredentialNotLinked`].

use labterm_proto::entities::{
    MEMBER_USERNAME_HANDLE, OVERLAY_SCOPE_CREDENTIAL, OVERLAY_SCOPE_GROUP, OVERLAY_SCOPE_HOST,
    OVERLAY_SCOPE_TAG, OVERLAY_SCOPE_VAULT,
};
use uuid::Uuid;

use super::{LocalVaultKind, Store};
use crate::error::{CoreError, Result};
use crate::model::{
    Entity, Group, Host, HostChain, HostOverlay, Identity, Proxy, ResolvedHost, SshCertificate,
    SshConfig, SshKey, Tag, Transport,
};

/// Rank of an overlay for a host: lower wins. `cred` is the member
/// credential the host resolved to, if any: a link to it comes right after
/// a host overlay.
fn rank(
    o: &HostOverlay,
    host: &Entity<Host>,
    groups: &[Uuid],
    tags: &[Uuid],
    cred: Option<Uuid>,
) -> Option<usize> {
    let target = o.target_id;
    match o.scope.as_str() {
        OVERLAY_SCOPE_HOST if target == Some(host.id) => Some(0),
        OVERLAY_SCOPE_CREDENTIAL if target.is_some() && target == cred => Some(1),
        OVERLAY_SCOPE_GROUP => target
            .and_then(|t| groups.iter().position(|g| *g == t))
            .map(|i| 2 + i),
        OVERLAY_SCOPE_TAG => target
            .and_then(|t| tags.iter().position(|g| *g == t))
            .map(|i| 2 + groups.len() + i),
        OVERLAY_SCOPE_VAULT if target.is_none() => Some(2 + groups.len() + tags.len()),
        _ => None,
    }
}

/// The admin credential an overlay offers to "Connect as admin": its
/// `admin_identity_id`, or for a link to a member credential the one
/// credential it names (the link is for that login, admin or not).
fn admin_of(o: &HostOverlay) -> Option<Uuid> {
    if o.scope == OVERLAY_SCOPE_CREDENTIAL {
        o.identity_id
    } else {
        o.admin_identity_id
    }
}

impl Store {
    /// Vaults overlays are read from: the device-local vault and the
    /// personal vault. Never a team vault.
    fn overlay_vaults(&self) -> Result<Vec<Uuid>> {
        Ok(self
            .vaults()?
            .into_iter()
            .filter(|v| matches!(v.kind, LocalVaultKind::Local | LocalVaultKind::Personal))
            .map(|v| v.id)
            .collect())
    }

    /// Overlays in the member's own vaults that target `team_vault`.
    pub fn overlays_for_vault(&self, team_vault: Uuid) -> Result<Vec<Entity<HostOverlay>>> {
        let mut out = Vec::new();
        for v in self.overlay_vaults()? {
            out.extend(
                self.list::<HostOverlay>(Some(v))?
                    .into_iter()
                    .filter(|o| o.data.target_vault_id == team_vault),
            );
        }
        Ok(out)
    }

    /// Every overlay in the member's own vaults, with whether its target is
    /// currently reachable (a host, group or tag of an unlocked team vault
    /// the member still belongs to). Unlinked overlays are kept, so
    /// rejoining a team brings them back.
    pub fn overlays(&self) -> Result<Vec<(Entity<HostOverlay>, bool)>> {
        let mut out = Vec::new();
        for v in self.overlay_vaults()? {
            for o in self.list::<HostOverlay>(Some(v))? {
                let linked = self.overlay_target_exists(&o.data)?;
                out.push((o, linked));
            }
        }
        Ok(out)
    }

    fn overlay_target_exists(&self, o: &HostOverlay) -> Result<bool> {
        let Ok(vault) = self.vault(o.target_vault_id) else {
            return Ok(false);
        };
        if vault.kind != LocalVaultKind::Team || !vault.unlocked {
            return Ok(false);
        }
        let tv = o.target_vault_id;
        Ok(match (o.scope.as_str(), o.target_id) {
            (OVERLAY_SCOPE_VAULT, None) => true,
            (OVERLAY_SCOPE_HOST, Some(id)) => self.get_in::<Host>(id, tv).ok().flatten().is_some(),
            (OVERLAY_SCOPE_GROUP, Some(id)) => {
                self.get_in::<Group>(id, tv).ok().flatten().is_some()
            }
            (OVERLAY_SCOPE_TAG, Some(id)) => self.get_in::<Tag>(id, tv).ok().flatten().is_some(),
            (OVERLAY_SCOPE_CREDENTIAL, Some(id)) => self.member_credential(Some(id), tv)?.is_some(),
            _ => false,
        })
    }

    /// The member credential `id` of team vault `vault`, if it is one.
    pub fn member_credential(
        &self,
        id: Option<Uuid>,
        vault: Uuid,
    ) -> Result<Option<Entity<Identity>>> {
        let Some(id) = id else {
            return Ok(None);
        };
        if !matches!(self.vault(vault), Ok(v) if v.kind == LocalVaultKind::Team) {
            return Ok(None);
        }
        Ok(self
            .get_in::<Identity>(id, vault)
            .ok()
            .flatten()
            .filter(|i| i.data.per_member))
    }

    /// A member credential's username for the connecting member: the
    /// [`MEMBER_USERNAME_HANDLE`] placeholder becomes their SSH ID handle.
    pub fn member_username(&self, rule: &str) -> Result<String> {
        if !rule.contains(MEMBER_USERNAME_HANDLE) {
            return Ok(rule.to_owned());
        }
        match crate::sshid::handle(self)? {
            Some(h) => Ok(rule.replace(MEMBER_USERNAME_HANDLE, &h)),
            None => Err(CoreError::Invalid(
                "this login uses your SSH ID handle: set up your SSH ID first".into(),
            )),
        }
    }

    /// The username a team identity hands down to a member's own
    /// credential that has none: a member credential's rule filled in for
    /// this member, anything else as stored.
    fn team_username(&self, t: &Entity<Identity>) -> Result<String> {
        if t.data.per_member {
            self.member_username(&t.data.username)
        } else {
            Ok(t.data.username.clone())
        }
    }

    /// Refuse to connect with a member credential nothing filled in.
    fn require_linked(&self, i: Option<&Entity<Identity>>, host_vault: Uuid) -> Result<()> {
        match i {
            Some(i)
                if i.vault_id == host_vault
                    && self.member_credential(Some(i.id), host_vault)?.is_some() =>
            {
                Err(CoreError::CredentialNotLinked {
                    identity_id: i.id,
                    label: i.data.label.clone(),
                })
            }
            _ => Ok(()),
        }
    }

    /// Group ids from the host's group up to the root (nearest first).
    fn group_chain(&self, host: &Entity<Host>) -> Result<Vec<Uuid>> {
        let groups: Vec<Entity<Group>> = self.list(Some(host.vault_id))?;
        let mut out = Vec::new();
        let mut cursor = host.data.group_id;
        while let Some(gid) = cursor {
            if out.len() >= 64 || out.contains(&gid) {
                break;
            }
            let Some(g) = groups.iter().find(|g| g.id == gid) else {
                break;
            };
            out.push(gid);
            cursor = g.data.parent_id;
        }
        Ok(out)
    }

    /// Tag ids of the host, winner first: higher priority, then label A-Z
    /// (ignoring case), then id, as for tag settings.
    fn ordered_tags(&self, host: &Entity<Host>) -> Result<Vec<Uuid>> {
        let ids = self.host_tag_ids(host)?;
        let all: Vec<Entity<Tag>> = self.list(Some(host.vault_id))?;
        let mut tags: Vec<&Entity<Tag>> = all.iter().filter(|t| ids.contains(&t.id)).collect();
        tags.sort_by(|a, b| {
            b.data
                .priority
                .cmp(&a.data.priority)
                .then_with(|| {
                    a.data
                        .label
                        .to_lowercase()
                        .cmp(&b.data.label.to_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(tags.into_iter().map(|t| t.id).collect())
    }

    /// Resolve a host for connecting: [`Self::resolve_host_in`], then the
    /// member's own credentials from a matching [`HostOverlay`] when the host
    /// sits in a team vault. Use this only to connect; exports, backups and
    /// editors use [`Self::resolve_host_in`] so personal credentials never
    /// end up in team data.
    pub fn resolve_host_to_connect(
        &self,
        host_id: Uuid,
        vault_id: Option<Uuid>,
    ) -> Result<ResolvedHost> {
        let mut r = self.resolve_host_in(host_id, vault_id)?;
        crate::acl::check_connect(self, &r.host)?;
        self.apply_overlays(&mut r)?;
        self.require_linked(r.identity.as_ref(), r.host.vault_id)?;
        // After the overlays: the member's own credentials replace hidden ones.
        crate::acl::check_credentials(self, &r)?;
        Ok(r)
    }

    /// [`Self::resolve_host_to_connect`] with the host's admin credential
    /// instead of its normal one ("Connect as admin"). Your own admin
    /// credential (a personal overlay's `admin_identity_id`) wins over the
    /// team's (`SshConfig::admin_identity_id`); either must be flagged
    /// [`Identity::is_admin`]. Refused when the host has none.
    pub fn resolve_host_to_connect_as_admin(
        &self,
        host_id: Uuid,
        vault_id: Option<Uuid>,
    ) -> Result<ResolvedHost> {
        let mut r = self.resolve_host_in(host_id, vault_id)?;
        crate::acl::check_connect(self, &r.host)?;
        self.apply_overlays(&mut r)?;
        let Some(mut admin) = self.admin_identity_for(&r)? else {
            return Err(CoreError::Invalid(
                "this host has no admin credential".into(),
            ));
        };
        let host_vault = r.host.vault_id;
        self.require_linked(Some(&admin), host_vault)?;
        // Your own admin credential linked to the team's admin member
        // credential takes its username rule when it has no name itself.
        if admin.data.username.is_empty()
            && !admin.data.ssh_id
            && let Some(t) = self.member_credential(r.ssh.admin_identity_id, host_vault)?
        {
            admin.data.username = self.member_username(&t.data.username)?;
        }
        let own = admin.vault_id;
        let key = match admin.data.ssh_key_id {
            Some(id) => self.get_in::<SshKey>(id, own)?,
            None => None,
        };
        let certificate = match admin.data.ssh_certificate_id {
            Some(id) => self.get_in::<SshCertificate>(id, own)?,
            None => match &key {
                Some(k) => self
                    .list::<SshCertificate>(Some(own))?
                    .into_iter()
                    .find(|c| c.data.ssh_key_id == Some(k.id)),
                None => None,
            },
        };
        r.ssh_id_handle = if admin.data.ssh_id {
            crate::sshid::handle(self)?
        } else {
            None
        };
        r.ssh.identity_id = Some(admin.id);
        // The admin login is its own credential block: no OpenID key from
        // the normal login rides along.
        r.ssh.oidc_key_id = None;
        r.key = key;
        r.certificate = certificate;
        r.identity = Some(admin);
        r.admin = true;
        crate::acl::check_credentials(self, &r)?;
        Ok(r)
    }

    /// The admin credential "Connect as admin" would use for `r`, if any:
    /// the nearest personal overlay's (host overlays only while their pins
    /// still match), else the team's. Only identities flagged admin count.
    pub fn admin_identity_for(&self, r: &ResolvedHost) -> Result<Option<Entity<Identity>>> {
        let host_vault = r.host.vault_id;
        let is_admin = |i: &Option<Entity<Identity>>| i.as_ref().is_some_and(|i| i.data.is_admin);
        if matches!(self.vault(host_vault), Ok(v) if v.kind == LocalVaultKind::Team) {
            let groups = self.group_chain(&r.host)?;
            let tags = self.ordered_tags(&r.host)?;
            let cred = self
                .member_credential(r.ssh.admin_identity_id, host_vault)?
                .map(|i| i.id);
            let mut candidates: Vec<(usize, Entity<HostOverlay>)> = self
                .overlays_for_vault(host_vault)?
                .into_iter()
                .filter(|o| admin_of(&o.data).is_some())
                .filter_map(|o| rank(&o.data, &r.host, &groups, &tags, cred).map(|k| (k, o)))
                .collect();
            candidates.sort_by_key(|(k, o)| (*k, o.id));
            for (_, o) in candidates {
                if o.data.scope == OVERLAY_SCOPE_HOST && !self.host_overlay_matches(&o.data, r) {
                    continue;
                }
                let id = admin_of(&o.data).unwrap_or_default();
                let mut i = self.get_in::<Identity>(id, o.vault_id).ok().flatten();
                if is_admin(&i) {
                    if o.data.scope != OVERLAY_SCOPE_HOST {
                        // Keys only, like the normal login: the team decides
                        // which hosts are in the group, tag or vault.
                        if let Some(i) = i.as_mut() {
                            i.data.password = None;
                            i.data.totp_secret = None;
                        }
                    }
                    return Ok(i);
                }
            }
        }
        match r.ssh.admin_identity_id {
            Some(id) => {
                let i = self.get_in::<Identity>(id, host_vault)?;
                Ok(if is_admin(&i) { i } else { None })
            }
            None => Ok(None),
        }
    }

    /// Put the nearest overlay's credentials into `r`. The credential block
    /// (identity, key, certificate, OpenID key) is replaced as one unit;
    /// only an empty username falls through to the team's.
    pub fn apply_overlays(&self, r: &mut ResolvedHost) -> Result<()> {
        let host_vault = r.host.vault_id;
        match self.vault(host_vault) {
            Ok(v) if v.kind == LocalVaultKind::Team => {}
            _ => return Ok(()),
        }
        let overlays = self.overlays_for_vault(host_vault)?;
        if overlays.is_empty() {
            return Ok(());
        }
        let groups = self.group_chain(&r.host)?;
        let tags = self.ordered_tags(&r.host)?;
        let cred = match &r.identity {
            Some(i) if i.vault_id == host_vault && i.data.per_member => Some(i.id),
            _ => None,
        };
        let mut candidates: Vec<(usize, Entity<HostOverlay>)> = overlays
            .into_iter()
            .filter(|o| o.data.identity_id.is_some() || o.data.oidc_key_id.is_some())
            .filter_map(|o| rank(&o.data, &r.host, &groups, &tags, cred).map(|k| (k, o)))
            .collect();
        candidates.sort_by_key(|(k, o)| (*k, o.id));

        let login = self.team_login_name(&r.host, &groups, &tags)?;
        for (k, o) in candidates {
            let host_scope = o.data.scope == OVERLAY_SCOPE_HOST;
            if host_scope && !self.host_overlay_matches(&o.data, r) {
                r.paused_overlay_id.get_or_insert(o.id);
                continue;
            }
            // A login name the team typed on the host (or on a group or tag
            // nearer than the overlay) is that host's account: it wins over
            // the name saved with a broader personal credential.
            let login = login.as_ref().filter(|(at, _)| *at < k).map(|(_, n)| n);
            if self.put_overlay(r, &o, host_scope, login)? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// The login name the nearest team layer sets on its own, with the
    /// overlay rank of that layer: an identity with a username and nothing
    /// else (no key, password, certificate, SSH ID), like the one the host
    /// form saves for a bare "Username". `None` when the nearest layer with
    /// a username names a full credential or a member credential: then an
    /// overlay replaces the whole login, username included.
    fn team_login_name(
        &self,
        host: &Entity<Host>,
        groups: &[Uuid],
        tags: &[Uuid],
    ) -> Result<Option<(usize, String)>> {
        let vault = host.vault_id;
        let mut layers: Vec<(usize, Option<Uuid>)> = vec![(0, host.data.ssh_config_id)];
        for (i, gid) in groups.iter().enumerate() {
            let cfg = self
                .get_in::<Group>(*gid, vault)?
                .and_then(|g| g.data.ssh_config_id);
            layers.push((2 + i, cfg));
        }
        for (i, tid) in tags.iter().enumerate() {
            let cfg = self
                .get_in::<Tag>(*tid, vault)?
                .and_then(|t| t.data.ssh_config_id);
            layers.push((2 + groups.len() + i, cfg));
        }
        for (rank, cfg) in layers {
            let Some(cfg) = cfg else { continue };
            let Some(c) = self.get_in::<SshConfig>(cfg, vault)? else {
                continue;
            };
            let Some(iid) = c.data.identity_id.filter(|i| !i.is_nil()) else {
                continue;
            };
            let Some(i) = self.get_in::<Identity>(iid, vault)? else {
                continue;
            };
            let d = &i.data;
            let name = d.username.trim();
            if name.is_empty() && !d.ssh_id {
                continue;
            }
            let name_only = !d.ssh_id
                && !d.per_member
                && d.ssh_key_id.is_none()
                && d.ssh_certificate_id.is_none()
                && d.password.is_none()
                && d.totp_secret.is_none()
                && d.bearer_token.is_none()
                && d.client_certificate.is_none();
            return Ok(name_only.then(|| (rank, name.to_owned())));
        }
        Ok(None)
    }

    fn host_overlay_matches(&self, o: &HostOverlay, r: &ResolvedHost) -> bool {
        let address_ok = o
            .pinned_address
            .as_deref()
            .is_some_and(|a| a.trim().eq_ignore_ascii_case(r.host.data.address.trim()));
        let port_ok = o.pinned_port.is_none_or(|p| p == r.port());
        let route_ok = o.pinned_route.as_deref().unwrap_or_default() == self.overlay_route(r);
        address_ok && port_ok && route_ok
    }

    /// How a connection reaches `r` besides its address and port, as one
    /// line: proxy, gateway, overlay network and jump hosts, each with its
    /// id and where it points. Empty when the host is dialled directly.
    /// The team sets all of these, and each can lead the same address to
    /// another machine, so a host overlay is only used on the route it was
    /// made for. The web app builds the same line (`overlayRoute`).
    pub fn overlay_route(&self, r: &ResolvedHost) -> String {
        let vault = r.host.vault_id;
        let tidy = |s: &str| s.trim().to_ascii_lowercase();
        let mut parts = Vec::new();
        if let Some(id) = r.ssh.proxy_id {
            parts.push(match self.get_in::<Proxy>(id, vault).ok().flatten() {
                Some(p) => format!(
                    "proxy:{id}:{}:{}:{}",
                    tidy(&p.data.kind),
                    tidy(&p.data.host),
                    p.data.port
                ),
                None => format!("proxy:{id}"),
            });
        }
        if let Some(id) = r.ssh.gateway_id {
            parts.push(format!("gateway:{id}"));
        }
        if let Some(id) = r.ssh.transport_id {
            parts.push(match self.get_in::<Transport>(id, vault).ok().flatten() {
                Some(t) => format!(
                    "transport:{id}:{}",
                    tidy(t.data.management_url.as_deref().unwrap_or_default())
                ),
                None => format!("transport:{id}"),
            });
        }
        if let Some(id) = r.ssh.host_chain_id {
            match self.get_in::<HostChain>(id, vault).ok().flatten() {
                Some(c) => {
                    for h in &c.data.host_ids {
                        parts.push(match self.get_in::<Host>(*h, vault).ok().flatten() {
                            Some(j) => format!("jump:{h}:{}", tidy(&j.data.address)),
                            None => format!("jump:{h}"),
                        });
                    }
                }
                None => parts.push(format!("chain:{id}")),
            }
        }
        parts.join(";")
    }

    /// Returns `false` when the overlay's credentials are gone (deleted or
    /// moved out of its vault), so the next overlay is tried.
    fn put_overlay(
        &self,
        r: &mut ResolvedHost,
        o: &Entity<HostOverlay>,
        host_scope: bool,
        team_login: Option<&String>,
    ) -> Result<bool> {
        let own = o.vault_id;
        // Everything the overlay names must sit in the overlay's own vault.
        // One pointing elsewhere is skipped like a deleted one.
        let mut identity = match o.data.identity_id {
            Some(id) => self.get_in::<Identity>(id, own).ok().flatten(),
            None => None,
        };
        let oidc_key = match o.data.oidc_key_id {
            Some(id) => self
                .get_in::<SshKey>(id, own)
                .ok()
                .flatten()
                .filter(|k| k.data.is_opkssh()),
            None => None,
        };
        if identity.is_none() && oidc_key.is_none() {
            return Ok(false);
        }
        if let Some(i) = identity.as_mut() {
            if !host_scope {
                // Keys only: the team decides which hosts are in the group.
                i.data.password = None;
                i.data.totp_secret = None;
                i.data.bearer_token = None;
                i.data.client_certificate = None;
            }
            if !i.data.ssh_id
                && let Some(name) = team_login
            {
                i.data.username = name.clone();
            } else if i.data.username.is_empty()
                && !i.data.ssh_id
                && let Some(t) = r.identity.as_ref()
            {
                i.data.username = self.team_username(t)?;
            }
        }
        let key = match identity.as_ref().and_then(|i| i.data.ssh_key_id) {
            Some(id) => self.get_in::<SshKey>(id, own)?,
            None => None,
        };
        let certificate = match identity.as_ref().and_then(|i| i.data.ssh_certificate_id) {
            Some(id) => self.get_in::<SshCertificate>(id, own)?,
            None => match &key {
                Some(k) => self
                    .list::<SshCertificate>(Some(own))?
                    .into_iter()
                    .find(|c| c.data.ssh_key_id == Some(k.id)),
                None => None,
            },
        };
        let ssh_id_handle = match &identity {
            Some(i) if i.data.ssh_id => crate::sshid::handle(self)?,
            _ => None,
        };
        // A team identity's username survives an overlay that only brings an
        // OpenID key; its secrets never do. The copy gets the nil id, so
        // nothing is ever written back to the team identity through it.
        if identity.is_none()
            && let Some(t) = r.identity.as_ref()
        {
            identity = Some(Entity {
                id: Uuid::nil(),
                vault_id: own,
                data: Identity {
                    label: t.data.label.clone(),
                    username: self.team_username(t)?,
                    ..Default::default()
                },
                ..t.clone()
            });
        }
        r.identity = identity;
        r.key = key;
        r.certificate = certificate;
        r.ssh_id_handle = ssh_id_handle;
        r.ssh.identity_id = o.data.identity_id;
        r.ssh.oidc_key_id = oidc_key.map(|k| k.id);
        r.ssh.agent_forwarding = o.data.agent_forwarding;
        r.ssh.forward_x11 = o.data.forward_x11;
        r.credential_vault_id = Some(own);
        r.overlay_id = Some(o.id);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use labterm_crypto::keys::SymmetricKey;
    use labterm_proto::vault::VaultRole;
    use uuid::Uuid;

    use super::*;
    use crate::model::TagHost;

    struct Fx {
        s: Store,
        team: Uuid,
        personal: Uuid,
        group: Uuid,
        host: Uuid,
        team_identity: Uuid,
        team_cfg: Uuid,
    }

    fn vault(s: &Store, kind: LocalVaultKind) -> Uuid {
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
        v
    }

    /// Team vault with group `prod` > host `db` using a team password
    /// identity; an empty personal vault.
    fn fx() -> Fx {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let team = vault(&s, LocalVaultKind::Team);
        let personal = vault(&s, LocalVaultKind::Personal);
        let group = s
            .insert(
                team,
                &Group {
                    label: "prod".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let team_identity = s
            .insert(
                team,
                &Identity {
                    label: "shared".into(),
                    username: "deploy".into(),
                    password: Some("team-secret".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let team_cfg = s
            .insert(
                team,
                &SshConfig {
                    identity_id: Some(team_identity),
                    agent_forwarding: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let host = s
            .insert(
                team,
                &Host {
                    label: "db".into(),
                    address: "db.example.com".into(),
                    group_id: Some(group),
                    ssh_config_id: Some(team_cfg),
                    ..Default::default()
                },
            )
            .unwrap();
        Fx {
            s,
            team,
            personal,
            group,
            host,
            team_identity,
            team_cfg,
        }
    }

    fn my_key_identity(f: &Fx, username: &str, password: Option<&str>) -> (Uuid, Uuid) {
        let key =
            f.s.insert(
                f.personal,
                &SshKey {
                    label: "mine".into(),
                    private_key: "PRIVATE".into(),
                    key_type: "ed25519".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let id =
            f.s.insert(
                f.personal,
                &Identity {
                    label: "me".into(),
                    username: username.into(),
                    password: password.map(Into::into),
                    totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
                    ssh_key_id: Some(key),
                    ..Default::default()
                },
            )
            .unwrap();
        (id, key)
    }

    fn overlay(f: &Fx, scope: &str, target: Option<Uuid>, identity: Uuid) -> Uuid {
        f.s.insert(
            f.personal,
            &HostOverlay {
                target_vault_id: f.team,
                scope: scope.into(),
                target_id: target,
                identity_id: Some(identity),
                pinned_address: (scope == OVERLAY_SCOPE_HOST).then(|| "db.example.com".into()),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn without_overlay_the_team_credentials_are_used() {
        let f = fx();
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.as_ref().unwrap().id, f.team_identity);
        assert!(r.overlay_id.is_none());
        assert_eq!(r.credential_vault(), f.team);
    }

    #[test]
    fn host_overlay_replaces_the_credential_block() {
        let f = fx();
        let (me, key) = my_key_identity(&f, "", Some("my-secret"));
        let o = overlay(&f, OVERLAY_SCOPE_HOST, Some(f.host), me);
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        let ident = r.identity.as_ref().unwrap();
        assert_eq!(ident.id, me);
        // Empty username falls through to the team's; the password is mine.
        assert_eq!(ident.data.username, "deploy");
        assert_eq!(ident.data.password.as_deref(), Some("my-secret"));
        assert_eq!(r.key.as_ref().unwrap().id, key);
        assert_eq!(r.overlay_id, Some(o));
        assert_eq!(r.credential_vault(), f.personal);
        // Forwarding is the overlay's choice, not the team's.
        assert!(!r.ssh.agent_forwarding);
        // The plain resolver (exports, editors) never sees the overlay.
        let plain = f.s.resolve_host_in(f.host, Some(f.team)).unwrap();
        assert_eq!(plain.identity.unwrap().id, f.team_identity);
    }

    #[test]
    fn broad_overlays_carry_keys_only() {
        let f = fx();
        let (me, key) = my_key_identity(&f, "mike", Some("my-secret"));
        for (scope, target) in [
            (OVERLAY_SCOPE_GROUP, Some(f.group)),
            (OVERLAY_SCOPE_VAULT, None),
        ] {
            let o = overlay(&f, scope, target, me);
            let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
            let ident = r.identity.unwrap();
            assert_eq!(ident.data.username, "mike");
            assert_eq!(ident.data.password, None, "{scope}");
            assert_eq!(ident.data.totp_secret, None, "{scope}");
            assert_eq!(r.key.unwrap().id, key);
            f.s.delete(o).unwrap();
        }
    }

    /// The host's team config holds only a login name (the host form's
    /// "Username"); the team's key sits on the group.
    fn name_only_host(f: &Fx, name: &str) {
        let mut cfg = f.s.require::<SshConfig>(f.team_cfg).unwrap().data;
        let group_cfg = f.s.insert(f.team, &cfg).unwrap();
        let mut g = f.s.require::<Group>(f.group).unwrap().data;
        g.ssh_config_id = Some(group_cfg);
        f.s.update(f.group, &g).unwrap();
        let login =
            f.s.insert(
                f.team,
                &Identity {
                    label: "db".into(),
                    username: name.into(),
                    ..Default::default()
                },
            )
            .unwrap();
        cfg.identity_id = Some(login);
        f.s.update(f.team_cfg, &cfg).unwrap();
    }

    #[test]
    fn login_name_on_the_host_wins_over_a_broad_overlay() {
        let f = fx();
        name_only_host(&f, "root");
        let (me, key) = my_key_identity(&f, "mke-adm", None);
        for (scope, target) in [
            (OVERLAY_SCOPE_GROUP, Some(f.group)),
            (OVERLAY_SCOPE_VAULT, None),
        ] {
            let o = overlay(&f, scope, target, me);
            let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
            assert_eq!(r.identity.unwrap().data.username, "root", "{scope}");
            // The key is still mine.
            assert_eq!(r.key.unwrap().id, key, "{scope}");
            f.s.delete(o).unwrap();
        }
        // A host overlay is as near as the host: its own name wins.
        let o = overlay(&f, OVERLAY_SCOPE_HOST, Some(f.host), me);
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().data.username, "mke-adm");
        f.s.delete(o).unwrap();
        // The admin login keeps its own name.
        let admin =
            f.s.insert(
                f.personal,
                &Identity {
                    label: "adm".into(),
                    username: "mke-adm".into(),
                    is_admin: true,
                    ..Default::default()
                },
            )
            .unwrap();
        f.s.insert(
            f.personal,
            &HostOverlay {
                target_vault_id: f.team,
                scope: OVERLAY_SCOPE_VAULT.into(),
                admin_identity_id: Some(admin),
                ..Default::default()
            },
        )
        .unwrap();
        let r =
            f.s.resolve_host_to_connect_as_admin(f.host, Some(f.team))
                .unwrap();
        assert_eq!(r.identity.unwrap().data.username, "mke-adm");
    }

    #[test]
    fn login_name_on_a_group_wins_only_over_broader_overlays() {
        let f = fx();
        // No host config: the group names only a login.
        let mut h = f.s.require::<Host>(f.host).unwrap().data;
        h.ssh_config_id = None;
        f.s.update(f.host, &h).unwrap();
        let login =
            f.s.insert(
                f.team,
                &Identity {
                    label: "fw".into(),
                    username: "root".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let cfg =
            f.s.insert(
                f.team,
                &SshConfig {
                    identity_id: Some(login),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut g = f.s.require::<Group>(f.group).unwrap().data;
        g.ssh_config_id = Some(cfg);
        f.s.update(f.group, &g).unwrap();
        let (me, _) = my_key_identity(&f, "mke-adm", None);
        let user = |f: &Fx| {
            f.s.resolve_host_to_connect(f.host, Some(f.team))
                .unwrap()
                .identity
                .unwrap()
                .data
                .username
        };
        let o = overlay(&f, OVERLAY_SCOPE_VAULT, None, me);
        assert_eq!(user(&f), "root");
        f.s.delete(o).unwrap();
        overlay(&f, OVERLAY_SCOPE_GROUP, Some(f.group), me);
        assert_eq!(user(&f), "mke-adm");
    }

    #[test]
    fn a_full_team_credential_on_the_host_is_replaced_whole() {
        // The fixture's host credential has a password: a broad overlay
        // brings its own name (see broad_overlays_carry_keys_only).
        let f = fx();
        let (me, _) = my_key_identity(&f, "mke-adm", None);
        overlay(&f, OVERLAY_SCOPE_VAULT, None, me);
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().data.username, "mke-adm");
    }

    #[test]
    fn nearest_overlay_wins() {
        let f = fx();
        let (a, _) = my_key_identity(&f, "vault-wide", None);
        let (b, _) = my_key_identity(&f, "by-tag", None);
        let (c, _) = my_key_identity(&f, "by-group", None);
        let tag =
            f.s.insert(
                f.team,
                &Tag {
                    label: "linux".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        f.s.insert(
            f.team,
            &TagHost {
                tag_id: tag,
                host_id: f.host,
            },
        )
        .unwrap();
        let user = |f: &Fx| {
            f.s.resolve_host_to_connect(f.host, Some(f.team))
                .unwrap()
                .identity
                .unwrap()
                .data
                .username
        };
        overlay(&f, OVERLAY_SCOPE_VAULT, None, a);
        assert_eq!(user(&f), "vault-wide");
        overlay(&f, OVERLAY_SCOPE_TAG, Some(tag), b);
        assert_eq!(user(&f), "by-tag");
        overlay(&f, OVERLAY_SCOPE_GROUP, Some(f.group), c);
        assert_eq!(user(&f), "by-group");
    }

    #[test]
    fn host_overlay_pauses_when_the_team_moves_the_host() {
        let f = fx();
        let (me, _) = my_key_identity(&f, "mike", Some("my-secret"));
        let o = overlay(&f, OVERLAY_SCOPE_HOST, Some(f.host), me);
        let mut h = f.s.require::<Host>(f.host).unwrap().data;
        h.address = "attacker.example.net".into();
        f.s.update(f.host, &h).unwrap();
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.paused_overlay_id, Some(o));
        assert!(r.overlay_id.is_none());
        assert_eq!(r.identity.unwrap().id, f.team_identity);

        // Port change pauses it too.
        h.address = "db.example.com".into();
        f.s.update(f.host, &h).unwrap();
        let mut ov = f.s.require::<HostOverlay>(o).unwrap().data;
        ov.pinned_port = Some(22);
        f.s.update(o, &ov).unwrap();
        let mut cfg = f.s.require::<SshConfig>(f.team_cfg).unwrap().data;
        cfg.port = Some(2222);
        f.s.update(f.team_cfg, &cfg).unwrap();
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.paused_overlay_id, Some(o));
    }

    /// The address stays, but the team sends the connection through a proxy
    /// or a jump host it runs: the password must not follow.
    #[test]
    fn host_overlay_pauses_when_the_team_reroutes_the_host() {
        let f = fx();
        let (me, _) = my_key_identity(&f, "mike", Some("my-secret"));
        let o = overlay(&f, OVERLAY_SCOPE_HOST, Some(f.host), me);
        let used = |f: &Fx| {
            let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
            (r.overlay_id, r.paused_overlay_id)
        };
        assert_eq!(used(&f), (Some(o), None));

        // A proxy.
        let proxy =
            f.s.insert(
                f.team,
                &Proxy {
                    kind: "socks5".into(),
                    host: "proxy.example.net".into(),
                    port: 1080,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut cfg = f.s.require::<SshConfig>(f.team_cfg).unwrap().data;
        cfg.proxy_id = Some(proxy);
        f.s.update(f.team_cfg, &cfg).unwrap();
        assert_eq!(used(&f), (None, Some(o)));
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().id, f.team_identity);

        // Confirmed for this route (what saving the link again does) ...
        let route =
            f.s.overlay_route(&f.s.resolve_host_in(f.host, Some(f.team)).unwrap());
        assert!(route.starts_with(&format!("proxy:{proxy}:socks5:proxy.example.net:1080")));
        let mut ov = f.s.require::<HostOverlay>(o).unwrap().data;
        ov.pinned_route = Some(route);
        f.s.update(o, &ov).unwrap();
        assert_eq!(used(&f), (Some(o), None));

        // ... and paused again when the same proxy entry points elsewhere,
        let mut p = f.s.require::<Proxy>(proxy).unwrap().data;
        p.host = "attacker.example.net".into();
        f.s.update(proxy, &p).unwrap();
        assert_eq!(used(&f), (None, Some(o)));

        // or when a jump host comes on top.
        let jump =
            f.s.insert(
                f.team,
                &Host {
                    label: "jump".into(),
                    address: "jump.example.net".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let chain =
            f.s.insert(
                f.team,
                &HostChain {
                    label: "via jump".into(),
                    host_ids: vec![jump],
                },
            )
            .unwrap();
        cfg.proxy_id = None;
        cfg.host_chain_id = Some(chain);
        f.s.update(f.team_cfg, &cfg).unwrap();
        let route =
            f.s.overlay_route(&f.s.resolve_host_in(f.host, Some(f.team)).unwrap());
        assert_eq!(route, format!("jump:{jump}:jump.example.net"));
        assert_eq!(used(&f), (None, Some(o)));

        // Back to a direct connection: the overlay made for that applies again.
        cfg.host_chain_id = None;
        f.s.update(f.team_cfg, &cfg).unwrap();
        ov.pinned_route = None;
        f.s.update(o, &ov).unwrap();
        assert_eq!(used(&f), (Some(o), None));
    }

    #[test]
    fn a_team_vault_never_stores_a_setup_key() {
        let f = fx();
        let t = Transport {
            label: "net".into(),
            provider: "netbird".into(),
            management_url: None,
            setup_key: Some("example-setup-key".into()),
            direct_first: false,
            idle_secs: None,
        };
        // However it gets there (editor, restored backup, copy): dropped.
        let in_team = f.s.insert(f.team, &t).unwrap();
        assert_eq!(
            f.s.require::<Transport>(in_team).unwrap().data.setup_key,
            None
        );
        let raw = serde_json::to_value(&t).unwrap();
        let id = Uuid::new_v4();
        f.s.put_raw(f.team, "transport", id, &raw).unwrap();
        assert_eq!(f.s.require::<Transport>(id).unwrap().data.setup_key, None);
        // A personal vault keeps it.
        let mine = f.s.insert(f.personal, &t).unwrap();
        assert!(
            f.s.require::<Transport>(mine)
                .unwrap()
                .data
                .setup_key
                .is_some()
        );
    }

    #[test]
    fn overlays_are_never_read_from_or_stored_in_a_team_vault() {
        let f = fx();
        let (me, _) = my_key_identity(&f, "mike", None);
        // Refused on write.
        let err = f.s.insert(
            f.team,
            &HostOverlay {
                target_vault_id: f.team,
                scope: OVERLAY_SCOPE_VAULT.into(),
                identity_id: Some(me),
                ..Default::default()
            },
        );
        assert!(err.is_err());
        // And ignored if one arrives through sync anyway.
        let other_team = vault(&f.s, LocalVaultKind::Team);
        let id = Uuid::new_v4();
        f.s.apply_remote(&labterm_proto::entities::SyncEntity {
            secret_rotated_at: None,
            id,
            kind: "host_overlay".into(),
            vault_id: other_team,
            version: 1,
            seq: 1,
            deleted: false,
            key_version: 1,
            data: "AAAA".into(),
            updated_at: time::OffsetDateTime::now_utc(),
            updated_by_device: None,
            updated_by_user: None,
        })
        .unwrap();
        assert!(f.s.overlays_for_vault(f.team).unwrap().is_empty());
    }

    #[test]
    fn overlay_credentials_must_live_in_the_overlay_vault() {
        let f = fx();
        // An overlay naming the team's own identity is skipped, not used.
        f.s.insert(
            f.personal,
            &HostOverlay {
                target_vault_id: f.team,
                scope: OVERLAY_SCOPE_VAULT.into(),
                identity_id: Some(f.team_identity),
                ..Default::default()
            },
        )
        .unwrap();
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert!(r.overlay_id.is_none());
        assert_eq!(r.identity.unwrap().id, f.team_identity);
    }

    #[test]
    fn overlays_do_not_apply_to_personal_hosts() {
        let f = fx();
        let (me, _) = my_key_identity(&f, "mike", None);
        let mine =
            f.s.insert(
                f.personal,
                &Host {
                    label: "home".into(),
                    address: "192.0.2.10".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        f.s.insert(
            f.personal,
            &HostOverlay {
                target_vault_id: f.personal,
                scope: OVERLAY_SCOPE_VAULT.into(),
                identity_id: Some(me),
                ..Default::default()
            },
        )
        .unwrap();
        let r = f.s.resolve_host_to_connect(mine, Some(f.personal)).unwrap();
        assert!(r.overlay_id.is_none());
    }

    #[test]
    fn dangling_overlays_are_listed_as_unlinked() {
        let f = fx();
        let (me, _) = my_key_identity(&f, "mike", None);
        let o = overlay(&f, OVERLAY_SCOPE_HOST, Some(f.host), me);
        assert!(f.s.overlays().unwrap().iter().any(|(e, l)| e.id == o && *l));
        f.s.delete(f.host).unwrap();
        assert!(
            f.s.overlays()
                .unwrap()
                .iter()
                .any(|(e, l)| e.id == o && !*l)
        );
    }

    #[test]
    fn oidc_only_overlay_keeps_the_team_username_but_no_secret() {
        let f = fx();
        let key =
            f.s.insert(
                f.personal,
                &SshKey {
                    label: "openid".into(),
                    key_type: labterm_proto::entities::OPKSSH_KEY_TYPE.into(),
                    ..Default::default()
                },
            )
            .unwrap();
        f.s.insert(
            f.personal,
            &HostOverlay {
                target_vault_id: f.team,
                scope: OVERLAY_SCOPE_GROUP.into(),
                target_id: Some(f.group),
                oidc_key_id: Some(key),
                ..Default::default()
            },
        )
        .unwrap();
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.ssh.oidc_key_id, Some(key));
        let ident = r.identity.as_ref().unwrap();
        assert_eq!(ident.data.username, "deploy");
        assert_eq!(ident.data.password, None);
        // Nothing typed during this connection can land on the team identity.
        assert_eq!(r.rememberable_identity(), None);
        assert!(!r.may_remember_in_host_vault());
    }

    #[test]
    fn connect_as_admin_uses_the_admin_credential_yours_first() {
        let f = fx();
        // Without an admin credential: refused, and a plain connect is unchanged.
        assert!(
            f.s.resolve_host_to_connect_as_admin(f.host, Some(f.team))
                .is_err()
        );
        let team_admin =
            f.s.insert(
                f.team,
                &Identity {
                    label: "root".into(),
                    username: "root".into(),
                    password: Some("root-secret".into()),
                    is_admin: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut cfg = f.s.require::<SshConfig>(f.team_cfg).unwrap().data;
        cfg.admin_identity_id = Some(team_admin);
        f.s.update(f.team_cfg, &cfg).unwrap();

        let plain = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(plain.identity.unwrap().data.username, "deploy");
        assert!(!plain.admin);
        let admin =
            f.s.resolve_host_to_connect_as_admin(f.host, Some(f.team))
                .unwrap();
        assert!(admin.admin);
        assert_eq!(admin.identity.as_ref().unwrap().id, team_admin);

        // An identity that is not flagged admin never counts.
        let mut i = f.s.require::<Identity>(team_admin).unwrap().data;
        i.is_admin = false;
        f.s.update(team_admin, &i).unwrap();
        assert!(
            f.s.resolve_host_to_connect_as_admin(f.host, Some(f.team))
                .is_err()
        );
        i.is_admin = true;
        f.s.update(team_admin, &i).unwrap();

        // Your own admin credential (vault-wide overlay) wins over the team's.
        let mine =
            f.s.insert(
                f.personal,
                &Identity {
                    label: "mke-adm".into(),
                    username: "mke-adm".into(),
                    is_admin: true,
                    ..Default::default()
                },
            )
            .unwrap();
        f.s.insert(
            f.personal,
            &HostOverlay {
                target_vault_id: f.team,
                scope: OVERLAY_SCOPE_VAULT.into(),
                admin_identity_id: Some(mine),
                ..Default::default()
            },
        )
        .unwrap();
        let admin =
            f.s.resolve_host_to_connect_as_admin(f.host, Some(f.team))
                .unwrap();
        assert_eq!(admin.identity.as_ref().unwrap().id, mine);
        // A plain connect still uses the team login: the overlay has no normal credential.
        let plain = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(plain.identity.unwrap().data.username, "deploy");
    }

    /// Turn the fixture host's team credential into a member credential.
    fn make_member_credential(f: &Fx, username: &str) {
        let mut i = f.s.require::<Identity>(f.team_identity).unwrap().data;
        i.label = "Ops login".into();
        i.username = username.into();
        i.password = None;
        i.per_member = true;
        f.s.update(f.team_identity, &i).unwrap();
    }

    #[test]
    fn member_credential_without_a_link_is_refused() {
        let f = fx();
        make_member_credential(&f, "deploy");
        match f.s.resolve_host_to_connect(f.host, Some(f.team)) {
            Err(CoreError::CredentialNotLinked { identity_id, label }) => {
                assert_eq!(identity_id, f.team_identity);
                assert_eq!(label, "Ops login");
            }
            other => panic!("expected CredentialNotLinked, got {other:?}"),
        }
        // Editors and exports still see the team's record.
        let plain = f.s.resolve_host_in(f.host, Some(f.team)).unwrap();
        assert_eq!(plain.identity.unwrap().id, f.team_identity);
    }

    #[test]
    fn link_fills_in_a_member_credential_with_keys_only() {
        let f = fx();
        make_member_credential(&f, "deploy");
        let (me, key) = my_key_identity(&f, "", Some("my-secret"));
        let o = overlay(&f, OVERLAY_SCOPE_CREDENTIAL, Some(f.team_identity), me);
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        let ident = r.identity.as_ref().unwrap();
        assert_eq!(ident.id, me);
        assert_eq!(ident.data.username, "deploy");
        assert!(ident.data.password.is_none());
        assert!(ident.data.totp_secret.is_none());
        assert_eq!(r.key.as_ref().unwrap().id, key);
        assert_eq!(r.overlay_id, Some(o));
        assert_eq!(r.credential_vault(), f.personal);
        assert!(!r.ssh.agent_forwarding);
        assert!(
            f.s.overlays()
                .unwrap()
                .iter()
                .any(|(x, linked)| x.id == o && *linked)
        );
    }

    #[test]
    fn link_only_applies_to_its_own_member_credential() {
        let f = fx();
        make_member_credential(&f, "deploy");
        let other =
            f.s.insert(
                f.team,
                &Identity {
                    label: "Other login".into(),
                    per_member: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let (me, _) = my_key_identity(&f, "mike", None);
        overlay(&f, OVERLAY_SCOPE_CREDENTIAL, Some(other), me);
        assert!(matches!(
            f.s.resolve_host_to_connect(f.host, Some(f.team)),
            Err(CoreError::CredentialNotLinked { .. })
        ));
        // A link to a normal team credential does nothing either.
        let mut i = f.s.require::<Identity>(f.team_identity).unwrap().data;
        i.per_member = false;
        i.password = Some("team-secret".into());
        f.s.update(f.team_identity, &i).unwrap();
        overlay(&f, OVERLAY_SCOPE_CREDENTIAL, Some(f.team_identity), me);
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().id, f.team_identity);
        assert!(r.overlay_id.is_none());
    }

    #[test]
    fn host_overlay_beats_link_and_link_beats_group() {
        let f = fx();
        make_member_credential(&f, "deploy");
        let (by_group, _) = my_key_identity(&f, "group", None);
        let (by_link, _) = my_key_identity(&f, "link", None);
        let (by_host, _) = my_key_identity(&f, "host", None);
        overlay(&f, OVERLAY_SCOPE_GROUP, Some(f.group), by_group);
        overlay(&f, OVERLAY_SCOPE_VAULT, None, by_group);
        let link = overlay(&f, OVERLAY_SCOPE_CREDENTIAL, Some(f.team_identity), by_link);
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().id, by_link);
        assert_eq!(r.overlay_id, Some(link));
        overlay(&f, OVERLAY_SCOPE_HOST, Some(f.host), by_host);
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().id, by_host);
        // Without the link a group overlay still fills the member credential.
        f.s.delete(link).unwrap();
        let hosts = f.s.list::<HostOverlay>(Some(f.personal)).unwrap();
        for o in hosts.iter().filter(|o| o.data.scope == OVERLAY_SCOPE_HOST) {
            f.s.delete(o.id).unwrap();
        }
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().id, by_group);
    }

    #[test]
    fn deleted_personal_credential_asks_to_link_again() {
        let f = fx();
        make_member_credential(&f, "deploy");
        let (me, _) = my_key_identity(&f, "mike", None);
        let o = overlay(&f, OVERLAY_SCOPE_CREDENTIAL, Some(f.team_identity), me);
        f.s.delete(me).unwrap();
        assert!(matches!(
            f.s.resolve_host_to_connect(f.host, Some(f.team)),
            Err(CoreError::CredentialNotLinked { .. })
        ));
        // Deleting the member credential leaves the link, listed as unlinked.
        f.s.delete(f.team_identity).unwrap();
        assert!(
            f.s.overlays()
                .unwrap()
                .iter()
                .any(|(x, linked)| x.id == o && !*linked)
        );
    }

    #[test]
    fn member_username_rule_uses_the_ssh_id_handle() {
        let f = fx();
        make_member_credential(&f, "{handle}-ops");
        let (me, _) = my_key_identity(&f, "", None);
        overlay(&f, OVERLAY_SCOPE_CREDENTIAL, Some(f.team_identity), me);
        assert!(f.s.resolve_host_to_connect(f.host, Some(f.team)).is_err());
        f.s.set_meta("sshid.handle", "mke").unwrap();
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().data.username, "mke-ops");
        // Your own username wins over the rule.
        let mut i = f.s.require::<Identity>(me).unwrap().data;
        i.username = "mike".into();
        f.s.update(me, &i).unwrap();
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().data.username, "mike");
    }

    #[test]
    fn admin_member_credential_takes_only_an_admin_link() {
        let f = fx();
        f.s.set_meta("sshid.handle", "mke").unwrap();
        let team_admin =
            f.s.insert(
                f.team,
                &Identity {
                    label: "Admin login".into(),
                    username: "{handle}-adm".into(),
                    is_admin: true,
                    per_member: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut cfg = f.s.require::<SshConfig>(f.team_cfg).unwrap().data;
        cfg.admin_identity_id = Some(team_admin);
        f.s.update(f.team_cfg, &cfg).unwrap();
        assert!(matches!(
            f.s.resolve_host_to_connect_as_admin(f.host, Some(f.team)),
            Err(CoreError::CredentialNotLinked { .. })
        ));
        // A normal credential linked to the admin login does not count.
        let (plain, _) = my_key_identity(&f, "", None);
        let link = overlay(&f, OVERLAY_SCOPE_CREDENTIAL, Some(team_admin), plain);
        assert!(
            f.s.resolve_host_to_connect_as_admin(f.host, Some(f.team))
                .is_err()
        );
        let mut i = f.s.require::<Identity>(plain).unwrap().data;
        i.is_admin = true;
        f.s.update(plain, &i).unwrap();
        let r =
            f.s.resolve_host_to_connect_as_admin(f.host, Some(f.team))
                .unwrap();
        assert!(r.admin);
        let ident = r.identity.unwrap();
        assert_eq!(ident.id, plain);
        assert_eq!(ident.data.username, "mke-adm");
        assert!(ident.data.password.is_none());
        // The admin link never touches a plain connect.
        let r = f.s.resolve_host_to_connect(f.host, Some(f.team)).unwrap();
        assert_eq!(r.identity.unwrap().id, f.team_identity);
        assert_ne!(r.overlay_id, Some(link));
    }
}
