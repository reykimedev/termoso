// Own credentials on team hosts (personal overlays), as labterm-core's `store::overlays` and
// labterm-client's `overlays` do it. A `host_overlay` in the member's own vault names a team host,
// group, tag or the whole team vault and brings credentials from that same vault. References only
// go one way: `model.resolve` never leaves the host's vault, and only `resolveToConnect` reads
// overlays, starting from this browser's vault and a personal vault whose key we sealed ourselves.
// A `credential` link fills in a member credential (a team login without a secret, `per_member`)
// with one of the member's own: after a host link, before group, tag and vault links, keys only.
import * as acl from "./acl";
import { fail } from "./errors";
import {
  type Group,
  type Host,
  type Identity,
  type Resolved,
  type SshCertificate,
  type SshConfig,
  type SshKey,
  type Tag,
  resolve,
} from "./model";
import * as sshid from "./sshid";
import { type Ent, type Uuid, get, list, put, remove, require, s } from "./state";

export const OVERLAY_KIND = "host_overlay";

export type OverlayScope = "host" | "group" | "tag" | "vault" | "credential";

/** Placeholder in a member credential's username: the member's SSH ID handle. */
export const MEMBER_USERNAME_HANDLE = "{handle}";

export interface HostOverlay {
  label?: string;
  target_vault_id: Uuid;
  scope: OverlayScope;
  target_id?: Uuid | null;
  identity_id?: Uuid | null;
  /** The member's own admin credential: only "Connect as admin" uses it. */
  admin_identity_id?: Uuid | null;
  oidc_key_id?: Uuid | null;
  pinned_address?: string | null;
  pinned_port?: number | null;
  /** How the connection reached the host when the link was made; absent = dialled directly. */
  pinned_route?: string | null;
  agent_forwarding?: boolean;
  forward_x11?: boolean;
  [k: string]: unknown;
}

export interface ResolvedForConnect extends Resolved {
  /** The overlay whose credentials are used. */
  overlayId: Uuid | null;
  /** A host overlay that would apply but waits for the member to confirm a changed address. */
  pausedOverlayId: Uuid | null;
  /** Logged in with the admin credential ("Connect as admin"). */
  admin?: boolean;
}

/**
 * Vaults overlays are read from: this browser's vault and a personal vault whose key came sealed
 * with our own account key (a vault the server could have made up must not pick credentials).
 */
function ownVaults(): Set<Uuid> {
  return new Set(
    s()
      .vaults.filter((v) => v.kind === "local" || (v.kind === "personal" && v.key && v.key_self))
      .map((v) => v.id),
  );
}

const isTeam = (id: Uuid) => s().vaults.some((v) => v.id === id && v.kind === "team");

function overlaysFor(teamVaultId: Uuid): Ent<HostOverlay>[] {
  const own = ownVaults();
  return list<HostOverlay>(OVERLAY_KIND).filter(
    (o) => own.has(o.vaultId) && o.data.target_vault_id === teamVaultId,
  );
}

/** In the overlay's own vault, or nothing. */
function own<T>(id: Uuid | null | undefined, kind: string, vaultId: Uuid): Ent<T> | null {
  const e = get<T>(id, kind);
  return e?.vaultId === vaultId ? e : null;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function groupChain(host: Ent<Host>): Uuid[] {
  const groups = list<Group>("group", host.vaultId);
  const out: Uuid[] = [];
  let cursor = host.data.group_id ?? null;
  while (cursor && out.length < 64 && !out.includes(cursor)) {
    const g = groups.find((x) => x.id === cursor);
    if (!g) break;
    out.push(cursor);
    cursor = g.data.parent_id ?? null;
  }
  return out;
}

function orderedTags(host: Ent<Host>): Uuid[] {
  const ids = new Set(host.data.tag_ids ?? []);
  for (const l of list<{ host_id: Uuid; tag_id: Uuid }>("tag_host", host.vaultId))
    if (l.data.host_id === host.id) ids.add(l.data.tag_id);
  return list<Tag>("tag", host.vaultId)
    .filter((t) => ids.has(t.id))
    .sort(
      (a, b) =>
        (b.data.priority ?? 0) - (a.data.priority ?? 0) ||
        cmp(a.data.label.toLowerCase(), b.data.label.toLowerCase()) ||
        cmp(a.id, b.id),
    )
    .map((t) => t.id);
}

/** `cred` is the member credential the host resolved to: a link to it comes after a host link. */
function rank(
  o: HostOverlay,
  hostId: Uuid,
  groups: Uuid[],
  tags: Uuid[],
  cred: Uuid | null,
): number | null {
  const t = o.target_id ?? null;
  switch (o.scope) {
    case "host":
      return t === hostId ? 0 : null;
    case "credential":
      return t !== null && t === cred ? 1 : null;
    case "group": {
      const i = t ? groups.indexOf(t) : -1;
      return i < 0 ? null : 2 + i;
    }
    case "tag": {
      const i = t ? tags.indexOf(t) : -1;
      return i < 0 ? null : 2 + groups.length + i;
    }
    case "vault":
      return t === null ? 2 + groups.length + tags.length : null;
    default:
      return null;
  }
}

/** The member credential `id` of team vault `vaultId`, if it is one. */
export function memberCredential(id: Uuid | null | undefined, vaultId: Uuid): Ent<Identity> | null {
  if (!isTeam(vaultId)) return null;
  const i = own<Identity>(id, "identity", vaultId);
  return i?.data.per_member ? i : null;
}

/** A member credential's username for this member: `{handle}` becomes the SSH ID handle. */
export function memberUsername(rule: string): string {
  if (!rule.includes(MEMBER_USERNAME_HANDLE)) return rule;
  const h = sshid.handle();
  if (!h) fail("invalid", "this login uses your SSH ID handle: set up your SSH ID first");
  return rule.split(MEMBER_USERNAME_HANDLE).join(h);
}

const teamUsername = (t: Ent<Identity>) =>
  t.data.per_member ? memberUsername(t.data.username) : t.data.username;

/**
 * The login name the nearest team layer sets on its own (labterm-core `team_login_name`):
 * an identity with a username and nothing else, as the host form saves a bare "Username",
 * with that layer's overlay rank. Null when the nearest layer with a username names a full
 * or member credential: then an overlay replaces the whole login, username included.
 */
function teamLoginName(host: Ent<Host>, groups: Uuid[], tags: Uuid[]): [number, string] | null {
  const vaultId = host.vaultId;
  const cfgOf = (kind: string, id: Uuid) =>
    own<{ ssh_config_id?: Uuid | null }>(id, kind, vaultId)?.data.ssh_config_id ?? null;
  const layers: [number, Uuid | null][] = [
    [0, host.data.ssh_config_id ?? null],
    ...groups.map((g, i): [number, Uuid | null] => [2 + i, cfgOf("group", g)]),
    ...tags.map((t, i): [number, Uuid | null] => [2 + groups.length + i, cfgOf("tag", t)]),
  ];
  for (const [k, cfg] of layers) {
    const iid = own<SshConfig>(cfg, "ssh_config", vaultId)?.data.identity_id;
    const i = own<Identity>(iid, "identity", vaultId)?.data;
    if (!i) continue;
    const name = i.username.trim();
    if (!name && !i.ssh_id) continue;
    const nameOnly =
      !i.ssh_id &&
      !i.per_member &&
      !i.ssh_key_id &&
      !i.ssh_certificate_id &&
      !i.password &&
      !i.totp_secret &&
      !i.bearer_token &&
      !i.client_certificate;
    return nameOnly ? [k, name] : null;
  }
  return null;
}

/** Refuse to connect with a member credential nothing filled in. */
function requireLinked(i: Ent<Identity> | null, hostVault: Uuid) {
  if (i?.vaultId === hostVault && memberCredential(i.id, hostVault))
    fail("credential_not_linked", 'link your own credential to "{label}" to connect', {
      label: i.data.label,
    });
}

/**
 * Where a host's login comes from after links (labterm-client `hosts::credential_source`): the
 * credential, its vault and the team member credential it fills in; `unlinked` while a member
 * credential waits for your link.
 */
export function credentialSource(team: Resolved, connect: ResolvedForConnect) {
  const member = memberCredential(team.identity?.id, team.host.vaultId);
  const unlinked = !!member && connect.overlayId === null;
  const ident = connect.identity;
  const vaultId = ident?.vaultId ?? null;
  const v = s().vaults.find((x) => x.id === vaultId);
  if (!ident || !v) return { credential: null, unlinked };
  const nil = "00000000-0000-0000-0000-000000000000";
  return {
    credential: {
      label: ident.data.is_visible && ident.id !== nil ? ident.data.label : null,
      vaultId: v.id,
      vaultName: v.name,
      vaultKind: v.kind,
      memberLabel: member?.data.label ?? null,
    },
    unlinked,
  };
}

/** The admin credential a link offers: a credential link names exactly one. */
const adminOf = (o: HostOverlay) =>
  o.scope === "credential" ? (o.identity_id ?? null) : (o.admin_identity_id ?? null);

/** Trimmed, ASCII letters in lower case: what Rust's `trim().to_ascii_lowercase()` gives. */
const tidy = (v: string | null | undefined) =>
  (v ?? "").trim().replace(/[A-Z]/g, (c) => c.toLowerCase());

/**
 * How a connection reaches the host besides its address and port, as one line: proxy, gateway, VPN
 * network and jump hosts, each with its id and where it points. Empty when dialled directly. The
 * team sets all of these and each can lead the same address to another machine, so a host link is
 * only used on the route it was made for. Same line as labterm-core's `overlay_route`.
 */
export function overlayRoute(r: Resolved): string {
  const vault = r.host.vaultId;
  const inVault = <T>(id: Uuid, kind: string) => {
    const e = get<T>(id, kind);
    return e?.vaultId === vault ? e : null;
  };
  const parts: string[] = [];
  const { proxy_id, gateway_id, transport_id, host_chain_id } = r.ssh;
  if (proxy_id) {
    const p = inVault<{ kind: string; host: string; port: number }>(proxy_id, "proxy");
    parts.push(
      p
        ? `proxy:${proxy_id}:${tidy(p.data.kind)}:${tidy(p.data.host)}:${p.data.port}`
        : `proxy:${proxy_id}`,
    );
  }
  if (gateway_id) parts.push(`gateway:${gateway_id}`);
  if (transport_id) {
    const t = inVault<{ management_url?: string | null }>(transport_id, "transport");
    parts.push(
      t ? `transport:${transport_id}:${tidy(t.data.management_url)}` : `transport:${transport_id}`,
    );
  }
  if (host_chain_id) {
    const c = inVault<{ host_ids: Uuid[] }>(host_chain_id, "host_chain");
    if (!c) parts.push(`chain:${host_chain_id}`);
    else
      for (const h of c.data.host_ids) {
        const j = inVault<Host>(h, "host");
        parts.push(j ? `jump:${h}:${tidy(j.data.address)}` : `jump:${h}`);
      }
  }
  return parts.join(";");
}

function hostMatches(o: HostOverlay, r: Resolved): boolean {
  const address = (o.pinned_address ?? "").trim().toLowerCase();
  const port = r.ssh.port ?? 22;
  return (
    !!address &&
    address === r.host.data.address.trim().toLowerCase() &&
    (o.pinned_port == null || o.pinned_port === port) &&
    (o.pinned_route ?? "") === overlayRoute(r)
  );
}

/**
 * `resolve`, then the member's own credentials from the nearest overlay when the host sits in a
 * team vault: host, group chain (nearest first), tags (by priority), whole vault. The credential
 * block is replaced as one unit; group, tag and vault-wide overlays carry keys only; a host
 * overlay pauses when the team changed the address or port since it was made.
 */
export function resolveToConnect(hostId: Uuid): ResolvedForConnect {
  const r = applyOverlays(hostId);
  requireLinked(r.identity, r.host.vaultId);
  return r;
}

/**
 * The team's member credential connecting to `hostId` (as admin when `admin`) still waits for
 * your link for, or null (labterm-client `overlays::unlinked_for_host`).
 */
export function unlinkedForHost(hostId: Uuid, admin: boolean) {
  const r = applyOverlays(hostId);
  const i = admin ? adminIdentityFor(r) : r.identity;
  const m = i?.vaultId === r.host.vaultId ? memberCredential(i.id, r.host.vaultId) : null;
  return m
    ? { id: m.id, vaultId: m.vaultId, label: m.data.label, isAdmin: m.data.is_admin === true }
    : null;
}

/**
 * `resolveToConnect` without refusing an unlinked member credential (labterm-core
 * `apply_overlays`): for badges and the access overview, which show what would be used.
 */
export function applyOverlays(hostId: Uuid): ResolvedForConnect {
  const r: ResolvedForConnect = {
    ...resolve(hostId),
    overlayId: null,
    pausedOverlayId: null,
  };
  acl.checkConnect(r.host);
  if (!isTeam(r.host.vaultId)) return r;
  const groups = groupChain(r.host);
  const tags = orderedTags(r.host);
  const cred =
    r.identity?.vaultId === r.host.vaultId && r.identity.data.per_member ? r.identity.id : null;
  const candidates = overlaysFor(r.host.vaultId)
    .filter((o) => !!(o.data.identity_id ?? o.data.oidc_key_id))
    .map((o) => ({ o, k: rank(o.data, r.host.id, groups, tags, cred) }))
    .filter((c): c is { o: Ent<HostOverlay>; k: number } => c.k !== null)
    .sort((a, b) => a.k - b.k || cmp(a.o.id, b.o.id));
  const login = teamLoginName(r.host, groups, tags);
  for (const { o, k } of candidates) {
    const hostScope = o.data.scope === "host";
    // A login name the team typed on the host (or a nearer group or tag) wins over the
    // name saved with a broader personal credential.
    const teamLogin = login && login[0] < k ? login[1] : null;
    if (hostScope && !hostMatches(o.data, r)) {
      r.pausedOverlayId ??= o.id;
      continue;
    }
    let identity = own<Identity>(o.data.identity_id, "identity", o.vaultId);
    const oidcKey = own<SshKey>(o.data.oidc_key_id, "ssh_key", o.vaultId);
    const openId = oidcKey?.data.key_type === "opkssh" ? oidcKey : null;
    if (!identity && !openId) continue;
    if (identity) {
      const data: Identity = { ...identity.data };
      if (!hostScope) {
        // Keys only: the team decides which hosts are in the group.
        data.password = null;
        data.totp_secret = null;
      }
      if (!data.ssh_id && teamLogin) data.username = teamLogin;
      else if (!data.username && !data.ssh_id && r.identity)
        data.username = teamUsername(r.identity);
      identity = { ...identity, data };
    } else if (r.identity) {
      // The team's username survives an overlay that only brings an OpenID key; its secrets don't.
      identity = {
        ...r.identity,
        id: "00000000-0000-0000-0000-000000000000",
        vaultId: o.vaultId,
        data: {
          label: r.identity.data.label,
          username: teamUsername(r.identity),
        },
      };
    }
    const key = own<SshKey>(identity?.data.ssh_key_id, "ssh_key", o.vaultId) ?? openId;
    const certificate =
      own<SshCertificate>(identity?.data.ssh_certificate_id, "ssh_certificate", o.vaultId) ??
      (key
        ? (list<SshCertificate>("ssh_certificate", o.vaultId).find(
            (c) => c.data.ssh_key_id === key.id,
          ) ?? null)
        : null);
    r.identity = identity;
    r.key = key;
    r.certificate = certificate;
    r.ssh = {
      ...r.ssh,
      identity_id: o.data.identity_id ?? null,
      agent_forwarding: !!o.data.agent_forwarding,
      forward_x11: !!o.data.forward_x11,
    };
    r.overlayId = o.id;
    acl.checkCredentials([r.identity, r.key]);
    return r;
  }
  // After the overlays: the member's own credentials replace hidden ones.
  acl.checkCredentials([r.identity, r.key]);
  return r;
}

/**
 * The admin credential "Connect as admin" uses for `r` (labterm-core `admin_identity_for`): the
 * nearest own overlay's (host links only while their pins match), else the team's. Only
 * credentials marked admin count; group, tag and vault-wide links bring keys only.
 */
export function adminIdentityFor(r: Resolved): Ent<Identity> | null {
  const isAdmin = (i: Ent<Identity> | null): i is Ent<Identity> => !!i?.data.is_admin;
  if (isTeam(r.host.vaultId)) {
    const groups = groupChain(r.host);
    const tags = orderedTags(r.host);
    const cred = memberCredential(r.ssh.admin_identity_id, r.host.vaultId)?.id ?? null;
    const candidates = overlaysFor(r.host.vaultId)
      .filter((o) => !!adminOf(o.data))
      .map((o) => ({ o, k: rank(o.data, r.host.id, groups, tags, cred) }))
      .filter((c): c is { o: Ent<HostOverlay>; k: number } => c.k !== null)
      .sort((a, b) => a.k - b.k || cmp(a.o.id, b.o.id));
    for (const { o } of candidates) {
      const hostScope = o.data.scope === "host";
      if (hostScope && !hostMatches(o.data, r)) continue;
      const i = own<Identity>(adminOf(o.data), "identity", o.vaultId);
      if (!isAdmin(i)) continue;
      return hostScope ? i : { ...i, data: { ...i.data, password: null, totp_secret: null } };
    }
  }
  const team = get<Identity>(r.ssh.admin_identity_id, "identity");
  return team?.vaultId === r.host.vaultId && isAdmin(team) ? team : null;
}

/** `resolveToConnect`, then the admin credential in place of the normal login. */
export function resolveToConnectAsAdmin(hostId: Uuid): ResolvedForConnect {
  const r = applyOverlays(hostId);
  let admin = adminIdentityFor(r);
  if (!admin) fail("invalid", "this host has no admin credential");
  requireLinked(admin, r.host.vaultId);
  // Your admin credential linked to the team's admin login takes its username rule when unnamed.
  const team = memberCredential(r.ssh.admin_identity_id, r.host.vaultId);
  if (!admin.data.username && !admin.data.ssh_id && team)
    admin = { ...admin, data: { ...admin.data, username: memberUsername(team.data.username) } };
  const inOwn = <T>(id: Uuid | null | undefined, kind: string) => {
    const e = get<T>(id, kind);
    return e?.vaultId === admin.vaultId ? e : null;
  };
  const key = inOwn<SshKey>(admin.data.ssh_key_id, "ssh_key");
  r.identity = admin;
  r.key = key;
  r.certificate =
    inOwn<SshCertificate>(admin.data.ssh_certificate_id, "ssh_certificate") ??
    (key
      ? (list<SshCertificate>("ssh_certificate", admin.vaultId).find(
          (c) => c.data.ssh_key_id === key.id,
        ) ?? null)
      : null);
  // The admin login is its own credential block: no OpenID key from the normal login rides along.
  r.ssh = { ...r.ssh, identity_id: admin.id, oidc_key_id: null };
  r.admin = true;
  acl.checkCredentials([r.identity, r.key]);
  return r;
}

// ── cards and editor (labterm-client `overlays`) ───────────────────────────

function targetLabel(o: HostOverlay): string | null {
  const v = o.target_vault_id;
  const kind = { host: "host", group: "group", tag: "tag", vault: null, credential: "identity" }[
    o.scope
  ];
  if (!kind) return null;
  const e = get<{ label: string }>(o.target_id, kind);
  return e?.vaultId === v ? e.data.label : null;
}

function linked(o: HostOverlay): boolean {
  const v = s().vaults.find((x) => x.id === o.target_vault_id);
  if (v?.kind !== "team" || !v.key) return false;
  if (o.scope === "vault") return !o.target_id;
  if (o.scope === "credential") return !!memberCredential(o.target_id, o.target_vault_id);
  const e = get<unknown>(o.target_id, o.scope);
  return e?.vaultId === o.target_vault_id;
}

function card(o: Ent<HostOverlay>) {
  const isLinked = linked(o.data);
  const paused =
    isLinked &&
    o.data.scope === "host" &&
    !!o.data.target_id &&
    resolveToConnect(o.data.target_id).pausedOverlayId === o.id;
  return {
    id: o.id,
    vaultId: o.vaultId,
    targetVaultId: o.data.target_vault_id,
    targetVaultName: s().vaults.find((v) => v.id === o.data.target_vault_id)?.name ?? null,
    scope: o.data.scope,
    targetId: o.data.target_id ?? null,
    targetLabel: targetLabel(o.data),
    identityId: o.data.identity_id ?? null,
    identityLabel: own<Identity>(o.data.identity_id, "identity", o.vaultId)?.data.label ?? null,
    adminIdentityId: o.data.admin_identity_id ?? null,
    adminIdentityLabel:
      own<Identity>(o.data.admin_identity_id, "identity", o.vaultId)?.data.label ?? null,
    oidcKeyId: o.data.oidc_key_id ?? null,
    oidcKeyLabel: own<SshKey>(o.data.oidc_key_id, "ssh_key", o.vaultId)?.data.label ?? null,
    agentForwarding: !!o.data.agent_forwarding,
    forwardX11: !!o.data.forward_x11,
    linked: isLinked,
    paused,
    pinnedAddress: o.data.pinned_address ?? null,
  };
}

export function overlayCards() {
  const own = ownVaults();
  return list<HostOverlay>(OVERLAY_KIND)
    .filter((o) => own.has(o.vaultId))
    .map(card);
}

export function overlayFor(targetVaultId: Uuid, scope: OverlayScope, targetId: Uuid | null) {
  const o = overlaysFor(targetVaultId).find(
    (x) => x.data.scope === scope && (x.data.target_id ?? null) === targetId,
  );
  return o ? card(o) : null;
}

export interface OverlayForm {
  id: Uuid | null;
  vaultId: Uuid;
  targetVaultId: Uuid;
  scope: OverlayScope;
  targetId: Uuid | null;
  identityId: Uuid | null;
  adminIdentityId?: Uuid | null;
  oidcKeyId: Uuid | null;
  agentForwarding: boolean;
  forwardX11: boolean;
}

export function overlaySave(f: OverlayForm) {
  if (!ownVaults().has(f.vaultId))
    fail("invalid", "your own credentials go in your personal or local vault");
  if (!isTeam(f.targetVaultId))
    fail("invalid", "own credentials can only be linked to hosts of a team vault");
  const tv = f.targetVaultId;
  if (f.scope === "vault" ? f.targetId !== null : !f.targetId)
    fail("invalid", "unknown link target");
  if (f.scope === "credential") {
    if (!memberCredential(f.targetId, tv))
      fail("not_found", "the team's member credential is gone");
  } else if (f.scope !== "vault" && get<unknown>(f.targetId, f.scope)?.vaultId !== tv)
    fail("not_found", "the team host, group or tag is gone");
  const identity = f.identityId ? own<Identity>(f.identityId, "identity", f.vaultId) : null;
  if (f.identityId && !identity)
    fail("invalid", "the credentials must be in the same vault as the link");
  if (f.oidcKeyId && own<SshKey>(f.oidcKeyId, "ssh_key", f.vaultId)?.data.key_type !== "opkssh")
    fail("invalid", "the OpenID key must be an opkssh key in the same vault as the link");
  const adminId = f.adminIdentityId ?? null;
  const admin = adminId ? own<Identity>(adminId, "identity", f.vaultId) : null;
  if (adminId && !admin?.data.is_admin)
    fail("invalid", "the admin credential must be one of yours marked admin, in the link's vault");
  if (!identity && !f.oidcKeyId && !admin)
    fail("invalid", "choose credentials, an OpenID key or an admin credential");
  if (f.scope === "credential") {
    if (admin) fail("invalid", "link an admin credential to the team's admin login instead");
    if (memberCredential(f.targetId, tv)?.data.is_admin && !identity?.data.is_admin)
      fail("invalid", "this is an admin login: link one of your admin credentials");
  }
  const hostScope = f.scope === "host";
  for (const i of [identity, admin])
    if (!hostScope && i && !(i.data.ssh_key_id || i.data.ssh_certificate_id || i.data.ssh_id))
      fail(
        "invalid",
        "links to a group, tag or whole vault use keys only; link a single host to use a password",
      );
  let pinned_address: string | null = null;
  let pinned_port: number | null = null;
  let pinned_route: string | null = null;
  if (hostScope && f.targetId) {
    const r = resolve(f.targetId);
    pinned_address = r.host.data.address;
    pinned_port = r.ssh.port ?? 22;
    pinned_route = overlayRoute(r) || null;
  }
  const data: HostOverlay = {
    label: "",
    target_vault_id: tv,
    scope: f.scope,
    target_id: f.targetId,
    identity_id: f.identityId,
    ...(adminId ? { admin_identity_id: adminId } : {}),
    oidc_key_id: f.oidcKeyId,
    pinned_address,
    pinned_port,
    ...(pinned_route ? { pinned_route } : {}),
    agent_forwarding: f.agentForwarding,
    forward_x11: f.forwardX11,
  };
  let id = f.id;
  if (id) {
    if (require<HostOverlay>(id, OVERLAY_KIND).vaultId !== f.vaultId)
      fail("invalid", "a link cannot move between vaults");
  } else {
    // One overlay per target: replace instead of stacking.
    id =
      overlaysFor(tv).find(
        (o) => o.data.scope === f.scope && (o.data.target_id ?? null) === f.targetId,
      )?.id ?? null;
  }
  return card(put<HostOverlay>(OVERLAY_KIND, f.vaultId, id, data));
}

export function overlayConfirm(id: Uuid) {
  const o = require<HostOverlay>(id, OVERLAY_KIND);
  return overlaySave({
    id,
    vaultId: o.vaultId,
    targetVaultId: o.data.target_vault_id,
    scope: o.data.scope,
    targetId: o.data.target_id ?? null,
    identityId: o.data.identity_id ?? null,
    adminIdentityId: o.data.admin_identity_id ?? null,
    oidcKeyId: o.data.oidc_key_id ?? null,
    agentForwarding: !!o.data.agent_forwarding,
    forwardX11: !!o.data.forward_x11,
  });
}

export function overlayDelete(id: Uuid) {
  const o = require<HostOverlay>(id, OVERLAY_KIND);
  if (!ownVaults().has(o.vaultId)) fail("invalid", "not one of your links");
  remove(id);
  return null;
}
