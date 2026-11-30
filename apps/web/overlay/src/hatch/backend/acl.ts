// The member's team access rules (`GET /acl/me`), as labterm-core's `acl.rs`: cached in the
// sealed state so they hold offline, and applied to hosts and groups of team vaults. `none` hides
// an item, `connect` connects without opening its settings, `read` and `edit` show everything
// (the server refuses changes below edit). Order inside a vault, not secrecy: every member holds
// the vault key. A host rule beats the nearest group rule; no rule keeps vault access.
// Keys and credentials take the strictest of their own rule and the hosts and groups that use
// them (`itemRules`).
import { fail } from "./errors";
import type { Group, Host } from "./model";
import { type Ent, type Uuid, changed, get, list, s } from "./state";

export type Access = "none" | "connect" | "read" | "edit";

export interface MyAclRule {
  vault_id: Uuid;
  entity_id: Uuid;
  entity_kind: string;
  mode: string;
}

const parse = (m: string): Access => (m === "edit" || m === "read" || m === "connect" ? m : "none");

export function remember(rules: MyAclRule[]) {
  s().aclRules = rules;
  changed();
}

export function clear() {
  s().aclRules = [];
  changed();
}

const isTeam = (vaultId: Uuid) => s().vaults.some((v) => v.id === vaultId && v.kind === "team");

function ruleFor(vaultId: Uuid, entityId: Uuid): Access | null {
  const r = (s().aclRules ?? []).find((x) => x.vault_id === vaultId && x.entity_id === entityId);
  return r ? parse(r.mode) : null;
}

/** The nearest rule from `groupId` up to the root. */
export function groupAccess(vaultId: Uuid, groupId: Uuid | null): Access | null {
  if (!isTeam(vaultId)) return null;
  let cursor = groupId;
  for (let hops = 0; cursor && hops < 64; hops++) {
    const m = ruleFor(vaultId, cursor);
    if (m) return m;
    cursor = get<Group>(cursor, "group")?.data.parent_id ?? null;
  }
  return null;
}

export function hostAccess(host: Ent<Host>): Access | null {
  if (!isTeam(host.vaultId)) return null;
  return ruleFor(host.vaultId, host.id) ?? groupAccess(host.vaultId, host.data.group_id ?? null);
}

export const hostVisible = (h: Ent<Host>) => hostAccess(h) !== "none";

const closed = (a: Access | null) => a === "none" || a === "connect";

export function checkHostSettings(h: Ent<Host>) {
  if (closed(hostAccess(h)))
    fail("invalid", "Your access to this host lets you connect, not open its settings.");
}

export function checkGroupSettings(g: Ent<Group>) {
  if (closed(groupAccess(g.vaultId, g.id)))
    fail(
      "invalid",
      "Your access to this group lets you connect to its hosts, not open its settings.",
    );
}

export function checkConnect(h: Ent<Host>) {
  if (!hostVisible(h)) fail("invalid", "Your team's access rules hide this host from you.");
}

/** `host`, `[host]:port` or `[host]` → `host`, lowercased. */
function pinAddress(hostname: string): string {
  const h = hostname.trim();
  return (h.startsWith("[") ? (h.slice(1).split("]")[0] ?? "") : h).toLowerCase();
}

/**
 * A filter for pinned host keys, as `KnownHostsFilter`: an entry of a team vault is left out when
 * its address belongs only to hosts the rules hide in that vault.
 */
export function pinFilter(): (vaultId: Uuid, hostname: string) => boolean {
  const hidden = new Map<Uuid, Set<string>>();
  const hiddenIn = (vaultId: Uuid) => {
    let out = hidden.get(vaultId);
    if (out) return out;
    const shown = new Set<string>();
    out = new Set<string>();
    for (const h of list<Host>("host", vaultId)) {
      const addr = h.data.address.trim().toLowerCase();
      (hostVisible(h) ? shown : out).add(addr);
    }
    for (const a of shown) out.delete(a);
    hidden.set(vaultId, out);
    return out;
  };
  return (vaultId, hostname) => !hiddenIn(vaultId).has(pinAddress(hostname));
}

/** Groups that show: not hidden by a rule, or holding a host that shows. */
export function visibleGroups(groups: Ent<Group>[], visibleHosts: Ent<Host>[]): Set<Uuid> {
  const parent = new Map(groups.map((g) => [g.id, g.data.parent_id ?? null]));
  const out = new Set<Uuid>();
  for (const h of visibleHosts) {
    let cursor = h.data.group_id ?? null;
    while (cursor && !out.has(cursor)) {
      out.add(cursor);
      cursor = parent.get(cursor) ?? null;
    }
  }
  for (const g of groups) if (groupAccess(g.vaultId, g.id) !== "none") out.add(g.id);
  return out;
}

const RANK: Access[] = ["none", "connect", "read", "edit"];
const min = (a: Access, b: Access): Access => (RANK.indexOf(a) <= RANK.indexOf(b) ? a : b);

interface Uses {
  strictest: Access;
  anyVisible: boolean;
}

function note(map: Map<Uuid, Uses>, id: Uuid | null | undefined, a: Access) {
  if (!id) return;
  const u = map.get(id) ?? { strictest: "edit", anyVisible: false };
  u.strictest = min(u.strictest, a);
  u.anyVisible ||= a !== "none";
  map.set(id, u);
}

// The strictest use, but an item a visible host uses stays listed as connect-only.
const usesAccess = (u: Uses | undefined): Access =>
  !u ? "edit" : u.strictest === "none" && u.anyVisible ? "connect" : u.strictest;

type Rec = Record<string, Uuid | null | undefined>;

/**
 * Effective access to the keys and credentials of `vaultId` (labterm-core `ItemRules`): only
 * items below `edit` are in the map. Using an item never widens it, so pointing a new host at a
 * connect-only key doesn't open the key.
 */
export function itemRules(vaultId: Uuid): Map<Uuid, Access> {
  const out = new Map<Uuid, Access>();
  const rules = (s().aclRules ?? []).filter((r) => r.vault_id === vaultId);
  if (!isTeam(vaultId) || rules.length === 0) return out;
  const own = new Map(
    rules
      .filter((r) => r.entity_kind === "ssh_key" || r.entity_kind === "identity")
      .map((r) => [r.entity_id, parse(r.mode)]),
  );
  const configs = new Map<Uuid, Uses>();
  for (const h of list<Host>("host", vaultId)) {
    const a = hostAccess(h) ?? "edit";
    const d = h.data as unknown as Rec;
    for (const f of ["ssh_config_id", "telnet_config_id", "webdav_config_id", "s3_config_id"])
      note(configs, d[f], a);
  }
  for (const g of list<Group>("group", vaultId)) {
    const a = groupAccess(vaultId, g.id) ?? "edit";
    const d = g.data as unknown as Rec;
    note(configs, d.ssh_config_id, a);
    note(configs, d.telnet_config_id, a);
  }
  const used = new Map<Uuid, Uses>();
  for (const kind of ["ssh_config", "telnet_config", "webdav_config", "s3_config"])
    for (const c of list<Rec>(kind, vaultId)) {
      const a = usesAccess(configs.get(c.id));
      note(used, c.data.identity_id, a);
      if (kind === "ssh_config") note(used, c.data.oidc_key_id, a);
    }
  const effective = (id: Uuid) => min(own.get(id) ?? "edit", usesAccess(used.get(id)));
  for (const i of list<Rec>("identity", vaultId)) {
    const a = effective(i.id);
    note(used, i.data.ssh_key_id, a);
    if (a !== "edit") out.set(i.id, a);
  }
  for (const k of list<Rec>("ssh_key", vaultId)) {
    const a = effective(k.id);
    if (a !== "edit") out.set(k.id, a);
  }
  return out;
}

/** An item's limit: `undefined` = hidden, `null` = vault access. */
export function itemAccess(
  rules: Map<Uuid, Map<Uuid, Access>>,
  vaultId: Uuid,
  id: Uuid,
): "connect" | "read" | null | undefined {
  let r = rules.get(vaultId);
  if (!r) rules.set(vaultId, (r = itemRules(vaultId)));
  const a = r.get(id);
  return a === "none" ? undefined : a === "connect" || a === "read" ? a : null;
}

/** Refuse reading the secrets of (`read`) or changing (`edit`) a limited key or credential. */
export function checkItem(vaultId: Uuid, id: Uuid, need: "read" | "edit") {
  const a = itemRules(vaultId).get(id);
  if (!a) return;
  if (a === "none") fail("invalid", "Your team's access rules hide this item from you.");
  if (need === "read" && a === "connect")
    fail("invalid", "Your access to this item lets you connect with it, not read or export it.");
  if (need === "edit") fail("invalid", "Your access to this item doesn't let you change it.");
}

/** Refuse connecting with team credentials a rule of their own hides. */
export function checkCredentials(items: (Ent<unknown> | null | undefined)[]) {
  for (const e of items) {
    if (!e) continue;
    const r = (s().aclRules ?? []).find(
      (x) => x.vault_id === e.vaultId && x.entity_id === e.id && isTeam(e.vaultId),
    );
    if (r && parse(r.mode) === "none")
      fail("invalid", "Your team's access rules hide the credentials this host uses.");
  }
}

/**
 * Snippet rules of a vault, as `SnippetRules`: a snippet's own rule, else the nearest rule of its
 * package or a parent package. `connect` runs a snippet without opening it, `read` opens it.
 */
export function snippetRules(vaultId: Uuid) {
  const modes = new Map<Uuid, Access>();
  if (isTeam(vaultId))
    for (const r of s().aclRules ?? [])
      if (
        r.vault_id === vaultId &&
        (r.entity_kind === "snippet" || r.entity_kind === "snippet_package")
      )
        modes.set(r.entity_id, parse(r.mode));
  const parents = new Map<Uuid, Uuid | null>();
  if (modes.size)
    for (const p of list<{ parent_id?: Uuid | null }>("snippet_package", vaultId))
      parents.set(p.id, p.data.parent_id ?? null);
  const pkg = (id: Uuid | null | undefined): Access | null => {
    let cursor = id ?? null;
    for (let hops = 0; cursor && hops < 64; hops++) {
      const m = modes.get(cursor);
      if (m) return m;
      cursor = parents.get(cursor) ?? null;
    }
    return null;
  };
  return {
    pkg,
    snippet: (id: Uuid, packageId: Uuid | null | undefined): Access | null =>
      modes.get(id) ?? pkg(packageId),
  };
}

/** Refuse opening (`read`) or changing (`edit`) a snippet or package below that access. */
export function checkSnippetUse(a: Access | null, need: "read" | "edit") {
  if (!a || a === "edit") return;
  if (a === "none") fail("invalid", "Your team's access rules hide this item from you.");
  if (need === "read" && a === "connect")
    fail("invalid", "Your access to this item lets you use it, not open it.");
  if (need === "edit") fail("invalid", "Your access to this item doesn't let you change it.");
}

/** Ids a backup of `vaultId` leaves out (labterm-client `backup_excluded`). */
export function backupExcluded(vaultId: Uuid): Set<Uuid> {
  const out = new Set<Uuid>();
  if (!isTeam(vaultId) || !(s().aclRules ?? []).some((r) => r.vault_id === vaultId)) return out;
  const hosts = list<Host>("host", vaultId);
  const visible: Ent<Host>[] = [];
  for (const h of hosts) {
    if (hostVisible(h)) visible.push(h);
    if (closed(hostAccess(h))) {
      out.add(h.id);
      const d = h.data as unknown as Rec;
      for (const f of [
        "ssh_config_id",
        "telnet_config_id",
        "webdav_config_id",
        "s3_config_id",
        "serial_config_id",
      ]) {
        const id = d[f];
        if (id) out.add(id);
      }
    }
  }
  const groups = list<Group>("group", vaultId);
  const shown = visibleGroups(groups, visible);
  for (const g of groups)
    if (!shown.has(g.id)) {
      out.add(g.id);
      const d = g.data as unknown as Rec;
      if (d.ssh_config_id) out.add(d.ssh_config_id);
      if (d.telnet_config_id) out.add(d.telnet_config_id);
    }
  // Snippets the member may only run, with their host links.
  const snips = snippetRules(vaultId);
  for (const sn of list<Rec>("snippet", vaultId)) {
    const a = snips.snippet(sn.id, sn.data.package_id);
    if (a === "none" || a === "connect") out.add(sn.id);
  }
  for (const kind of ["pf_rule", "host_snippet", "tag_host"])
    for (const l of list<Rec>(kind, vaultId)) {
      const host = l.data.host_id;
      const snippet = l.data.snippet_id;
      if ((host && out.has(host)) || (snippet && out.has(snippet))) out.add(l.id);
    }
  const items = itemRules(vaultId);
  for (const [id, a] of items) if (closed(a)) out.add(id);
  for (const c of list<Rec>("ssh_certificate", vaultId))
    if (c.data.ssh_key_id && out.has(c.data.ssh_key_id)) out.add(c.id);
  return out;
}
