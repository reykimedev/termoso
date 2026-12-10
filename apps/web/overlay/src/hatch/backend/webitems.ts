// Web link items (vault kind `web_link`, labterm-client `webitems`): a URL and the ways to reach
// it, tried in order. Listed, edited and moved over from hosts like on the desktop, but never
// opened here: the browser can't reach a VPN network or go through SSH.
import * as acl from "./acl";
import { fail } from "./errors";
import { hostTagIds, resolve, type Group, type Host, type Tag } from "./model";
import { LOCAL_VAULT, type Ent, type Uuid, get, list, put, remove, s } from "./state";
import { effectiveLinks, normalizePins, linkUrl, type WebLink } from "./weblinks";

const KIND = "web_link";
const MAX_ROUTES = 8;
const MAX_URL = 2048;
const MAX_LABEL = 128;
const RESTRICTED_GROUP = "Web links can't go into a restricted group yet. Pick another group.";

export interface WebRoute {
  kind: string;
  transport_id?: Uuid | null;
  host_id?: Uuid | null;
  target?: string | null;
}

export interface WebLinkItem {
  label: string;
  url: string;
  routes?: WebRoute[];
  cert_pins?: string[];
  group_id?: Uuid | null;
  tag_ids?: Uuid[];
  icon?: string | null;
  color?: string | null;
  notes?: string;
  sort_order?: number;
  [k: string]: unknown;
}

interface Form {
  id: Uuid | null;
  vault_id: Uuid | null;
  label: string;
  url: string;
  routes: WebRoute[];
  cert_pins: string[] | null;
  group_id: Uuid | null;
  tag_ids: Uuid[];
  icon: string | null;
  color: string | null;
  notes: string;
}

const hostName = (h: Ent<Host>) => h.data.label || h.data.address;

function routeView(r: WebRoute) {
  let label = "direct";
  if (r.kind === "vpn")
    label = get<{ label: string }>(r.transport_id, "transport")?.data.label ?? "VPN network (gone)";
  else if (r.kind === "ssh") {
    const h = get<Host>(r.host_id, "host");
    label = `via ${h ? hostName(h) : "a host that is gone"}`;
  }
  return {
    kind: r.kind,
    transport_id: r.transport_id ?? null,
    host_id: r.host_id ?? null,
    target: r.target ?? null,
    label,
  };
}

function card(e: Ent<WebLinkItem>) {
  const d = e.data;
  const routes = (d.routes ?? []).map(routeView);
  return {
    id: e.id,
    vault_id: e.vaultId,
    label: d.label,
    url: d.url,
    routes: routes.length ? routes : [routeView({ kind: "direct" })],
    cert_pins: d.cert_pins ?? [],
    group_id: d.group_id && get(d.group_id, "group")?.vaultId === e.vaultId ? d.group_id : null,
    tag_ids: d.tag_ids ?? [],
    icon: d.icon ?? null,
    color: d.color ?? null,
    notes: d.notes ?? "",
    sort_order: d.sort_order ?? 0,
  };
}

function homeVault(): Uuid {
  return s().vaults.find((v) => v.kind === "personal" && v.key && v.key_self)?.id ?? LOCAL_VAULT;
}

/** `webitems::normalize_url`: http or https, a host, no login, no fragment. */
export function normalizeUrl(raw: string): string {
  const t = raw.trim();
  if (t.length > MAX_URL) fail("invalid", "web link: the address is too long");
  let u: URL;
  try {
    u = new URL(t.includes("://") ? t : `https://${t}`);
  } catch {
    fail("invalid", "web link: not a web address");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:")
    fail("invalid", "web link: use an http or https address");
  if (!u.hostname) fail("invalid", "web link: the address needs a host");
  if (u.username || u.password)
    fail("invalid", "web link: leave the user and password out of the address");
  u.hash = "";
  return u.toString();
}

function checkRoutes(vaultId: Uuid, routes: WebRoute[]): WebRoute[] {
  if (routes.length > MAX_ROUTES)
    fail("invalid", "web link: at most {n} ways in", { n: String(MAX_ROUTES) });
  const out: WebRoute[] = [];
  for (const raw of routes) {
    let r: WebRoute;
    if (raw.kind === "direct") r = { kind: "direct" };
    else if (raw.kind === "vpn") {
      if (!raw.transport_id) fail("invalid", "web link: pick the VPN network");
      const t = get(raw.transport_id, "transport");
      if (!t) fail("invalid", "web link: that VPN network is gone");
      if (t.vaultId !== vaultId) fail("invalid", "web link: the VPN network is in another vault");
      r = { kind: "vpn", transport_id: raw.transport_id };
    } else if (raw.kind === "ssh") {
      if (!raw.host_id) fail("invalid", "web link: pick the SSH host");
      const h = get(raw.host_id, "host");
      if (!h) fail("invalid", "web link: that SSH host is gone");
      if (h.vaultId !== vaultId) fail("invalid", "web link: the SSH host is in another vault");
      const target = raw.target?.trim() ? raw.target.trim() : null;
      if (target && (target.length > 253 || /[\s/]/.test(target)))
        fail("invalid", "web link: not a host name");
      r = { kind: "ssh", host_id: raw.host_id, ...(target ? { target } : {}) };
    } else fail("invalid", 'web link: unknown way in "{kind}"', { kind: raw.kind });
    if (!out.some((o) => JSON.stringify(o) === JSON.stringify(r))) out.push(r);
  }
  return out;
}

/** Web links can't go into a restricted group yet; Labterm Web has none, so only a check. */
function checkGroup(groupId: Uuid | null) {
  const g = get<Group & { collection_id?: Uuid }>(groupId, "group");
  if (g?.data.collection_id) fail("invalid", RESTRICTED_GROUP);
}

export async function listItems(vaultId: Uuid | null) {
  await migrateAll();
  return list<WebLinkItem>(KIND, vaultId)
    .filter((e) => acl.groupAccess(e.vaultId, e.data.group_id ?? null) !== "none")
    .sort(
      (a, b) =>
        (a.data.sort_order ?? 0) - (b.data.sort_order ?? 0) ||
        a.data.label.toLowerCase().localeCompare(b.data.label.toLowerCase()),
    )
    .map(card);
}

export function save(form: Form) {
  checkGroup(form.group_id);
  const prev = form.id ? get<WebLinkItem>(form.id, KIND) : null;
  if (form.id && !prev) fail("not_found", "Not found: {kind}", { kind: KIND });
  const vaultId = prev?.vaultId ?? form.vault_id ?? homeVault();
  const d: WebLinkItem = { ...(prev?.data ?? { label: "", url: "" }) };
  d.label = form.label.trim().slice(0, MAX_LABEL);
  if (!d.label) fail("invalid", "Give the web link a name.");
  d.url = normalizeUrl(form.url);
  d.routes = checkRoutes(vaultId, form.routes);
  if (form.cert_pins) d.cert_pins = normalizePins(form.cert_pins);
  if (form.group_id && get(form.group_id, "group")?.vaultId !== vaultId)
    fail("invalid", "group belongs to another vault");
  d.group_id = form.group_id ?? null;
  d.tag_ids = form.tag_ids;
  d.icon = form.icon;
  d.color = form.color;
  d.notes = form.notes;
  return card(put<WebLinkItem>(KIND, vaultId, prev?.id ?? null, d));
}

export function del(id: Uuid) {
  if (!get(id, KIND)) fail("not_found", "Not found: {kind}", { kind: KIND });
  remove(id);
  return null;
}

// ── the one-time move from host links ────────────────────────────────────

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

/** `webitems::migrated_id`: the same id on every device for one host, scheme and port. */
export async function migratedId(hostId: Uuid, scheme: string, port: number): Promise<Uuid> {
  const enc = new TextEncoder();
  const idBytes = Uint8Array.from(hostId.replace(/-/g, "").match(/../g) ?? [], (h) =>
    parseInt(h, 16),
  );
  const parts = [
    enc.encode("labterm/web_link/v1\0"),
    idBytes,
    enc.encode(scheme),
    new Uint8Array([port >> 8, port & 0xff]),
  ];
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  const b = new Uint8Array(await crypto.subtle.digest("SHA-256", all)).slice(0, 16);
  // uuid::Builder::from_random_bytes: version 4, RFC 4122 variant.
  b[6] = ((b[6] ?? 0) & 0x0f) | 0x40;
  b[8] = ((b[8] ?? 0) & 0x3f) | 0x80;
  const x = hex(b);
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

const isWebOnly = (h: Host) =>
  !!h.web &&
  !h.rdp &&
  !h.ssh_config_id &&
  !h.telnet_config_id &&
  !h.webdav_config_id &&
  !h.s3_config_id &&
  !h.serial_config_id;

interface WithLinks {
  web_links?: WebLink[];
}

interface Tool {
  kind: string;
  host_id?: Uuid | null;
  link_scheme?: string;
  link_port?: number | null;
  web_link_id?: Uuid | null;
}

/** `webitems::migrate`: links on hosts, groups and tags and web-only hosts become items. */
export async function migrate(vaultId: Uuid) {
  const hosts = list<Host & WithLinks>("host", vaultId);
  const keepGroups = new Set<Uuid>();
  const keepTags = new Set<Uuid>();
  for (const h of hosts) {
    const links = effectiveLinks(h.id);
    if (!links.length && !h.data.web) continue;
    if (!acl.hostVisible(h)) {
      for (let g = h.data.group_id ?? null, n = 0; g && n < 64; n++) {
        keepGroups.add(g);
        g = get<Group>(g, "group")?.data.parent_id ?? null;
      }
      for (const t of hostTagIds(h)) keepTags.add(t);
      continue;
    }
    const webOnly = isWebOnly(h.data);
    const tagIds = hostTagIds(h);
    let own: WebRoute[];
    if (webOnly) {
      const w = h.data.web ?? {};
      own = w.via_host_id
        ? [{ kind: "ssh", host_id: w.via_host_id }]
        : w.transport_id
          ? [{ kind: "vpn", transport_id: w.transport_id }]
          : [];
    } else {
      const t = resolve(h.id).ssh.transport_id;
      own = [
        t ? { kind: "vpn", transport_id: t } : { kind: "direct" },
        { kind: "ssh", host_id: h.id },
      ];
    }
    for (const [i, l] of links.entries()) {
      const id = await migratedId(h.id, l.scheme, l.port);
      if (s().entities[id]) continue;
      const linkLabel = l.label !== undefined && l.label !== "" ? l.label : `${l.scheme} ${l.port}`;
      put<WebLinkItem>(KIND, vaultId, id, {
        label: webOnly && links.length === 1 ? hostName(h) : `${hostName(h)} · ${linkLabel}`,
        url: linkUrl(h.data.address, l),
        routes: l.via_ssh && !webOnly ? [{ kind: "ssh", host_id: h.id, target: "localhost" }] : own,
        cert_pins: l.cert_pins ?? [],
        group_id: h.data.group_id ?? null,
        tag_ids: tagIds,
        icon: webOnly ? (h.data.icon ?? null) : null,
        color: webOnly ? (h.data.color ?? null) : null,
        notes: webOnly && i === 0 ? (h.data.notes ?? "") : "",
        sort_order: h.data.sort_order ?? 0,
      });
    }
    if (webOnly) remove(h.id);
    else if (h.data.web_links?.length || h.data.web)
      put<Host & WithLinks>("host", vaultId, h.id, {
        ...h.data,
        web_links: [],
        web: null,
      });
  }
  for (const g of list<Group & WithLinks>("group", vaultId))
    if (g.data.web_links?.length && !keepGroups.has(g.id))
      put("group", vaultId, g.id, { ...g.data, web_links: [] });
  for (const t of list<Tag & WithLinks>("tag", vaultId))
    if (t.data.web_links?.length && !keepTags.has(t.id))
      put("tag", vaultId, t.id, { ...t.data, web_links: [] });
  // A cluster's Grafana button pointed at a host's link: now its item.
  for (const c of list<{ tools?: Tool[] }>("cluster", vaultId)) {
    let changed = false;
    const tools: Tool[] = [];
    for (const t of c.data.tools ?? []) {
      if (t.host_id && t.link_port) {
        const id = await migratedId(
          t.host_id,
          t.link_scheme !== undefined && t.link_scheme !== "" ? t.link_scheme : "https",
          t.link_port,
        );
        if (get(id, KIND)) {
          const { host_id: _h, link_scheme: _s, link_port: _p, ...rest } = t;
          tools.push({ ...rest, web_link_id: id });
          changed = true;
          continue;
        }
      }
      tools.push(t);
    }
    if (changed) put("cluster", vaultId, c.id, { ...c.data, tools });
  }
}

/** Every vault this browser has open and may edit; one that fails waits for next time. */
export async function migrateAll() {
  for (const v of s().vaults) {
    const open = v.kind === "local" || v.key !== null;
    if (!open || v.role === "viewer") continue;
    try {
      await migrate(v.id);
    } catch {
      // Left for next time, like labterm-client `migrate_all`.
    }
  }
}
