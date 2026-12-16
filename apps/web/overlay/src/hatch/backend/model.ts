// The desktop's view of the vault, built from the synced entities: host, group, tag, identity,
// key and known-host cards, the host and group editors, and what a connection needs. Follows
// labterm-client (hosts.rs, keychain.rs) and labterm-core's `resolve_host` so a host looks and
// connects the same here as on the desktop.
import * as acl from "./acl";
import { fail } from "./errors";
import { type Ent, type Uuid, get, list, put, remove, require, s, vault } from "./state";
import { w } from "./wasm";
import { effective as webLinks, normalizePins } from "./weblinks";
import * as keyorg from "./keyorg";

// Payloads, as in labterm-proto's `entities::payload`.
export interface Host {
  label: string;
  address: string;
  group_id?: Uuid | null;
  ssh_config_id?: Uuid | null;
  telnet_config_id?: Uuid | null;
  webdav_config_id?: Uuid | null;
  s3_config_id?: Uuid | null;
  serial_config_id?: Uuid | null;
  tag_ids?: Uuid[];
  notes?: string;
  os_name?: string | null;
  icon?: string | null;
  color?: string | null;
  ip_version?: string;
  /** Other addresses (IPv4, IPv6 or names, at most 8), raced with `address` on connect. */
  extra_addresses?: string[];
  mac_address?: string | null;
  wol?: {
    broadcast?: string;
    port?: number;
    via_host_id?: Uuid;
    before_connect?: boolean;
  } | null;
  startup_snippet_id?: Uuid | null;
  sort_order?: number;
  cloud_instance_type?: string | null;
  shell_integration?: boolean | null;
  /** The Web section: how web links are reached when not the SSH way. Alone, a web-only host. */
  web?: HostWeb | null;
  /** The Docker section: a read-only dashboard read over the SSH connection. */
  docker?: HostDocker | null;
  /** The RDP section (remote desktop). Edited here; the viewer is on the desktop app. */
  rdp?: HostRdp | null;
  /** Saved without any section on purpose; without it a sectionless host is an older SSH row. */
  no_sections?: boolean;
  [k: string]: unknown;
}
export interface HostDocker {
  source?: string;
  socket?: string | null;
  sudo?: boolean;
  project?: string | null;
}
export interface HostRdp {
  port?: number | null;
  identity_id?: Uuid | null;
  transport_id?: Uuid | null;
  via_host_id?: Uuid | null;
  via_ssh?: boolean;
  security?: string;
  width?: number | null;
  height?: number | null;
  cert_pins?: string[];
}
/** The editor's RDP section (labterm_client::hosts::RdpForm). */
export interface RdpFormIn {
  port: number | null;
  username: string;
  password: string | null;
  domain: string | null;
  identityId: Uuid | null;
  hasPassword: boolean;
  transportId: Uuid | null;
  viaHostId: Uuid | null;
  viaSsh: boolean;
  security: string;
  width: number | null;
  height: number | null;
  certPins: string[];
}
const RDP_MIN_SIZE = 200;
const RDP_MAX_SIZE = 8192;
export interface HostWeb {
  transport_id?: Uuid | null;
  via_host_id?: Uuid | null;
}
export interface Group {
  label: string;
  parent_id?: Uuid | null;
  ssh_config_id?: Uuid | null;
  telnet_config_id?: Uuid | null;
  sort_order?: number;
  icon?: string | null;
  color?: string | null;
  [k: string]: unknown;
}
export interface SshConfig {
  port?: number | null;
  identity_id?: Uuid | null;
  /** Admin credential: only "Connect as admin" uses it. */
  admin_identity_id?: Uuid | null;
  host_chain_id?: Uuid | null;
  proxy_id?: Uuid | null;
  gateway_id?: Uuid | null;
  /** VPN network (`transport` entity) to dial through. */
  transport_id?: Uuid | null;
  port_knocking_id?: Uuid | null;
  charset?: string | null;
  color_scheme?: string | null;
  font_size?: number | null;
  cursor_blink?: boolean | null;
  agent_forwarding?: boolean;
  forward_x11?: boolean;
  use_mosh?: boolean;
  mosh_server_command?: string | null;
  env_variables?: [string, string][];
  keep_alive_interval?: number | null;
  timeout?: number | null;
  extra_options?: string[];
  [k: string]: unknown;
}
export interface Identity {
  label: string;
  username: string;
  password?: string | null;
  ssh_key_id?: Uuid | null;
  ssh_certificate_id?: Uuid | null;
  is_visible?: boolean;
  ssh_id?: boolean;
  ssh_id_key_type?: string | null;
  totp_secret?: string | null;
  /** Admin credential: used only by "Connect as admin". */
  is_admin?: boolean;
  /** Member credential (team vaults): a login without a secret each member links their own to. */
  per_member?: boolean;
  /** Windows domain of the login (RDP). */
  domain?: string | null;
  [k: string]: unknown;
}
export interface SshKey {
  label: string;
  private_key: string;
  public_key?: string | null;
  passphrase?: string | null;
  key_type: string;
  fido2_credential_id?: string | null;
  [k: string]: unknown;
}
export interface SshCertificate {
  label: string;
  certificate: string;
  ssh_key_id?: Uuid | null;
}
export interface KnownHost {
  hostname: string;
  key_type: string;
  public_key: string;
  fingerprint: string;
}
export interface Tag {
  label: string;
  color?: string | null;
  /** SSH defaults for hosts carrying the tag; tags rank below groups. */
  ssh_config_id?: Uuid | null;
  /** Higher wins when a host's tags set the same field. */
  priority?: number;
  [k: string]: unknown;
}

const byOrder = <T extends { sortOrder: number; label: string }>(a: T, b: T) =>
  a.sortOrder - b.sortOrder || a.label.toLowerCase().localeCompare(b.label.toLowerCase());

const some = (v: string | null | undefined) => typeof v === "string" && v.length > 0;

// ── resolution (labterm-core `resolve_host`) ──────────────────────────────

/**
 * Stored in a reference field to say "none" on purpose, so the host or group does not inherit
 * what its groups or tags set (labterm-proto `EXPLICIT_NONE`). Empty still inherits.
 */
export const NONE_ID: Uuid = "00000000-0000-0000-0000-000000000000";

const REF_FIELDS = [
  "identity_id",
  "host_chain_id",
  "proxy_id",
  "gateway_id",
  "transport_id",
  "port_knocking_id",
  "oidc_key_id",
] as const;

function mergeSsh(into: SshConfig, from: SshConfig) {
  for (const f of [
    "port",
    "identity_id",
    "admin_identity_id",
    "host_chain_id",
    "proxy_id",
    "transport_id",
    "port_knocking_id",
    "oidc_key_id",
    "charset",
    "color_scheme",
    "font_size",
    "cursor_blink",
    "mosh_server_command",
    "keep_alive_interval",
    "timeout",
  ] as const) {
    if (from[f] !== undefined && from[f] !== null) (into as Record<string, unknown>)[f] = from[f];
  }
  if (from.agent_forwarding) into.agent_forwarding = true;
  if (from.forward_x11) into.forward_x11 = true;
  if (from.use_mosh) into.use_mosh = true;
  if (from.env_variables?.length) into.env_variables = from.env_variables;
  if (from.extra_options?.length) into.extra_options = from.extra_options;
}

/** Byte-wise compare, like Rust's `str::cmp`, so tag order matches the native apps. */
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** A host's tags: its `tag_ids` plus `tag_host` links, deduplicated. */
export function hostTagIds(host: Ent<Host>): Uuid[] {
  const ids = new Set(host.data.tag_ids ?? []);
  for (const l of list<{ host_id: Uuid; tag_id: Uuid }>("tag_host", host.vaultId))
    if (l.data.host_id === host.id) ids.add(l.data.tag_id);
  return [...ids];
}

/**
 * SSH config ids a host inherits, lowest precedence first: its tags (lower priority first), then
 * its group chain root → leaf; the host's own config goes on top. Among tags the higher priority
 * wins, then the label (A before Z, ignoring case), then the id. Same as labterm-core's
 * `Store::defaults_layers`.
 */
/** The tag or group a layer of `defaultsLayers().ssh` comes from. */
export interface LayerSource {
  kind: "tag" | "group";
  id: Uuid;
}

export function defaultsLayers(vaultId: Uuid, groupId: Uuid | null, tagIds: Uuid[]) {
  const wanted = new Set(tagIds);
  const tags = list<Tag>("tag", vaultId)
    .filter((t) => wanted.has(t.id) && t.data.ssh_config_id)
    .sort(
      (a, b) =>
        (b.data.priority ?? 0) - (a.data.priority ?? 0) ||
        cmp(a.data.label.toLowerCase(), b.data.label.toLowerCase()) ||
        cmp(a.id, b.id),
    );
  const groups = list<Group>("group", vaultId);
  const groupPath: string[] = [];
  const chain: { config: Uuid; source: LayerSource }[] = [];
  let cursor = groupId;
  for (let hops = 0; cursor && hops < 64; hops++) {
    const g = groups.find((x) => x.id === cursor);
    if (!g) break;
    groupPath.push(g.data.label);
    if (g.data.ssh_config_id)
      chain.push({
        config: g.data.ssh_config_id,
        source: { kind: "group", id: g.id },
      });
    cursor = g.data.parent_id ?? null;
  }
  const layers = [
    ...tags
      .flatMap((t): { config: Uuid; source: LayerSource }[] =>
        t.data.ssh_config_id
          ? [
              {
                config: t.data.ssh_config_id,
                source: { kind: "tag", id: t.id },
              },
            ]
          : [],
      )
      .reverse(),
    ...chain.reverse(),
  ];
  return {
    groupPath: groupPath.reverse(),
    ssh: layers.map((l) => l.config),
    /** Which tag or group each entry of `ssh` belongs to, same order. */
    sources: layers.map((l) => l.source),
    tags: tags.map((t) => t.data.label),
  };
}

/**
 * Merge configs (lowest first) and find the username to fall back on: the nearest non-empty one
 * among the layers' identities. Key, password and certificate still come whole from the nearest
 * layer with an identity.
 */
function mergeLayers(vaultId: Uuid, ids: Uuid[]) {
  const ssh: SshConfig = {};
  const identities: Uuid[] = [];
  for (const cid of ids) {
    const c = get<SshConfig>(cid, "ssh_config");
    if (c?.vaultId !== vaultId) continue;
    if (c.data.identity_id) identities.push(c.data.identity_id);
    mergeSsh(ssh, c.data);
  }
  // A layer that says "none" on purpose stopped the lower ones; drop the marker.
  for (const f of REF_FIELDS) if (ssh[f] === NONE_ID) ssh[f] = null;
  let username: string | null = null;
  for (const iid of [...identities].reverse()) {
    const i = get<Identity>(iid, "identity");
    if (i?.vaultId === vaultId && i.data.username) {
      username = i.data.username;
      break;
    }
  }
  return { ssh, username };
}

export interface Resolved {
  host: Ent<Host>;
  groupPath: string[];
  ssh: SshConfig;
  identity: Ent<Identity> | null;
  key: Ent<SshKey> | null;
  certificate: Ent<SshCertificate> | null;
  tags: string[];
}

export function resolve(hostId: Uuid): Resolved {
  const host = require<Host>(hostId, "host");
  const tagIds = hostTagIds(host);
  const layers = defaultsLayers(host.vaultId, host.data.group_id ?? null, tagIds);
  const { ssh, username } = mergeLayers(host.vaultId, [
    ...layers.ssh,
    ...(host.data.ssh_config_id ? [host.data.ssh_config_id] : []),
  ]);
  let identity = get<Identity>(ssh.identity_id, "identity");
  // A layer that sets only the key (say the group) still logs in with the username a lower layer
  // sets (say a tag). On a copy: the stored identity stays as it is.
  if (identity && !identity.data.username && !identity.data.ssh_id && username)
    identity = { ...identity, data: { ...identity.data, username } };
  const key = get<SshKey>(identity?.data.ssh_key_id, "ssh_key");
  const certificate =
    get<SshCertificate>(identity?.data.ssh_certificate_id, "ssh_certificate") ??
    (key
      ? (list<SshCertificate>("ssh_certificate", host.vaultId).find(
          (c) => c.data.ssh_key_id === key.id,
        ) ?? null)
      : null);
  const wanted = new Set(tagIds);
  const tags = list<Tag>("tag", host.vaultId)
    .filter((t) => wanted.has(t.id))
    .map((t) => t.data.label)
    .sort();
  return {
    host,
    groupPath: layers.groupPath,
    ssh,
    identity,
    key,
    certificate,
    tags,
  };
}

// ── hosts ─────────────────────────────────────────────────────────────────

/** No SSH, Telnet, RDP, WebDAV, S3, serial or Web section. */
const sectionless = (h: Host) =>
  ![
    h.ssh_config_id,
    h.telnet_config_id,
    h.rdp,
    h.webdav_config_id,
    h.s3_config_id,
    h.serial_config_id,
    h.web,
  ].some(Boolean);

/** A host saved without any connection yet: nothing to connect to (not SSH). */
export const isBare = (h: Host) => !!h.no_sections && sectionless(h);

function protocolOf(h: Host): string {
  if (isBare(h)) return "none";
  const others = [
    h.ssh_config_id,
    h.telnet_config_id,
    h.rdp,
    h.webdav_config_id,
    h.s3_config_id,
  ].some(Boolean);
  if (h.serial_config_id && !(others || h.web)) return "serial";
  if (h.web && !others) return "web";
  if (h.ssh_config_id || !(h.telnet_config_id || h.rdp || h.webdav_config_id || h.s3_config_id))
    return "ssh";
  if (h.telnet_config_id) return "telnet";
  if (h.rdp) return "rdp";
  if (h.webdav_config_id) return "webdav";
  return "s3";
}

// Stored as "4", "6", "prefer4", "prefer6" or "" (Auto), as on desktop,
// Android and iOS. Older Android builds wrote "ipv4"/"ipv6"; those and
// "v4"/"v6" read as the same choice, so a host set on another client shows
// its setting here too.
/** Most other addresses a host may have (`labterm_core::net::MAX_EXTRA_ADDRESSES`). */
const MAX_EXTRA_ADDRESSES = 8;

/** An IP literal (IPv6 with an optional `%zone`) or a DNS name, as `labterm-client` checks it. */
function validAddress(a: string): boolean {
  const pct = a.indexOf("%");
  const ip = pct < 0 ? a : a.slice(0, pct);
  const zone = pct < 0 ? "" : a.slice(pct + 1);
  const v4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(ip);
  const v6 = ip.includes(":") && /^[0-9a-fA-F:.]+$/.test(ip);
  if (v4 || v6) return !a.includes("%") || (v6 && /^[A-Za-z0-9._-]{1,64}$/.test(zone));
  return (
    !a.includes("%") &&
    a.length <= 253 &&
    a.split(".").every((l) => l.length > 0 && l.length <= 63 && /^[A-Za-z0-9_-]+$/.test(l))
  );
}

/**
 * The extra addresses as saved, the same as the desktop and mobile apps save them: trimmed, IPv6
 * brackets removed, empty entries, duplicates and the main address dropped.
 */
export function cleanExtraAddresses(main: string, list: string[]): string[] {
  const out: string[] = [];
  for (const raw of list) {
    const t = raw.trim();
    const a = /^\[.*\]$/.test(t) ? t.slice(1, -1) : t;
    if (!a) continue;
    const lower = a.toLowerCase();
    if (lower === main.trim().toLowerCase() || out.some((o) => o.toLowerCase() === lower)) continue;
    if (!validAddress(a))
      fail("invalid", '"{address}" is not an IP address or host name', { address: a });
    out.push(a);
  }
  if (out.length > MAX_EXTRA_ADDRESSES)
    fail("invalid", "a host can have at most {count} other addresses", {
      count: MAX_EXTRA_ADDRESSES,
    });
  return out;
}

export const ipVersion = (v?: string): "auto" | "prefer4" | "prefer6" | "4" | "6" => {
  const s = (v ?? "").trim().toLowerCase();
  if (s === "4" || s === "v4" || s === "ipv4") return "4";
  if (s === "6" || s === "v6" || s === "ipv6") return "6";
  if (s === "prefer4" || s === "prefer6") return s;
  return "auto";
};

export function hostCard(id: Uuid) {
  const r = resolve(id);
  const h = r.host;
  return {
    id: h.id,
    vaultId: h.vaultId,
    label: h.data.label,
    address: h.data.address,
    groupId: h.data.group_id ?? null,
    groupPath: r.groupPath,
    protocol: protocolOf(h.data),
    username: r.identity?.data.username ?? "",
    port: r.ssh.port ?? 22,
    telnetPort: null,
    webdavUrl: null,
    s3Url: null,
    useMosh: false,
    tags: r.tags,
    osName: h.data.os_name ?? null,
    icon: h.data.icon ?? null,
    color: h.data.color ?? null,
    ipVersion: ipVersion(h.data.ip_version),
    extraAddresses: h.data.extra_addresses ?? [],
    notes: h.data.notes ?? "",
    sortOrder: h.data.sort_order ?? 0,
    filesProvider: false,
    updatedAt: h.updatedAt,
    lastConnected:
      (s().settings["hatch.lastConnected"] as Record<string, string> | undefined)?.[h.id] ?? null,
    cloudProvider: h.data.cloud_instance_type ?? null,
    webLinks: webLinks(h.id),
    webVia: (() => {
      const via = get<Host>(h.data.web?.via_host_id, "host");
      return via ? via.data.label || via.data.address : null;
    })(),
    docker: !!h.data.docker,
    rdpPort: h.data.rdp ? (h.data.rdp.port ?? 3389) : null,
    wake: !!h.data.mac_address?.trim(),
    dirty: h.dirty,
  };
}

export function hostCards(vaultId: Uuid | null) {
  return list<Host>("host", vaultId)
    .filter(acl.hostVisible)
    .map((h) => hostCard(h.id))
    .sort(byOrder);
}

interface Flat {
  identityId: Uuid | null;
  username: string;
  sshKeyId: Uuid | null;
  sshCertificateId: Uuid | null;
  hasPassword: boolean;
  hasTotp: boolean;
  sshId: boolean;
  sshIdKeyType: string | null;
}

function flatten(id: Uuid | null | undefined): Flat {
  const i = get<Identity>(id, "identity");
  const empty: Flat = {
    identityId: null,
    username: "",
    sshKeyId: null,
    sshCertificateId: null,
    hasPassword: false,
    hasTotp: false,
    sshId: false,
    sshIdKeyType: null,
  };
  if (!i) return empty;
  if (i.data.is_visible) return { ...empty, identityId: i.id };
  return {
    identityId: null,
    username: i.data.username,
    sshKeyId: i.data.ssh_key_id ?? null,
    sshCertificateId: i.data.ssh_certificate_id ?? null,
    hasPassword: some(i.data.password),
    hasTotp: some(i.data.totp_secret),
    sshId: !!i.data.ssh_id,
    sshIdKeyType: i.data.ssh_id_key_type ?? null,
  };
}

export function hostForm(id: Uuid) {
  const h = require<Host>(id, "host");
  const ssh = get<SshConfig>(h.data.ssh_config_id, "ssh_config")?.data ?? null;
  const login = flatten(ssh?.identity_id);
  return {
    id: h.id,
    vaultId: h.vaultId,
    label: h.data.label,
    address: h.data.address,
    groupId: h.data.group_id ?? null,
    // Sectionless rows edit as SSH (they live on group defaults) unless saved bare on purpose.
    ssh:
      ssh !== null ||
      (![
        h.data.telnet_config_id,
        h.data.rdp,
        h.data.webdav_config_id,
        h.data.s3_config_id,
        h.data.web,
      ].some(Boolean) &&
        !h.data.no_sections),
    port: ssh?.port ?? null,
    username: login.username,
    password: null,
    totpSecret: null,
    sshKeyId: login.sshKeyId,
    sshCertificateId: login.sshCertificateId,
    identityId: login.identityId,
    adminIdentityId: ssh?.admin_identity_id ?? null,
    sshId: login.sshId,
    sshIdKeyType: login.sshIdKeyType,
    tagIds: h.data.tag_ids ?? [],
    notes: h.data.notes ?? "",
    osName: h.data.os_name ?? null,
    icon: h.data.icon ?? null,
    color: h.data.color ?? null,
    ipVersion: ipVersion(h.data.ip_version),
    extraAddresses: h.data.extra_addresses ?? [],
    agentForwarding: !!ssh?.agent_forwarding,
    forwardX11: !!ssh?.forward_x11,
    startupSnippetId: h.data.startup_snippet_id ?? null,
    shellIntegration: h.data.shell_integration ?? null,
    hostChainId: ssh?.host_chain_id ?? null,
    proxyId: ssh?.proxy_id ?? null,
    gatewayId: ssh?.gateway_id ?? null,
    transportId: ssh?.transport_id ?? null,
    macAddress: h.data.mac_address ?? null,
    wol: h.data.wol
      ? {
          broadcast: h.data.wol.broadcast ?? null,
          port: h.data.wol.port ?? null,
          viaHostId: h.data.wol.via_host_id ?? null,
          beforeConnect: !!h.data.wol.before_connect,
        }
      : null,
    telnet: null,
    webdav: null,
    s3: null,
    // Serial consoles open from desktop and Android only; the web keeps the
    // host's console as it is (hostSave never touches serial_config_id).
    serial: null,
    web: h.data.web
      ? {
          transportId: h.data.web.transport_id ?? null,
          viaHostId: h.data.web.via_host_id ?? null,
        }
      : null,
    docker: h.data.docker ?? null,
    rdp: rdpForm(h.data.rdp),
    envVariables: ssh?.env_variables ?? [],
    keepAliveInterval: ssh?.keep_alive_interval ?? null,
    timeout: ssh?.timeout ?? null,
    colorScheme: ssh?.color_scheme ?? null,
    charset: ssh?.charset ?? null,
    backspace: (h.data.backspace as string | null | undefined) ?? null,
    useMosh: !!ssh?.use_mosh,
    moshServerCommand: ssh?.mosh_server_command ?? null,
    hasPassword: login.hasPassword,
    hasTotp: login.hasTotp,
    filesProvider: false,
  };
}

interface LoginFields {
  identityId: Uuid | null;
  username: string;
  password: string | null;
  totpSecret: string | null;
  sshKeyId: Uuid | null;
  sshCertificateId: Uuid | null;
  sshId?: boolean;
  sshIdKeyType?: string | null;
}

/** The hidden identity an inline config uses, created, updated or dropped from the form. */
function inlineIdentity(
  vaultId: Uuid,
  current: Uuid | null | undefined,
  label: string,
  f: LoginFields,
): Uuid | null {
  if (f.identityId) {
    const prev = get<Identity>(current, "identity");
    if (prev && !prev.data.is_visible && prev.id !== f.identityId) remove(prev.id);
    return f.identityId;
  }
  const prev = get<Identity>(current, "identity");
  const hidden = prev && !prev.data.is_visible ? prev : null;
  const password = f.password === null ? (hidden?.data.password ?? null) : f.password || null;
  const totp = f.totpSecret === null ? (hidden?.data.totp_secret ?? null) : f.totpSecret || null;
  // eslint-disable-next-line @typescript-eslint/prefer-nullish-coalescing -- an empty string means unset
  const wanted = f.username.trim() || password || f.sshKeyId || f.sshCertificateId || f.sshId;
  if (!wanted) {
    if (hidden) remove(hidden.id);
    return null;
  }
  const data: Identity = {
    ...(hidden?.data ?? {}),
    label,
    username: f.username.trim(),
    password,
    totp_secret: totp,
    ssh_key_id: f.sshKeyId,
    ssh_certificate_id: f.sshCertificateId,
    is_visible: false,
    ssh_id: !!f.sshId,
    ssh_id_key_type: f.sshIdKeyType ?? null,
  };
  return put<Identity>("identity", vaultId, hidden?.id ?? null, data).id;
}

/** The RDP section as the editor shows it, with its login flattened. */
function rdpForm(r: HostRdp | null | undefined): RdpFormIn | null {
  if (!r) return null;
  const login = flatten(r.identity_id);
  const inline = get<Identity>(r.identity_id, "identity");
  return {
    port: r.port ?? null,
    username: login.username,
    password: null,
    domain: inline && !inline.data.is_visible ? (inline.data.domain ?? null) : null,
    identityId: login.identityId,
    hasPassword: login.hasPassword,
    transportId: r.transport_id ?? null,
    viaHostId: r.via_host_id ?? null,
    viaSsh: !!r.via_ssh,
    security: r.security ?? "",
    width: r.width ?? null,
    height: r.height ?? null,
    certPins: r.cert_pins ?? [],
  };
}

/** The RDP section as saved, checked like labterm_client::hosts::clean_rdp_section. */
function cleanRdp(
  r: RdpFormIn,
  f: { id: Uuid | null; vaultId: Uuid; ssh: boolean },
): Omit<HostRdp, "identity_id"> {
  if (r.security !== "" && r.security !== "nla" && r.security !== "tls")
    fail("invalid", "Unknown RDP security");
  if ((r.width === null) !== (r.height === null))
    fail("invalid", "Set both the width and the height of the desktop, or neither");
  for (const v of [r.width, r.height])
    if (v !== null && (v < RDP_MIN_SIZE || v > RDP_MAX_SIZE))
      fail("invalid", "The desktop size must be between 200 and 8192 pixels");
  if (r.viaSsh && r.viaHostId)
    fail("invalid", "Pick either this host's SSH or another SSH host for the remote desktop");
  if (r.viaSsh && !f.ssh)
    fail("invalid", "Through this host's SSH needs an SSH section; add one first");
  if (r.viaHostId) {
    const via = get<Host>(r.viaHostId, "host");
    if (!via || via.id === f.id || via.vaultId !== f.vaultId || !via.data.ssh_config_id)
      fail("invalid", "Pick an SSH host in this vault to reach the remote desktop through");
  }
  const out: Omit<HostRdp, "identity_id"> = {};
  if (r.port !== null) out.port = r.port;
  if (r.transportId) out.transport_id = r.transportId;
  if (r.viaHostId) out.via_host_id = r.viaHostId;
  if (r.viaSsh) out.via_ssh = true;
  if (r.security) out.security = r.security;
  if (r.width !== null && r.height !== null) {
    out.width = r.width;
    out.height = r.height;
  }
  const pins = normalizePins(r.certPins);
  if (pins.length) out.cert_pins = pins;
  return out;
}

/** The Docker section as saved, checked like the desktop does (labterm_client::docker). */
function cleanDocker(d: HostDocker | null): HostDocker | null {
  if (!d) return null;
  const source = d.source === "cli" ? "cli" : "";
  if (d.source && d.source !== "api" && d.source !== "cli")
    fail("invalid", "Unknown Docker source");
  const socket = (d.socket ?? "").trim() || null;
  if (socket && (!/^\/[A-Za-z0-9/._@-]{1,255}$/.test(socket) || socket.split("/").includes("..")))
    fail("invalid", "Not a socket path");
  const project = (d.project ?? "").trim() || null;
  if (project && !/^[a-z0-9_-]{1,128}$/.test(project))
    fail("invalid", "Not a Compose project name (lowercase letters, digits, - and _)");
  const out: HostDocker = {};
  if (source) out.source = source;
  if (socket && socket !== "/var/run/docker.sock") out.socket = socket;
  if (d.sudo) out.sudo = true;
  if (project) out.project = project;
  return out;
}

/** The host editor's form as the UI sends it back (a new host has no id yet). */
export type HostFormIn = Omit<ReturnType<typeof hostForm>, "id" | "password" | "totpSecret"> & {
  id: Uuid | null;
  password: string | null;
  totpSecret: string | null;
};

export function hostSave(f: HostFormIn) {
  const address = f.address.trim();
  if (!address) fail("invalid", "Enter an address");
  vault(f.vaultId);
  const prev = f.id ? require<Host>(f.id, "host") : null;
  if (prev && prev.vaultId !== f.vaultId) fail("invalid", "Use Move to vault to change the vault");
  const label = f.label.trim() || address;
  const docker = cleanDocker(f.docker ?? null);
  if (docker && !f.ssh)
    fail("invalid", "The Docker section reads through SSH; add an SSH section first");
  if (f.web?.viaHostId) {
    const via = get<Host>(f.web.viaHostId, "host");
    if (!via || via.id === f.id || via.vaultId !== f.vaultId || !via.data.ssh_config_id)
      fail("invalid", "Pick an SSH host in this vault to reach the web UI through");
  }
  const prevRdp = prev?.data.rdp ?? null;
  let rdp: HostRdp | null = null;
  if (f.rdp) {
    const section = cleanRdp(f.rdp, f);
    const identityId = inlineIdentity(f.vaultId, prevRdp?.identity_id, `${label} (RDP)`, {
      ...f.rdp,
      totpSecret: null,
      sshKeyId: null,
      sshCertificateId: null,
    });
    // The Windows domain lives on the inline login.
    const inline = get<Identity>(identityId, "identity");
    if (inline && !inline.data.is_visible) {
      const domain = (f.rdp.domain ?? inline.data.domain ?? "").trim() || null;
      if ((inline.data.domain ?? null) !== domain)
        put<Identity>("identity", f.vaultId, inline.id, {
          ...inline.data,
          domain,
        });
    }
    rdp = { ...section, identity_id: identityId };
  } else if (prevRdp) {
    const i = get<Identity>(prevRdp.identity_id, "identity");
    if (i && !i.data.is_visible) remove(i.id);
  }
  const prevSsh = get<SshConfig>(prev?.data.ssh_config_id, "ssh_config");
  let sshId: Uuid | null = prevSsh?.id ?? null;
  if (f.ssh) {
    const adminId = f.adminIdentityId ?? null;
    if (adminId) {
      const a = get<Identity>(adminId, "identity");
      if (a?.vaultId !== f.vaultId || !a.data.is_admin || !a.data.is_visible)
        fail("invalid", "the admin credential must be a credential marked admin in this vault");
    }
    const identityId = inlineIdentity(f.vaultId, prevSsh?.data.identity_id, label, f);
    const ssh: SshConfig = {
      ...(prevSsh?.data ?? {}),
      port: f.port ?? null,
      identity_id: identityId,
      admin_identity_id: adminId,
      host_chain_id: f.hostChainId,
      proxy_id: f.proxyId,
      gateway_id: f.gatewayId,
      transport_id: f.transportId,
      agent_forwarding: f.agentForwarding,
      forward_x11: f.forwardX11,
      use_mosh: f.useMosh,
      mosh_server_command: f.moshServerCommand,
      // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- forms from older UI code may omit it
      env_variables: (f.envVariables ?? []).filter(([k]) => k.trim()),
      keep_alive_interval: f.keepAliveInterval,
      timeout: f.timeout,
      color_scheme: f.colorScheme,
      charset: f.charset,
    };
    sshId = put<SshConfig>("ssh_config", f.vaultId, sshId, ssh).id;
  } else if (prevSsh) {
    const i = get<Identity>(prevSsh.data.identity_id, "identity");
    if (i && !i.data.is_visible) remove(i.id);
    remove(prevSsh.id);
    sshId = null;
  }
  const data: Host = {
    ...(prev?.data ?? {}),
    label,
    address,
    group_id: f.groupId,
    ssh_config_id: sshId,
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- forms from older UI code may omit it
    tag_ids: f.tagIds ?? [],
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- forms from older UI code may omit it
    notes: f.notes ?? "",
    os_name: f.osName,
    icon: f.icon,
    color: hostColor(f.color),
    ip_version: f.ipVersion === "auto" ? "" : f.ipVersion,
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- forms from older UI code may omit it
    extra_addresses: cleanExtraAddresses(address, f.extraAddresses ?? []),
    mac_address: f.macAddress,
    wol: wolData(f.wol, prev?.id ?? null),
    startup_snippet_id: f.startupSnippetId,
    shell_integration: f.shellIntegration,
    web: f.web ? { transport_id: f.web.transportId, via_host_id: f.web.viaHostId } : null,
    docker,
    rdp,
  };
  // A host may have no section yet; mark it so it doesn't read as an older SSH row.
  if (sectionless(data)) data.no_sections = true;
  else delete data.no_sections;
  const h = put<Host>("host", f.vaultId, prev?.id ?? null, data);
  return hostCard(h.id);
}

/** The stored Wake-on-LAN settings, as the core's `clean_wol` keeps them. */
function wolData(w: HostFormIn["wol"], hostId: Uuid | null): Host["wol"] {
  if (!w) return null;
  const broadcast = w.broadcast?.trim() ?? "";
  if (broadcast && !/^[0-9a-f.:]+$/i.test(broadcast))
    fail("invalid", "not an IP address: {address}", { address: broadcast });
  if (w.port === 0) fail("invalid", "Wake-on-LAN port 0");
  if (w.viaHostId && w.viaHostId === hostId)
    fail("invalid", "a host can't wake itself: pick another host to send the packet from");
  const out = {
    ...(broadcast ? { broadcast } : {}),
    ...(w.port ? { port: w.port } : {}),
    ...(w.viaHostId ? { via_host_id: w.viaHostId } : {}),
    ...(w.beforeConnect ? { before_connect: true } : {}),
  };
  return Object.keys(out).length ? out : null;
}

export function hostDelete(id: Uuid) {
  const h = get<Host>(id, "host");
  if (!h) return null;
  const ssh = get<SshConfig>(h.data.ssh_config_id, "ssh_config");
  if (ssh) {
    const i = get<Identity>(ssh.data.identity_id, "identity");
    if (i && !i.data.is_visible) remove(i.id);
    remove(ssh.id);
  }
  if (h.data.serial_config_id && get(h.data.serial_config_id, "serial_config"))
    remove(h.data.serial_config_id);
  const rdpLogin = get<Identity>(h.data.rdp?.identity_id, "identity");
  if (rdpLogin && !rdpLogin.data.is_visible) remove(rdpLogin.id);
  for (const t of list<{ host_id: Uuid }>("tag_host", h.vaultId))
    if (t.data.host_id === id) remove(t.id);
  remove(id);
  return null;
}

export function hostDuplicate(id: Uuid) {
  const f = hostForm(id);
  return copyHost(id, f.groupId, `${f.label} (copy)`);
}

/** The password of an inline (hidden) login, so a copy keeps working. */
function inlinePassword(sshConfigId: Uuid | null | undefined) {
  const ssh = get<SshConfig>(sshConfigId, "ssh_config");
  const hidden = get<Identity>(ssh?.data.identity_id, "identity");
  return hidden && !hidden.data.is_visible ? (hidden.data.password ?? null) : null;
}

/** Copy a host into `groupId` of its own vault; `label` defaults to the original's. */
function copyHost(id: Uuid, groupId: Uuid | null, label?: string) {
  const f = hostForm(id);
  const src = require<Host>(id, "host");
  const rdpLogin = get<Identity>(src.data.rdp?.identity_id, "identity");
  return hostSave({
    ...f,
    id: null,
    groupId,
    label: label ?? f.label,
    password: inlinePassword(src.data.ssh_config_id),
    rdp: f.rdp && {
      ...f.rdp,
      password: rdpLogin && !rdpLogin.data.is_visible ? (rdpLogin.data.password ?? null) : null,
    },
  });
}

export function hostsMove(ids: Uuid[], groupId: Uuid | null) {
  for (const id of ids) {
    const h = require<Host>(id, "host");
    put<Host>("host", h.vaultId, h.id, { ...h.data, group_id: groupId });
  }
  return null;
}

// ── groups ────────────────────────────────────────────────────────────────

export function groupNodes(vaultId: Uuid | null) {
  const all = list<Group>("group", vaultId);
  // Hidden hosts and groups leave the tree; a hidden group stays when it holds a visible host.
  const hosts = list<Host>("host", vaultId).filter(acl.hostVisible);
  const shown = acl.visibleGroups(all, hosts);
  const groups = all.filter((g) => shown.has(g.id));
  return groups
    .map((g) => ({
      id: g.id,
      vaultId: g.vaultId,
      label: g.data.label,
      parentId: g.data.parent_id ?? null,
      sortOrder: g.data.sort_order ?? 0,
      hostCount: hosts.filter((h) => h.data.group_id === g.id).length,
      groupCount: groups.filter((c) => c.data.parent_id === g.id).length,
      hasConfig: !!g.data.ssh_config_id,
      icon: g.data.icon ?? null,
      color: g.data.color ?? null,
    }))
    .sort(byOrder);
}

function groupNode(id: Uuid) {
  const g = require<Group>(id, "group");
  return (
    groupNodes(g.vaultId).find((n) => n.id === id) ??
    fail("not_found", "Not found: {kind}", { kind: "group" })
  );
}

function ancestors(vaultId: Uuid, id: Uuid | null): Uuid[] {
  const groups = list<Group>("group", vaultId);
  const out: Uuid[] = [];
  let c = id;
  while (c && out.length < 64) {
    out.push(c);
    c = groups.find((g) => g.id === c)?.data.parent_id ?? null;
  }
  return out;
}

export function groupSave(a: {
  vaultId: Uuid;
  id: Uuid | null;
  label: string;
  parentId: Uuid | null;
}) {
  const label = a.label.trim();
  if (!label) fail("invalid", "Enter a name");
  if (a.id && ancestors(a.vaultId, a.parentId).includes(a.id))
    fail("invalid", "A group can't be inside itself");
  const prev = a.id ? require<Group>(a.id, "group") : null;
  const g = put<Group>("group", a.vaultId, prev?.id ?? null, {
    ...(prev?.data ?? {}),
    label,
    parent_id: a.parentId,
  });
  return groupNode(g.id);
}

/** A group's or tag's SSH defaults as the editors show them (labterm-client `load_defaults`). */
function loadDefaults(sshConfigId: Uuid | null | undefined) {
  const ssh = get<SshConfig>(sshConfigId, "ssh_config")?.data ?? null;
  const login = flatten(ssh?.identity_id);
  return {
    port: ssh?.port ?? null,
    username: login.username,
    password: null,
    totpSecret: null,
    sshKeyId: login.sshKeyId,
    sshCertificateId: login.sshCertificateId,
    identityId: login.identityId,
    sshId: login.sshId,
    sshIdKeyType: login.sshIdKeyType,
    hasPassword: login.hasPassword,
    hasTotp: login.hasTotp,
    agentForwarding: !!ssh?.agent_forwarding,
    forwardX11: !!ssh?.forward_x11,
    hostChainId: ssh?.host_chain_id ?? null,
    proxyId: ssh?.proxy_id ?? null,
    envVariables: ssh?.env_variables ?? [],
    keepAliveInterval: ssh?.keep_alive_interval ?? null,
    timeout: ssh?.timeout ?? null,
    oidcKeyId: (ssh?.oidc_key_id as Uuid | null | undefined) ?? null,
    transportId: ssh?.transport_id ?? null,
  };
}

type DefaultsIn = ReturnType<typeof loadDefaults> & {
  password: string | null;
  totpSecret: string | null;
};

/**
 * Write a group's or tag's SSH defaults; returns the config id to store on the owner, or null
 * when nothing is set (the old config is then removed). Fields the editors don't show are kept.
 */
function saveDefaults(
  vaultId: Uuid,
  prevId: Uuid | null | undefined,
  f: DefaultsIn,
  label: string,
) {
  const prevSsh = get<SshConfig>(prevId, "ssh_config");
  const oidcKeyId = f.oidcKeyId;
  if (oidcKeyId && oidcKeyId !== NONE_ID) {
    const k = get<SshKey>(oidcKeyId, "ssh_key");
    if (k?.vaultId !== vaultId || k.data.key_type !== "opkssh")
      fail("invalid", "Pick an OpenID key from the same vault");
  }
  const identityId = inlineIdentity(vaultId, prevSsh?.data.identity_id, label, f);
  const ssh: SshConfig = {
    ...(prevSsh?.data ?? {}),
    port: f.port,
    identity_id: identityId,
    host_chain_id: f.hostChainId,
    proxy_id: f.proxyId,
    agent_forwarding: f.agentForwarding,
    forward_x11: f.forwardX11,
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- forms from older UI code may omit it
    env_variables: (f.envVariables ?? []).filter(([k]) => k.trim()),
    keep_alive_interval: f.keepAliveInterval,
    timeout: f.timeout,
    oidc_key_id: oidcKeyId,
    transport_id: f.transportId,
  };
  const empty =
    !ssh.port &&
    !identityId &&
    !ssh.agent_forwarding &&
    !ssh.forward_x11 &&
    !ssh.env_variables?.length &&
    !ssh.keep_alive_interval &&
    !ssh.timeout &&
    !ssh.host_chain_id &&
    !ssh.proxy_id &&
    !ssh.transport_id &&
    !oidcKeyId;
  if (empty) {
    if (prevSsh) remove(prevSsh.id);
    return null;
  }
  return put<SshConfig>("ssh_config", vaultId, prevSsh?.id ?? null, ssh).id;
}

/** Remove a group's or tag's SSH defaults together with their inline identity. */
function deleteDefaults(sshConfigId: Uuid | null | undefined) {
  const ssh = get<SshConfig>(sshConfigId, "ssh_config");
  if (!ssh) return;
  const i = get<Identity>(ssh.data.identity_id, "identity");
  if (i && !i.data.is_visible) remove(i.id);
  remove(ssh.id);
}

export function groupForm(id: Uuid) {
  const g = require<Group>(id, "group");
  return {
    id: g.id,
    vaultId: g.vaultId,
    label: g.data.label,
    parentId: g.data.parent_id ?? null,
    icon: g.data.icon ?? null,
    color: g.data.color ?? null,
    ...loadDefaults(g.data.ssh_config_id),
  };
}

export function groupSaveForm(f: ReturnType<typeof groupForm> & DefaultsIn & { id: Uuid | null }) {
  const node = groupSave({
    vaultId: f.vaultId,
    id: f.id,
    label: f.label,
    parentId: f.parentId,
  });
  const g = require<Group>(node.id, "group");
  const sshId = saveDefaults(f.vaultId, g.data.ssh_config_id, f, f.label);
  put<Group>("group", g.vaultId, g.id, {
    ...g.data,
    icon: f.icon,
    color: hostColor(f.color),
    ssh_config_id: sshId,
  });
  return groupNode(g.id);
}

/** Deep-copy a group (SSH defaults, sub-groups and hosts) next to the original (labterm-client `duplicate_group`). */
export function groupDuplicate(id: Uuid) {
  const src = require<Group>(id, "group");
  return groupNode(copyGroupTree(id, src.data.parent_id ?? null, `${src.data.label} copy`));
}

// `seen` ends the walk on a parent cycle from a sync conflict.
function copyGroupTree(
  id: Uuid,
  parentId: Uuid | null,
  label?: string,
  seen = new Set<Uuid>(),
): Uuid {
  seen.add(id);
  const src = require<Group>(id, "group");
  // Read the children first: the copy must not pick up what it creates itself.
  const hosts = list<Host>("host", src.vaultId).filter((h) => h.data.group_id === id);
  const clusters = list<{ group_id?: Uuid | null }>("cluster", src.vaultId).filter(
    (c) => c.data.group_id === id,
  );
  const links = list<{ group_id?: Uuid | null }>("web_link", src.vaultId).filter(
    (w) => w.data.group_id === id,
  );
  const groups = list<Group>("group", src.vaultId).filter((g) => g.data.parent_id === id);
  const f = groupForm(id);
  // The form type is the editor's (an existing id, no password); a new copy needs both widened.
  const node = groupSaveForm({
    ...f,
    id: null,
    parentId,
    label: label ?? f.label,
    password: inlinePassword(src.data.ssh_config_id),
    totpSecret: null,
  } as unknown as Parameters<typeof groupSaveForm>[0]);
  for (const h of hosts) copyHost(h.id, node.id);
  for (const c of clusters) put("cluster", src.vaultId, null, { ...c.data, group_id: node.id });
  for (const w of links) put("web_link", src.vaultId, null, { ...w.data, group_id: node.id });
  for (const g of groups) if (!seen.has(g.id)) copyGroupTree(g.id, node.id, undefined, seen);
  return node.id;
}

// `seen` ends a recursive delete on a parent cycle from a sync conflict.
export function groupDelete(id: Uuid, recursive: boolean, seen = new Set<Uuid>()) {
  seen.add(id);
  const g = get<Group>(id, "group");
  if (!g) return null;
  const parent = g.data.parent_id ?? null;
  for (const h of list<Host>("host", g.vaultId).filter((x) => x.data.group_id === id)) {
    if (recursive) hostDelete(h.id);
    else put<Host>("host", h.vaultId, h.id, { ...h.data, group_id: parent });
  }
  // Clusters and web links live in groups too (labterm-client `delete_group`).
  for (const kind of ["cluster", "web_link"])
    for (const c of list<{ group_id?: Uuid | null }>(kind, g.vaultId).filter(
      (x) => x.data.group_id === id,
    )) {
      if (recursive) remove(c.id);
      else put(kind, c.vaultId, c.id, { ...c.data, group_id: parent });
    }
  for (const c of list<Group>("group", g.vaultId).filter((x) => x.data.parent_id === id)) {
    if (!recursive) put<Group>("group", c.vaultId, c.id, { ...c.data, parent_id: parent });
    else if (!seen.has(c.id)) groupDelete(c.id, true, seen);
  }
  deleteDefaults(g.data.ssh_config_id);
  remove(id);
  return null;
}

/** What a host in `groupId` carrying `tagIds` inherits (groups win over tags). */
export function inherited(groupId: Uuid | null, vaultId: Uuid | null = null, tagIds: Uuid[] = []) {
  const empty = {
    groupPath: [] as string[],
    tags: [] as string[],
    port: null as number | null,
    username: null as string | null,
    hasPassword: false,
    hasTotp: false,
    sshKeyId: null as Uuid | null,
    sshKeyLabel: null as string | null,
    identityId: null as Uuid | null,
    identityLabel: null as string | null,
    sshId: false,
    agentForwarding: false,
    forwardX11: false,
    hostChainId: null as Uuid | null,
    proxyId: null as Uuid | null,
    transportId: null as Uuid | null,
    oidcKeyId: null as Uuid | null,
    keepAliveInterval: null as number | null,
    timeout: null as number | null,
    envVariables: [] as [string, string][],
  };
  const g = get<Group>(groupId, "group");
  const vault = vaultId ?? g?.vaultId ?? null;
  if (!vault || (groupId && g?.vaultId !== vault)) return empty;
  const layers = defaultsLayers(vault, groupId, tagIds);
  const { ssh, username } = mergeLayers(vault, layers.ssh);
  const i = get<Identity>(ssh.identity_id, "identity");
  const k = get<SshKey>(i?.data.ssh_key_id, "ssh_key");
  return {
    ...empty,
    groupPath: layers.groupPath,
    tags: layers.tags,
    port: ssh.port ?? null,
    // Same fall-through as `resolve`: an empty username takes a lower layer's.
    // eslint-disable-next-line @typescript-eslint/prefer-nullish-coalescing -- an empty string means unset
    username: i?.data.username || (i?.data.ssh_id ? null : username),
    hasPassword: some(i?.data.password),
    hasTotp: some(i?.data.totp_secret),
    sshKeyId: k?.id ?? null,
    sshKeyLabel: k?.data.label ?? null,
    identityId: i?.data.is_visible ? i.id : null,
    identityLabel: i?.data.is_visible ? i.data.label : null,
    sshId: !!i?.data.ssh_id,
    agentForwarding: !!ssh.agent_forwarding,
    forwardX11: !!ssh.forward_x11,
    hostChainId: ssh.host_chain_id ?? null,
    proxyId: ssh.proxy_id ?? null,
    transportId: ssh.transport_id ?? null,
    oidcKeyId: (ssh.oidc_key_id as Uuid | null | undefined) ?? null,
    keepAliveInterval: ssh.keep_alive_interval ?? null,
    timeout: ssh.timeout ?? null,
    envVariables: ssh.env_variables ?? [],
  };
}

// ── tags ──────────────────────────────────────────────────────────────────

export function tags(vaultId: Uuid | null) {
  const hosts = list<Host>("host", vaultId);
  return list<Tag>("tag", vaultId)
    .map((t) => ({
      id: t.id,
      vaultId: t.vaultId,
      label: t.data.label,
      color: t.data.color ?? null,
      hosts: hosts.filter((h) => h.data.tag_ids?.includes(t.id)).length,
      hasConfig: !!t.data.ssh_config_id,
      priority: t.data.priority ?? 0,
    }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

function tagInfo(id: Uuid) {
  const t = require<Tag>(id, "tag");
  const info = tags(t.vaultId).find((x) => x.id === id);
  if (!info) fail("not_found", "Not found: {kind}", { kind: "tag" });
  return info;
}

function normalizeTagColor(color: string | null | undefined) {
  const c = (color ?? "").trim().toLowerCase();
  if (!c) return null;
  const hex = c.startsWith("#") ? c.slice(1) : c;
  if (![3, 6].includes(hex.length) || !/^[0-9a-f]+$/.test(hex))
    fail("invalid", "Use a colour like #3a7 or #33aa77");
  return `#${hex}`;
}

/** Host and group colours are stored as `#rrggbb` (same as labterm-client). */
export function hostColor(color: string | null | undefined) {
  const c = normalizeTagColor(color);
  if (c?.length === 4) return `#${c[1]}${c[1]}${c[2]}${c[2]}${c[3]}${c[3]}`;
  return c;
}

/**
 * `entity_save` for a tag, the way the tag pickers create one. The browser saves no other kind
 * this way; an existing tag of the same name is reused.
 */
export function tagCreate(vaultId: Uuid, data: { label?: unknown }) {
  const name = typeof data.label === "string" ? data.label.trim() : "";
  if (!name) fail("invalid", "Enter a name");
  const t =
    list<Tag>("tag", vaultId).find((x) => x.data.label.toLowerCase() === name.toLowerCase()) ??
    put<Tag>("tag", vaultId, null, { label: name });
  return {
    id: t.id,
    vault_id: t.vaultId,
    version: t.version,
    updated_at: t.updatedAt,
    dirty: t.dirty,
    data: t.data,
  };
}

/** Rename and/or recolour a tag; renaming onto another tag's label merges into it. */
export function tagUpdate(id: Uuid, label: string, color: string | null) {
  const t = require<Tag>(id, "tag");
  const name = label.trim();
  if (!name) fail("invalid", "Enter a name");
  const colour = normalizeTagColor(color);
  const other = list<Tag>("tag", t.vaultId).find(
    (x) => x.id !== id && x.data.label.toLowerCase() === name.toLowerCase(),
  );
  if (other) {
    tagsMerge([id], other.id);
    const merged = require<Tag>(other.id, "tag");
    if (colour && merged.data.color !== colour)
      put<Tag>("tag", merged.vaultId, merged.id, {
        ...merged.data,
        color: colour,
      });
    return tagInfo(other.id);
  }
  if (t.data.label !== name || (t.data.color ?? null) !== colour)
    put<Tag>("tag", t.vaultId, t.id, { ...t.data, label: name, color: colour });
  return tagInfo(id);
}

/** Remove a tag, unlink it from every host and drop its settings. */
export function tagDelete(id: Uuid) {
  const t = require<Tag>(id, "tag");
  for (const h of list<Host>("host", t.vaultId))
    if (h.data.tag_ids?.includes(id))
      put<Host>("host", h.vaultId, h.id, {
        ...h.data,
        tag_ids: h.data.tag_ids.filter((x) => x !== id),
      });
  keyorg.retag(t.vaultId, [id], null);
  deleteDefaults(t.data.ssh_config_id);
  remove(id);
  return null;
}

/** Fold `sources` into `target`; the target keeps its settings, the sources' go with them. */
export function tagsMerge(sources: Uuid[], target: Uuid) {
  const tt = require<Tag>(target, "tag");
  const src = sources.filter((x) => x !== target);
  for (const x of src)
    if (require<Tag>(x, "tag").vaultId !== tt.vaultId)
      fail("invalid", "These tags are in different vaults");
  for (const h of list<Host>("host", tt.vaultId)) {
    const ids = h.data.tag_ids ?? [];
    if (!ids.some((x) => src.includes(x))) continue;
    const next = [...new Set(ids.map((x) => (src.includes(x) ? target : x)))];
    put<Host>("host", h.vaultId, h.id, { ...h.data, tag_ids: next });
  }
  keyorg.retag(tt.vaultId, src, target);
  for (const x of src) {
    deleteDefaults(require<Tag>(x, "tag").data.ssh_config_id);
    remove(x);
  }
  return tagInfo(target);
}

/** A tag as its settings dialog sees it: name, colour, priority and SSH defaults. */
export function tagForm(id: Uuid) {
  const t = require<Tag>(id, "tag");
  return {
    id: t.id,
    vaultId: t.vaultId,
    label: t.data.label,
    color: t.data.color ?? null,
    priority: t.data.priority ?? 0,
    ...loadDefaults(t.data.ssh_config_id),
  };
}

export function tagSaveForm(f: ReturnType<typeof tagForm> & DefaultsIn) {
  const t = require<Tag>(f.id, "tag");
  if (t.vaultId !== f.vaultId) fail("invalid", "This tag is in another vault");
  const label = f.label.trim();
  if (!label) fail("invalid", "Enter a name");
  const sshId = saveDefaults(f.vaultId, t.data.ssh_config_id, f, label);
  const priority = Number.isFinite(f.priority)
    ? Math.max(-1000, Math.min(1000, Math.trunc(f.priority)))
    : 0;
  put<Tag>("tag", t.vaultId, t.id, {
    ...t.data,
    ssh_config_id: sshId,
    priority,
  });
  return tagUpdate(f.id, label, f.color);
}

// ── identities ────────────────────────────────────────────────────────────

/**
 * Your links to member credentials both ways (labterm-client `keychain::credential_links`): member
 * credential → your linked credential's label, your credential → "Vault · Login" it fills in.
 * Links live in this browser's vault or a personal vault whose key we sealed ourselves.
 */
function credentialLinks() {
  const own = new Set(
    s()
      .vaults.filter((v) => v.kind === "local" || (v.kind === "personal" && v.key && v.key_self))
      .map((v) => v.id),
  );
  const byMember = new Map<Uuid, string>();
  const byMine = new Map<Uuid, string[]>();
  for (const o of list<{
    scope: string;
    target_vault_id: Uuid;
    target_id?: Uuid | null;
    identity_id?: Uuid | null;
  }>("host_overlay")) {
    if (!own.has(o.vaultId) || o.data.scope !== "credential") continue;
    const tv = s().vaults.find((v) => v.id === o.data.target_vault_id);
    const member = get<Identity>(o.data.target_id, "identity");
    const mine = get<Identity>(o.data.identity_id, "identity");
    if (tv?.kind !== "team" || member?.vaultId !== tv.id || !member.data.per_member) continue;
    if (mine?.vaultId !== o.vaultId) continue;
    byMember.set(member.id, mine.data.label);
    byMine.set(
      mine.id,
      [...(byMine.get(mine.id) ?? []), `${tv.name} · ${member.data.label}`].sort(),
    );
  }
  return { byMember, byMine };
}

export function identityCards(vaultId: Uuid | null) {
  const rules = new Map<Uuid, Map<Uuid, acl.Access>>();
  const links = credentialLinks();
  return list<Identity>("identity", vaultId)
    .filter((i) => i.data.is_visible && acl.itemAccess(rules, i.vaultId, i.id) !== undefined)
    .map((i) => {
      const k = get<SshKey>(i.data.ssh_key_id, "ssh_key");
      return {
        id: i.id,
        vaultId: i.vaultId,
        label: i.data.label,
        username: i.data.username,
        hasPassword: some(i.data.password),
        hasTotp: some(i.data.totp_secret),
        sshKeyId: i.data.ssh_key_id ?? null,
        sshKeyLabel: k?.data.label ?? null,
        sshCertificateId: i.data.ssh_certificate_id ?? null,
        hasCertificate: !!i.data.ssh_certificate_id,
        sshId: !!i.data.ssh_id,
        sshIdKeyType: i.data.ssh_id_key_type ?? null,
        isAdmin: !!i.data.is_admin,
        perMember: !!i.data.per_member,
        linkedLabel: links.byMember.get(i.id) ?? null,
        linkedTo: links.byMine.get(i.id) ?? [],
        domain: i.data.domain ?? null,
        access: acl.itemAccess(rules, i.vaultId, i.id) ?? null,
        updatedAt: i.updatedAt,
      };
    })
    .sort((a, b) => a.label.localeCompare(b.label));
}

export function identitySave(
  f: LoginFields & {
    id: Uuid | null;
    vaultId: Uuid;
    label: string;
    domain?: string | null;
    isAdmin?: boolean | null;
    perMember?: boolean | null;
  },
) {
  const prev = f.id ? require<Identity>(f.id, "identity") : null;
  if (prev) acl.checkItem(prev.vaultId, prev.id, "edit");
  const wasAdmin = !!prev?.data.is_admin;
  const isAdmin = f.isAdmin ?? wasAdmin;
  if (isAdmin !== wasAdmin) {
    // End-to-end encrypted, so the server can't check this: every client refuses it the same way.
    const v = vault(f.vaultId);
    if (v.kind === "team" && v.role !== "manager")
      fail("forbidden", "only vault managers can mark a credential as admin");
  }
  const data: Identity = {
    ...(prev?.data ?? {}),
    label: f.label.trim() || f.username.trim(),
    username: f.username.trim(),
    password: f.password === null ? (prev?.data.password ?? null) : f.password || null,
    totp_secret: f.totpSecret === null ? (prev?.data.totp_secret ?? null) : f.totpSecret || null,
    ssh_key_id: f.sshKeyId,
    ssh_certificate_id: f.sshCertificateId,
    is_visible: true,
    ssh_id: !!f.sshId,
    ssh_id_key_type: f.sshIdKeyType ?? null,
    // `undefined` keeps the stored domain, "" clears it.
    domain:
      f.domain === undefined || f.domain === null
        ? (prev?.data.domain ?? null)
        : f.domain.trim() || null,
  };
  if (isAdmin) data.is_admin = true;
  else delete data.is_admin;
  if (f.perMember ?? !!prev?.data.per_member) {
    // A member credential names a team login and never holds a secret: each member links their own.
    if (vault(f.vaultId).kind !== "team")
      fail("invalid", "member credentials only exist in team vaults");
    if (
      data.password ||
      data.totp_secret ||
      data.ssh_key_id ||
      data.ssh_certificate_id ||
      data.ssh_id ||
      data.bearer_token ||
      data.client_certificate
    )
      fail("invalid", "a member credential holds no password or key: each member links their own");
    data.per_member = true;
  } else delete data.per_member;
  const e = put<Identity>("identity", f.vaultId, prev?.id ?? null, data);
  return (
    identityCards(e.vaultId).find((c) => c.id === e.id) ??
    fail("not_found", "Not found: {kind}", { kind: "identity" })
  );
}

// ── keys ──────────────────────────────────────────────────────────────────

interface KeyInfo {
  keyType: string;
  publicKey: string;
  fingerprint: string;
  bits: number | null;
  encrypted: boolean;
  securityKey?: {
    application: string;
    flags: {
      resident: boolean;
      userPresence: boolean;
      userVerification: boolean;
    } | null;
    credentialId: string | null;
  };
}

const infoCache = new Map<string, KeyInfo | null>();

function keyInfo(k: Ent<SshKey>): KeyInfo | null {
  const ck = `${k.id}:${k.updatedAt}`;
  const hit = infoCache.get(ck);
  if (hit !== undefined) return hit;
  let info: KeyInfo | null = null;
  try {
    info = w.inspectKey(k.data.private_key, null) as KeyInfo;
  } catch {
    /* not readable without its passphrase */
  }
  infoCache.set(ck, info);
  return info;
}

export interface CertInfo {
  certType: string;
  kind: string;
  keyId: string;
  serial: number;
  principals: string[];
  validAfter: string | null;
  validBefore: string | null;
  fingerprint: string;
  caFingerprint: string;
  caKeyType: string;
  validNow: boolean;
}

export function certificateInspect(text: string): CertInfo {
  try {
    return w.inspectCertificate(text.trim(), BigInt(Math.floor(Date.now() / 1000))) as CertInfo;
  } catch (e) {
    fail("invalid", String(e));
  }
}

export function keyCard(id: Uuid, rules = new Map<Uuid, Map<Uuid, acl.Access>>()) {
  const k = require<SshKey>(id, "ssh_key");
  const info = keyInfo(k);
  const cert =
    list<SshCertificate>("ssh_certificate", k.vaultId).find((c) => c.data.ssh_key_id === k.id) ??
    null;
  let certificate: (CertInfo & { id: Uuid | null }) | null = null;
  let certificateUnreadable = false;
  if (cert) {
    try {
      certificate = {
        ...certificateInspect(cert.data.certificate),
        id: cert.id,
      };
    } catch {
      certificateUnreadable = true;
    }
  }
  const comment = (k.data.public_key ?? info?.publicKey ?? "").split(" ").slice(2).join(" ");
  const org = k.data as SshKey & keyorg.KeyOrgFields;
  return {
    id: k.id,
    vaultId: k.vaultId,
    label: k.data.label,
    keyType: info?.keyType ?? k.data.key_type,
    bits: info?.bits ?? 0,
    fingerprint: info?.fingerprint ?? "",
    publicKey: info?.publicKey ?? k.data.public_key ?? "",
    comment,
    encrypted: info?.encrypted ?? false,
    hasPassphrase: some(k.data.passphrase),
    unreadable: info === null && k.data.key_type !== "agent" && k.data.key_type !== "opkssh",
    agentBacked: k.data.key_type === "agent",
    opkssh: k.data.key_type === "opkssh",
    oidc: k.data.key_type === "opkssh" ? (k.data.oidc ?? {}) : null,
    usedBy: list<Identity>("identity", k.vaultId).filter((i) => i.data.ssh_key_id === k.id).length,
    uses: keyorg.effectiveUses(org.uses),
    forLogin: keyorg.forLogin(org.uses),
    tagIds: org.tag_ids ?? [],
    color: org.color ?? null,
    icon: org.icon ?? null,
    notes: org.notes ?? "",
    certificate,
    certificateUnreadable,
    securityKey: info?.securityKey ?? null,
    access: acl.itemAccess(rules, k.vaultId, k.id) ?? null,
    updatedAt: k.updatedAt,
    dirty: k.dirty,
  };
}

export function keyCards(vaultId: Uuid | null) {
  const rules = new Map<Uuid, Map<Uuid, acl.Access>>();
  return list<SshKey>("ssh_key", vaultId)
    .filter((k) => acl.itemAccess(rules, k.vaultId, k.id) !== undefined)
    .map((k) => keyCard(k.id, rules))
    .sort((a, b) => a.label.localeCompare(b.label));
}

export function keyInspect(text: string) {
  try {
    const i = w.inspectKey(text, null) as KeyInfo;
    return {
      keyType: i.keyType,
      bits: i.bits ?? 0,
      fingerprint: i.fingerprint,
      publicKey: i.publicKey,
      comment: i.publicKey.split(" ").slice(2).join(" "),
      encrypted: i.encrypted,
      putty: text.trimStart().startsWith("PuTTY-User-Key-File-"),
    };
  } catch (e) {
    fail("invalid", String(e));
  }
}

function setCertificate(keyId: Uuid, certificate: string | null) {
  const k = require<SshKey>(keyId, "ssh_key");
  const prev = list<SshCertificate>("ssh_certificate", k.vaultId).find(
    (c) => c.data.ssh_key_id === keyId,
  );
  if (!certificate?.trim()) {
    if (prev) remove(prev.id);
    return;
  }
  certificateInspect(certificate);
  put<SshCertificate>("ssh_certificate", k.vaultId, prev?.id ?? null, {
    label: k.data.label,
    certificate: certificate.trim(),
    ssh_key_id: keyId,
  });
}

export function keyGenerate(f: {
  vaultId: Uuid;
  label: string;
  algorithm: unknown;
  comment: string;
  passphrase: string | null;
  rememberPassphrase: boolean;
}) {
  if (f.algorithm !== "ed25519") fail("unsupported", "The web app generates Ed25519 keys only");
  const g = w.generateKey(f.comment || f.label, f.passphrase) as KeyInfo & {
    privateKey: string;
  };
  const e = put<SshKey>("ssh_key", f.vaultId, null, {
    label: f.label.trim() || "Ed25519 key",
    private_key: g.privateKey,
    public_key: g.publicKey,
    passphrase: f.rememberPassphrase ? f.passphrase : null,
    key_type: g.keyType,
  });
  return keyCard(e.id);
}

export function keyImport(f: {
  vaultId: Uuid;
  label: string;
  privateKey: string;
  passphrase: string | null;
  rememberPassphrase: boolean;
  certificate: string | null;
}) {
  let info: KeyInfo;
  try {
    info = w.inspectKey(f.privateKey, f.passphrase) as KeyInfo;
  } catch (e) {
    fail("invalid", String(e));
  }
  if (info.encrypted && f.passphrase) {
    try {
      // Checks the passphrase now rather than at the first connection.
      w.inspectKey(f.privateKey, f.passphrase);
    } catch {
      fail("wrong_passphrase", "Wrong passphrase");
    }
  }
  const e = put<SshKey>("ssh_key", f.vaultId, null, {
    label: f.label.trim() || info.keyType,
    private_key: f.privateKey.trim() + "\n",
    public_key: info.publicKey,
    passphrase: f.rememberPassphrase ? f.passphrase : null,
    key_type: info.keyType,
  });
  if (f.certificate) setCertificate(e.id, f.certificate);
  return keyCard(e.id);
}

export function keyRename(id: Uuid, label: string) {
  const k = require<SshKey>(id, "ssh_key");
  acl.checkItem(k.vaultId, id, "edit");
  put<SshKey>("ssh_key", k.vaultId, id, {
    ...k.data,
    label: label.trim() || k.data.label,
  });
  return keyCard(id);
}

export function keyDelete(id: Uuid) {
  const k = get<SshKey>(id, "ssh_key");
  if (!k) return null;
  acl.checkItem(k.vaultId, id, "edit");
  for (const c of list<SshCertificate>("ssh_certificate", k.vaultId))
    if (c.data.ssh_key_id === id) remove(c.id);
  for (const i of list<Identity>("identity", k.vaultId)) {
    if (i.data.ssh_key_id === id)
      put<Identity>("identity", i.vaultId, i.id, {
        ...i.data,
        ssh_key_id: null,
        ssh_certificate_id: null,
      });
  }
  remove(id);
  return null;
}

export function keyPublic(id: Uuid): string {
  return keyCard(id).publicKey;
}

export function keyCertificate(id: Uuid): string | null {
  const k = require<SshKey>(id, "ssh_key");
  return (
    list<SshCertificate>("ssh_certificate", k.vaultId).find((c) => c.data.ssh_key_id === id)?.data
      .certificate ?? null
  );
}

export function keySetCertificate(id: Uuid, certificate: string | null) {
  acl.checkItem(require<SshKey>(id, "ssh_key").vaultId, id, "edit");
  setCertificate(id, certificate);
  return keyCard(id);
}

export function keyRememberPassphrase(id: Uuid, passphrase: string | null) {
  const k = require<SshKey>(id, "ssh_key");
  acl.checkItem(k.vaultId, id, "edit");
  put<SshKey>("ssh_key", k.vaultId, id, { ...k.data, passphrase });
  return keyCard(id);
}

// ── known hosts ───────────────────────────────────────────────────────────

export function knownHostCards() {
  const shown = acl.pinFilter();
  return list<KnownHost>("known_host")
    .filter((k) => shown(k.vaultId, k.data.hostname))
    .map((k) => ({
      id: k.id,
      vaultId: k.vaultId,
      hostname: k.data.hostname,
      keyType: k.data.key_type,
      fingerprint: k.data.fingerprint,
      publicKey: k.data.public_key,
      updatedAt: k.updatedAt,
    }));
}

/**
 * The pins a connection may trust: those of the vault that holds the host, of this browser, and
 * of a personal vault whose key we know is ours. A pin in some other vault (another team's, or
 * one the server could have made up) says nothing about this host.
 */
export function trustedPinVaults(hostVaultId: Uuid | null): Set<Uuid> {
  const out = new Set<Uuid>();
  for (const v of s().vaults)
    if (v.kind === "local" || (v.kind === "personal" && v.key_self) || v.id === hostVaultId)
      out.add(v.id);
  return out;
}

export function pins(hostVaultId: Uuid | null) {
  const trusted = trustedPinVaults(hostVaultId);
  return list<KnownHost>("known_host")
    .filter((k) => trusted.has(k.vaultId))
    .map((k) => ({
      hostname: k.data.hostname,
      keyType: k.data.key_type,
      publicKey: k.data.public_key,
      fingerprint: k.data.fingerprint,
    }));
}

export function knownHostForget(id: Uuid) {
  remove(id);
  return null;
}

export function knownHostForgetHost(hostname: string) {
  const pinsFor = list<KnownHost>("known_host").filter(
    (k) => k.data.hostname.toLowerCase() === hostname.toLowerCase(),
  );
  for (const k of pinsFor) if (vault(k.vaultId).role !== "viewer") remove(k.id);
  return pinsFor.length;
}

export function knownHostsExportText(): string {
  return list<KnownHost>("known_host")
    .map((k) => `${k.data.hostname} ${k.data.key_type} ${k.data.public_key}\n`)
    .join("");
}

function pinCard(k: Ent<KnownHost>) {
  return {
    id: k.id,
    vaultId: k.vaultId,
    keyType: k.data.key_type,
    fingerprint: k.data.fingerprint,
    publicKey: `${k.data.key_type} ${k.data.public_key}`,
  };
}

export function hostKeyPins(host: string, port: number) {
  if (!host.trim()) return [];
  const id = w.hostId(host, port);
  return list<KnownHost>("known_host")
    .filter((k) => k.data.hostname.toLowerCase() === id)
    .map(pinCard);
}

/**
 * Pins a server key the user pasted. The desktop can also pin "the key the server shows now";
 * the browser cannot, because that would be trust on first use.
 */
export function hostKeyPin(a: {
  vaultId: Uuid;
  host: string;
  port: number;
  publicKey: string | null;
}) {
  if (!a.publicKey?.trim())
    fail(
      "unsupported",
      "Paste the server's public key (ssh-keyscan or /etc/ssh/ssh_host_*.pub). Labterm Web never trusts a key on first use.",
    );
  const i = w.inspectPublicKey(a.publicKey) as KeyInfo;
  const hostname = w.hostId(a.host, a.port);
  const [keyType = "", b64 = ""] = i.publicKey.split(" ");
  const existing = list<KnownHost>("known_host", a.vaultId).find(
    (k) => k.data.hostname.toLowerCase() === hostname && k.data.public_key === b64,
  );
  if (!existing)
    put<KnownHost>("known_host", a.vaultId, null, {
      hostname,
      key_type: keyType,
      public_key: b64,
      fingerprint: i.fingerprint,
    });
  return hostKeyPins(a.host, a.port);
}
