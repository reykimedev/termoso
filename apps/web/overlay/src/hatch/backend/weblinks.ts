// Web links on hosts, groups and tags (labterm-client `weblinks`): listed, merged and edited like
// on the desktop, but never opened here. A web link opens in Labterm on a computer or phone, which
// reaches the host over its VPN network or SSH; the browser has neither.
import { fail } from "./errors";
import { list, put, require, type Ent, type Uuid } from "./state";
import { hostTagIds, type Group, type Host, type Tag } from "./model";

export interface WebLink {
  label?: string;
  scheme: string;
  port: number;
  path?: string;
  via_ssh?: boolean;
  hidden?: boolean;
  /** `sha256/<base64>` of a trusted server key (SPKI), see `webcert`. */
  cert_pins?: string[];
}

interface WithLinks {
  web_links?: WebLink[];
}
interface Owner {
  kind: "host" | "group" | "tag";
  id: Uuid;
}

const MAX_LINKS = 32;
const MAX_LABEL = 64;
const MAX_PATH = 1024;
const MAX_PINS = 8;

/** `webcert::normalize`: `sha256/` and 32 bytes of base64, no repeats. */
export function normalizePins(pins: string[]): string[] {
  const out: string[] = [];
  for (const raw of pins) {
    const p = raw.trim();
    const b = p.startsWith("sha256/") ? p.slice(7) : null;
    // 32 bytes are 43 characters and one "=" of padded base64, as Rust's decoder wants.
    if (b === null || !/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(b))
      fail("invalid", 'web link: "{pin}" is not a certificate pin', { pin: p });
    if (!out.includes(p)) out.push(p);
  }
  if (out.length > MAX_PINS)
    fail("invalid", "at most {n} certificate pins per link", {
      n: String(MAX_PINS),
    });
  return out;
}

/** Same rules as `weblinks::normalize`: the stored lists match the desktop's byte for byte. */
export function normalize(links: WebLink[]): WebLink[] {
  const out: WebLink[] = [];
  for (const raw of links) {
    const scheme = raw.scheme.trim().toLowerCase();
    if (scheme !== "https" && scheme !== "http")
      fail("invalid", 'web link: unsupported scheme "{scheme}" (use https or http)', { scheme });
    const port = raw.port;
    if (!Number.isInteger(port) || port < 1 || port > 65535)
      fail("invalid", "web link: port must be 1-65535");
    // Characters, not UTF-16 units, as Rust counts them.
    let label = Array.from((raw.label ?? "").trim())
      .slice(0, MAX_LABEL)
      .join("");
    const p = (raw.path ?? "").trim();
    let path = p === "" || p === "/" ? "" : p.startsWith("/") ? p : `/${p}`;
    if (path.length > MAX_PATH) fail("invalid", "web link: path is too long");
    // eslint-disable-next-line no-control-regex
    if (path.startsWith("//") || path.includes("\\") || /[\s\u0000-\u001f\u007f-\u009f]/.test(path))
      fail("invalid", "web link: invalid path");
    let viaSsh = !!raw.via_ssh;
    const hidden = !!raw.hidden;
    let pins = raw.cert_pins ?? [];
    if (hidden) {
      label = "";
      path = "";
      viaSsh = false;
      pins = [];
    }
    pins = normalizePins(pins);
    const l: WebLink = { label, scheme, port };
    if (path) l.path = path;
    if (viaSsh) l.via_ssh = true;
    if (hidden) l.hidden = true;
    if (pins.length) l.cert_pins = pins;
    const i = out.findIndex((e) => e.scheme === scheme && e.port === port);
    if (i >= 0) out.splice(i, 1);
    out.push(l);
  }
  if (out.length > MAX_LINKS) fail("invalid", "at most {n} web links", { n: String(MAX_LINKS) });
  return out;
}

/** `Store::merge_web_links`: per scheme and port, the later layer wins; `hidden` removes. */
function merge(into: WebLink[], from: WebLink[] | undefined) {
  for (const l of from ?? []) {
    const i = into.findIndex((e) => e.scheme === l.scheme && e.port === l.port);
    if (i >= 0) into.splice(i, 1);
    if (!l.hidden) into.push(l);
  }
}

function urlHost(address: string) {
  const a = address.trim().replace(/^\[/, "").replace(/\]$/, "");
  return a.includes(":") ? `[${a}]` : a;
}

const orElse = (v: string | undefined, d: string) => (v === undefined || v === "" ? d : v);

/** The address a link opens (`weblinks::url`). */
export function linkUrl(address: string, l: WebLink): string {
  return view(address, l).url;
}

function view(address: string, l: WebLink) {
  const port = l.port === (l.scheme === "https" ? 443 : 80) ? "" : `:${l.port}`;
  // Empty means the root, and an unnamed link shows its scheme and port.
  const path = orElse(l.path, "/");
  return {
    label: orElse(l.label, `${l.scheme} ${l.port}`),
    scheme: l.scheme,
    port: l.port,
    path,
    viaSsh: !!l.via_ssh,
    url: `${l.scheme}://${urlHost(address)}${port}${path}`,
  };
}

/** A host's links merged with its tags' (lower priority first) and groups' (root first). */
export function effective(hostId: Uuid) {
  const host = require<Host & WithLinks>(hostId, "host");
  return effectiveLinks(hostId).map((l) => view(host.data.address, l));
}

/** The merged links themselves (with their pins), as `effective` shows them. */
export function effectiveLinks(hostId: Uuid): WebLink[] {
  const host = require<Host & WithLinks>(hostId, "host");
  const wanted = new Set(hostTagIds(host));
  const out: WebLink[] = [];
  const tags = list<Tag & WithLinks>("tag", host.vaultId)
    .filter((t) => wanted.has(t.id))
    .sort(
      (a, b) =>
        (a.data.priority ?? 0) - (b.data.priority ?? 0) ||
        b.data.label.toLowerCase().localeCompare(a.data.label.toLowerCase()) ||
        b.id.localeCompare(a.id),
    );
  for (const t of tags) merge(out, t.data.web_links);
  const groups = list<Group & WithLinks>("group", host.vaultId);
  const chain: Ent<Group & WithLinks>[] = [];
  let cursor = host.data.group_id ?? null;
  for (let hops = 0; cursor && hops < 64; hops++) {
    const g = groups.find((x) => x.id === cursor);
    if (!g) break;
    chain.unshift(g);
    cursor = g.data.parent_id ?? null;
  }
  for (const g of chain) merge(out, g.data.web_links);
  merge(out, host.data.web_links);
  return out;
}

export function own(owner: Owner): WebLink[] {
  return (require<WithLinks>(owner.id, owner.kind).data.web_links ?? []).map((l) => ({
    label: l.label ?? "",
    scheme: l.scheme,
    port: l.port,
    path: l.path ?? "",
    via_ssh: !!l.via_ssh,
    hidden: !!l.hidden,
    cert_pins: l.cert_pins ?? [],
  }));
}

export function save(owner: Owner, links: WebLink[]) {
  const tidy = normalize(links);
  const e = require<WithLinks>(owner.id, owner.kind);
  const data: WithLinks = { ...e.data };
  if (tidy.length) data.web_links = tidy;
  else delete data.web_links;
  put(owner.kind, e.vaultId, e.id, data);
  return own(owner);
}
