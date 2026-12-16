import { emptyHostForm } from "@/ipc/types";
import type { HostCard, HostForm, HostProtocol, OpenTarget, Uuid } from "@/ipc/types";

export type QuickTarget = Extract<OpenTarget, { kind: "quick" }>;

const PORT_MAX = 65535;

/** `[::1]` → `::1`; anything else unchanged. */
const unbracket = (h: string) => h.replace(/^\[|\]$/g, "");

function parsePort(raw: string | undefined): number | null | undefined {
  if (raw === undefined || raw === "") return null;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= PORT_MAX ? n : undefined;
}

/**
 * Parse `user@host:port` (SSH) or the URL forms other tools hand out:
 * `ssh://user@host:port`, `telnet://host:port`, `telnet:host:port`.
 * Credentials embedded in the URL are dropped — passwords never travel in links.
 */
/**
 * `ssh root@host`, `ssh -p 2222 root@host`, `ssh -l root host`, `telnet host 23`
 * → the URL form (`ssh://root@host:2222`) the parser below understands. Anything
 * else (including a plain `user@host`) comes back unchanged.
 */
function fromCommandLine(input: string): string {
  const m = /^(ssh|telnet)\s+(.+)$/i.exec(input.trim());
  if (!m?.[1] || !m[2]) return input;
  const protocol = m[1].toLowerCase();
  let port: string | undefined;
  let user: string | undefined;
  const rest: string[] = [];
  const words = m[2].trim().split(/\s+/);
  for (let i = 0; i < words.length; i++) {
    const w = words[i] ?? "";
    if (w === "-p" || w === "-l") {
      const v = words[++i];
      if (v === undefined) return input;
      if (w === "-p") port = v;
      else user = v;
    } else if (/^-[pl]./.test(w)) {
      if (w.startsWith("-p")) port = w.slice(2);
      else user = w.slice(2);
    } else if (w.startsWith("-")) {
      return input; // options we don't understand: leave it alone
    } else {
      rest.push(w);
    }
  }
  if (protocol === "telnet" && rest.length === 2) port = rest.pop();
  if (rest.length !== 1) return input;
  const target = rest[0] ?? "";
  const withUser = user && !target.includes("@") ? `${user}@${target}` : target;
  const hasPort = /(?:^|[^:]):\d+$|\]:\d+$/.test(withUser);
  return `${protocol}://${withUser}${port && !hasPort ? `:${port}` : ""}`;
}

export function parseQuickConnect(input: string): QuickTarget | null {
  const s = fromCommandLine(input).trim();
  if (!s) return null;
  const scheme = /^(ssh|telnet):(?:\/\/)?/i.exec(s);
  const protocol = scheme?.[1]?.toLowerCase() === "telnet" ? "telnet" : "ssh";
  const rest = scheme ? s.slice(scheme[0].length).replace(/[/?#].*$/, "") : s;
  if (!rest) return null;
  const m = /^(?:(?<user>[^@\s]+)@)?(?<host>\[[^\]\s]+\]|[^:\s@/]+)(?::(?<port>\d{1,5}))?$/.exec(
    rest,
  );
  const groups = m?.groups;
  const host = groups?.host ? unbracket(groups.host) : "";
  if (!groups || !host) return null;
  const port = parsePort(groups.port);
  if (port === undefined) return null;
  const username = groups.user?.replace(/:.*$/, "");
  return {
    kind: "quick",
    address: host,
    username: protocol === "telnet" || !username ? null : username,
    port,
    protocol,
  };
}

/** A saved host that a typed target already points at (same address, port and user). */
export function savedHostFor(t: QuickTarget, hosts: HostCard[]): HostCard | undefined {
  const addr = t.address.toLowerCase();
  const want: HostProtocol = t.protocol === "telnet" ? "telnet" : "ssh";
  return hosts.find(
    (h) =>
      h.protocol === want &&
      h.address.toLowerCase() === addr &&
      h.port === (t.port ?? (want === "telnet" ? 23 : 22)) &&
      (want === "telnet" || !t.username || h.username === t.username),
  );
}

/** Host-list entry for a typed SSH target; Telnet quick connects are not saved. */
export function quickHostForm(
  t: QuickTarget,
  vaultId: Uuid,
  groupId: Uuid | null,
): HostForm | null {
  if (t.protocol === "telnet") return null;
  return {
    ...emptyHostForm(vaultId, groupId),
    label: t.address,
    address: t.address,
    port: t.port && t.port !== 22 ? t.port : null,
    username: t.username ?? "",
  };
}

/** Rebuild a quick target from a connection-history row (`target` is `user@host:port`). */
export function quickFromHistory(target: string, protocol: string): QuickTarget | null {
  const t = parseQuickConnect(target);
  if (!t) return null;
  return protocol === "telnet" ? { ...t, username: null, protocol: "telnet" } : t;
}

/** `user@host:22` / `telnet host:23` for chips and list rows. */
export function quickLabel(t: QuickTarget) {
  const host = t.address.includes(":") ? `[${t.address}]` : t.address;
  const port = t.port ? `:${t.port}` : "";
  if (t.protocol === "telnet") return `telnet ${host}${port}`;
  return `${t.username ? `${t.username}@` : ""}${host}${port}`;
}

export interface KnownSuggestion {
  address: string;
  /** Non-standard port from a `[host]:port` known_hosts entry; null means default. */
  port: number | null;
}

/** known_hosts names are `host` or `[host]:port`; hashed (`|1|…`) entries stay as-is. */
export function parseKnownHostName(name: string): KnownSuggestion {
  const m = /^\[(?<host>[^\]]+)\]:(?<port>\d{1,5})$/.exec(name.trim());
  if (m?.groups?.host) {
    const port = parsePort(m.groups.port);
    if (port !== undefined) return { address: m.groups.host, port };
  }
  return { address: name.trim(), port: null };
}

/** A search string that looks like something you'd connect to rather than filter by. */
export function looksLikeTarget(s: string) {
  return /[@:.]/.test(s) || /^\d+$/.test(s) || s === "localhost";
}

/** Deep link that other Labterm clients can open (`labterm://host/<id>`). */
export const hostLink = (h: Pick<HostCard, "id">) => `labterm://host/${h.id}`;

/**
 * RFC-style `ssh://user@host:port` for the SSH section, or `telnet://host:port`
 * when asked for Telnet (or the host is Telnet-only). Null when the host has
 * no such section.
 */
export function protocolLink(h: HostCard, protocol: HostProtocol = h.protocol): string | null {
  const host = h.address.includes(":") ? `[${h.address}]` : h.address;
  if (protocol === "telnet") {
    const port = h.protocol === "telnet" ? h.port : h.telnetPort;
    return port === null ? null : `telnet://${host}:${port}`;
  }
  if (h.protocol !== "ssh") return null;
  const user = h.username ? `${encodeURIComponent(h.username)}@` : "";
  return `ssh://${user}${host}${h.port === 22 ? "" : `:${h.port}`}`;
}

/** Everything a link can ask the app to open. */
/** `labterm://new`, `labterm://local`, `labterm://sftp` — launcher / Jump List / Dock quick actions. */
export type QuickAction = "new" | "local" | "sftp";

export type LinkTarget =
  | { kind: "host"; hostId: Uuid }
  /** `labterm://sftp?host=<label or address>` opens the SFTP browser on that saved host. */
  | { kind: "action"; action: QuickAction; host?: string }
  /**
   * `labterm://connect?host=…&user=…&port=…&protocol=ssh|telnet` — what the
   * command line (`labterm ssh deploy@edge`) asks for: a saved host by label or
   * address if there is one, otherwise an ad hoc connection. Labdex adds
   * `address=…&from=labdex` (docs/LINKS.md).
   */
  | {
      kind: "connect";
      host: string;
      username: string | null;
      port: number | null;
      protocol: HostProtocol | null;
      /** The host's address when `host` is its name (Labdex sends both). */
      address?: string;
      /** `labdex`: an unknown host opens a filled-in new host form instead of connecting. */
      from?: "labdex";
    }
  | { kind: "quick"; target: QuickTarget }
  /** Multiplayer invitation (`https://<server>/join/<session>#<secret>` or `labterm://join/…`). */
  | { kind: "live"; link: string }
  | { kind: "unsupported"; url: string };

/** Is this a multiplayer invitation link? The secret is `2.<base64>` (v2, CNSA 2.0) or bare base64 (v1). */
// termoso:// links from before the rename still open. rename:keep
const LIVE_LINK =
  /^(?:(?:labterm|termoso):\/\/join\/|https?:\/\/[^\s?#]+\/join\/)[0-9a-f-]{36}(?:[/?][^#]*)?#(?:2\.)?[A-Za-z0-9_-]{40,}$/i; // rename:keep
export const isLiveLink = (s: string) => LIVE_LINK.test(s.trim());

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Resolve an incoming `labterm://`, `ssh://` or `telnet://` URL. */
export function parseLink(url: string): LinkTarget {
  const s = url.trim().replace(/^termoso:\/\//i, "labterm://"); // links from before the rename, rename:keep
  if (isLiveLink(s)) return { kind: "live", link: s };
  const a = /^labterm:\/\/(new|local|sftp)\/?(?:\?([^#]*))?(?:#.*)?$/i.exec(s);
  if (a?.[1]) {
    const action = a[1].toLowerCase() as QuickAction;
    const host = new URLSearchParams(a[2] ?? "").get("host")?.trim();
    return action === "sftp" && host
      ? { kind: "action", action, host }
      : { kind: "action", action };
  }
  const c = /^labterm:\/\/connect\/?(?:\?([^#]*))?(?:#.*)?$/i.exec(s);
  if (c) {
    const q = new URLSearchParams(c[1] ?? "");
    const host = q.get("host")?.trim() ?? "";
    const port = parsePort(q.get("port") ?? undefined);
    const protocol = q.get("protocol")?.toLowerCase() ?? null;
    if (
      !host ||
      port === undefined ||
      (protocol !== null && protocol !== "ssh" && protocol !== "telnet")
    ) {
      return { kind: "unsupported", url: s };
    }
    const user = q.get("user")?.trim();
    const address = q.get("address")?.trim();
    const from = q.get("from")?.trim().toLowerCase();
    return {
      kind: "connect",
      host,
      username: user === undefined || user === "" ? null : user,
      port,
      protocol,
      ...(address ? { address } : {}),
      ...(from === "labdex" ? { from } : {}),
    };
  }
  const m = /^labterm:\/\/host\/([^/?#]+)\/?(?:[?#].*)?$/i.exec(s);
  if (m?.[1]) {
    const id = decodeURIComponent(m[1]);
    return UUID.test(id) ? { kind: "host", hostId: id } : { kind: "unsupported", url: s };
  }
  if (/^(ssh|telnet):/i.test(s)) {
    const target = parseQuickConnect(s);
    return target ? { kind: "quick", target } : { kind: "unsupported", url: s };
  }
  return { kind: "unsupported", url: s };
}

/**
 * Resolve a `connect` link against the saved hosts: label (case-insensitive)
 * first, then address — narrowed by user / port when the link names them.
 * Null when nothing matches and the link should connect ad hoc.
 */
export function matchConnectHost(
  link: Extract<LinkTarget, { kind: "connect" }>,
  hosts: readonly HostCard[],
): HostCard | null {
  const needle = link.host.trim().toLowerCase();
  const quick = parseQuickConnect(
    `${link.protocol ?? "ssh"}://${link.username ? `${link.username}@` : ""}${link.host}${link.port ? `:${link.port}` : ""}`,
  );
  const fits = (h: HostCard) =>
    (link.protocol === null || h.protocol === link.protocol) &&
    (!link.username || !h.username || h.username === link.username) &&
    (link.port === null || h.port === link.port);
  const byLabel = hosts.find((h) => h.label.trim().toLowerCase() === needle && fits(h));
  if (byLabel) return byLabel;
  const address =
    (link.address ? link.address.toLowerCase() : null) ?? quick?.address.toLowerCase() ?? needle;
  return (
    hosts.find(
      (h) =>
        h.address.toLowerCase() === address &&
        fits(h) &&
        (!quick?.username || !h.username || h.username === quick.username) &&
        (quick?.port === null || quick?.port === undefined || h.port === quick.port),
    ) ?? null
  );
}

/** The ad hoc target a `connect` link describes when no saved host matches. */
export function connectQuickTarget(
  link: Extract<LinkTarget, { kind: "connect" }>,
): QuickTarget | null {
  const inner = parseQuickConnect(`${link.protocol ?? "ssh"}://${link.host}`);
  if (!inner) return null;
  return {
    ...inner,
    username: inner.protocol === "telnet" ? null : (link.username ?? inner.username),
    port: link.port ?? inner.port,
  };
}
