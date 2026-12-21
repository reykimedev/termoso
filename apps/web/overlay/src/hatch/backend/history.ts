// Connection and command history, as the desktop keeps it: on this device only (inside the sealed
// state, never synced), newest first. Only command lines are kept, never their output.
import { type Uuid, changed, get, s } from "./state";

const MAX_CONNECTIONS = 1000;
/** Connection records older than this go, like on the other clients. */
const CONNECTION_DAYS = 30;
const MAX_COMMANDS = 5000;

interface Item<T> {
  id: Uuid;
  created_at: string;
  data: T;
}
interface ConnectionHistory {
  host_id: Uuid | null;
  label: string;
  target: string;
  protocol: string;
  duration_secs: number | null;
  error: string | null;
  /** Milliseconds until the session opened or the attempt failed. */
  connect_ms?: number | null;
  /** `relay` or `jump` in the browser. */
  path?: string | null;
  via?: string[];
  /** Why the attempt failed (`failureReason`); absent when it opened. */
  failure?: string | null;
  /** Name of the key or identity used (never key material). */
  identity?: string | null;
}
interface CommandHistory {
  host_id: Uuid | null;
  command: string;
}
export interface History {
  connections: Item<ConnectionHistory>[];
  commands: Item<CommandHistory>[];
}

function h(): History {
  const st = s();
  st.history ??= { connections: [], commands: [] };
  return st.history;
}

const clamp = (n: unknown, dflt: number, max: number) =>
  Math.min(Math.max(typeof n === "number" ? Math.floor(n) : dflt, 1), max);

/**
 * Sort a failed attempt into the fixed list the other clients use (labterm-core
 * `failure_reason`), from the error's kind and its text.
 */
export function failureReason(kind: string, message: string): string {
  if (["host_key_rejected", "host_key", "certificate_rejected"].includes(kind)) return "host_key";
  if (["auth_failed", "auth", "wrong_password", "credential_not_linked"].includes(kind))
    return "auth";
  if (kind === "cancelled" || kind === "needs_user") return "cancelled";
  if (kind === "closed") return "closed";
  if (["transport", "vpn", "vpn_sign_in"].includes(kind)) return "vpn";
  const m = message.toLowerCase();
  const has = (needles: string[]) => needles.some((n) => m.includes(n));
  if (
    has([
      "failed to lookup",
      "name or service not known",
      "nodename nor servname",
      "no such host",
      "dns",
      "could not resolve",
      "no address",
    ])
  )
    return "dns";
  if (has(["timed out", "timeout", "deadline"])) return "timeout";
  if (has(["refused"])) return "refused";
  if (has(["unreachable", "no route", "network is down", "host is down"])) return "unreachable";
  if (has(["host key", "hostkey"])) return "host_key";
  if (has(["auth", "permission denied", "password"])) return "auth";
  if (has(["closed", "reset by peer", "broken pipe", "disconnect", "eof"])) return "closed";
  return "other";
}

function prune() {
  const cutoff = Date.now() - CONNECTION_DAYS * 24 * 3600 * 1000;
  h().connections = h().connections.filter((c) => Date.parse(c.created_at) >= cutoff);
  h().connections.length = Math.min(h().connections.length, MAX_CONNECTIONS);
}

/**
 * A connection attempt: one that opened (returns its id for `finished`), or, with `failed`, one that
 * did not (kept with its reason and how long it took).
 */
export function connected(
  c: Omit<ConnectionHistory, "duration_secs" | "error" | "failure">,
  failed?: { kind: string; message: string },
) {
  const item = {
    id: crypto.randomUUID(),
    created_at: new Date().toISOString(),
    data: {
      ...c,
      duration_secs: failed ? 0 : null,
      error: failed?.message ?? null,
      failure: failed ? failureReason(failed.kind, failed.message) : null,
    },
  };
  h().connections.unshift(item);
  prune();
  changed();
  return item.id;
}

/** The connection log as JSON lines, oldest first, in the desktop's format (metadata only). */
export function connectionsJsonl(): string {
  return h()
    .connections.slice()
    .reverse()
    .map((c) =>
      JSON.stringify({
        time: c.created_at,
        id: c.id,
        host_id: c.data.host_id,
        label: c.data.label,
        target: c.data.target,
        protocol: c.data.protocol,
        ok: !c.data.failure && !c.data.error,
        connect_ms: c.data.connect_ms ?? null,
        duration_secs: c.data.duration_secs,
        path: c.data.path ?? null,
        via: c.data.via ?? [],
        identity: c.data.identity ?? null,
        failure: c.data.failure ?? null,
        error: c.data.error,
      }),
    )
    .map((l) => l + "\n")
    .join("");
}

export function finished(id: Uuid) {
  const item = h().connections.find((c) => c.id === id);
  if (!item) return;
  item.data.duration_secs = Math.max(
    0,
    Math.round((Date.now() - Date.parse(item.created_at)) / 1000),
  );
  changed();
}

/** Past connections with the vault each saved host lives in today. */
export function connections(limit?: number) {
  return h()
    .connections.slice(0, clamp(limit, 50, 1000))
    .map((c) => ({
      ...c,
      vault_id: c.data.host_id ? (get(c.data.host_id, "host")?.vaultId ?? null) : null,
    }));
}

export function recordCommand(hostId: Uuid | null, command: string): Uuid | null {
  const cmd = command.trim();
  if (!cmd || cmd.length > 4096) return null;
  const item = {
    id: crypto.randomUUID(),
    created_at: new Date().toISOString(),
    data: { host_id: hostId, command: cmd },
  };
  h().commands.unshift(item);
  h().commands.length = Math.min(h().commands.length, MAX_COMMANDS);
  changed();
  return item.id;
}

export function commands(limit?: number) {
  return h().commands.slice(0, clamp(limit, 500, 5000));
}

export function remove(id: Uuid) {
  h().connections = h().connections.filter((c) => c.id !== id);
  h().commands = h().commands.filter((c) => c.id !== id);
  changed();
  return null;
}

export function clearCommands() {
  h().commands = [];
  changed();
  return null;
}

export function clearConnections() {
  h().connections = [];
  changed();
  return null;
}
