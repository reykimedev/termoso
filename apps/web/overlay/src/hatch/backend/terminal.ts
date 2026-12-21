// SSH sessions: resolve the host from the vault, get a relay ticket (Authentik ID token), and run
// SSH in labterm-web-wasm over the relay's WebSocket. The host key is checked against the synced known
// hosts inside labterm-web-wasm before any credential leaves the tab.
import { emit } from "@tauri-apps/api/event";
import { config } from "./config";
import { asDesktopError, fail } from "./errors";
import { tr } from "@/i18n";
import * as oidc from "./oidc";
import * as opkssh from "./opkssh";
import * as sshid from "./sshid";
import * as history from "./history";
import * as policy from "./policy";
import { type Host, type Resolved, type SshKey, ipVersion, isBare, pins } from "./model";
import { resolveToConnect, resolveToConnectAsAdmin } from "./overlays";
import * as vpn from "./vpn";
import * as wol from "./wol";
import * as webauthn from "./webauthn";
import { type Uuid, changed, get, isUnlocked, require, s } from "./state";
import { loadWasm, w } from "./wasm";
import * as debuglog from "./debuglog";

interface OutputChannel {
  onmessage?: (msg: ArrayBuffer | number[]) => void;
}

interface Sess {
  info: SessionInfo;
  output: OutputChannel | null;
  /** Output that arrived while no channel was attached (pane moving). */
  backlog: Uint8Array[];
  ssh: {
    write(d: Uint8Array): void;
    resize(c: number, r: number): void;
    keepalive(): void;
    close(): void;
    free(): void;
  } | null;
  keepalive: ReturnType<typeof setInterval> | null;
  closed: boolean;
  /** This connection's entry in the history. */
  historyId?: Uuid;
}

interface SessionInfo {
  id: Uuid;
  protocol: "ssh";
  title: string;
  target: string;
  hostId: Uuid | null;
  startedAt: string;
  state: "connecting" | "connected";
  algorithms: null;
  via: string[];
  colorScheme: string | null;
  shell: string | null;
  shellIntegration: boolean | null;
}

const sessions = new Map<Uuid, Sess>();

/** The host a terminal session is connected to, for "SFTP in this session". */
export function hostOfSession(id: Uuid): Uuid | null {
  return sessions.get(id)?.info.hostId ?? null;
}

/** A terminal session's info (title, target, host, shell), for the Agent tab. */
export function sessionInfo(id: Uuid): SessionInfo | null {
  return sessions.get(id)?.info ?? null;
}

export const isOpen = (id: Uuid) => !!sessions.get(id)?.ssh;
const prompts = new Map<string, (answer: Record<string, unknown> | null) => void>();
/** Sessions connecting on their own (an automatic reconnect): no prompts, no sign-in pop-ups. */
const unattended = new Set<Uuid>();
/** Unattended sessions that needed the user; their connect fails with `needs_user`. */
const blocked = new Set<Uuid>();
const enc = new TextEncoder();

type Target =
  | { kind: "host"; host_id: Uuid }
  | { kind: "quick"; address: string; username?: string | null; port?: number | null }
  | { kind: string };

function sessionEvent(e: Record<string, unknown>) {
  void emit("session", e);
}

function out(sess: Sess, bytes: Uint8Array) {
  const ch = sess.output;
  if (ch?.onmessage) ch.onmessage(bytes.slice().buffer);
  else sess.backlog.push(bytes);
}

/** Shows a desktop prompt for this session and waits for the answer (null when cancelled). */
function ask(
  sessionId: Uuid,
  target: string,
  request: Record<string, unknown>,
): Promise<Record<string, unknown> | null> {
  if (unattended.has(sessionId)) {
    blocked.add(sessionId);
    return Promise.resolve(null);
  }
  const id = crypto.randomUUID();
  return new Promise((resolve) => {
    prompts.set(id, resolve);
    void emit("prompt", { id, session_id: sessionId, target, ...request });
  });
}

export function promptAnswer(id: string, answer: Record<string, unknown>): boolean {
  const r = prompts.get(id);
  if (!r) return false;
  prompts.delete(id);
  const sid = "";
  void emit("prompt-closed", { id, session_id: sid });
  r(answer.kind === "cancel" ? null : answer);
  return true;
}

interface Plan {
  hostId: Uuid | null;
  /** Vault of the host entity; its pins count for this host (model.ts `trustedPinVaults`). */
  vaultId: Uuid | null;
  label: string;
  address: string;
  port: number;
  /** The host's IP version setting; the relay picks and orders the addresses by it. */
  ipVersion: ReturnType<typeof ipVersion>;
  /** The host's other addresses; the relay resolves, checks and races them with `address`. */
  extraAddresses: string[];
  username: string;
  auth: Record<string, unknown>[];
  env: [string, string][];
  colorScheme: string | null;
  keepAlive: number;
  /** Team policy `auth = keys_only`: no password or keyboard-interactive sign-in. */
  keysOnly?: boolean;
  password?: string;
  /** Jump hosts, first hop first; each signs in with its own credentials and pins. */
  hops?: Plan[];
  /** The VPN network this leg would use on the desktop; the relay dials it directly instead. */
  directVpn?: string | null;
  /** Name of the key or identity it signs in with, for the connection log. */
  identity?: string | null;
}

const display = (p: Plan) => `${p.username}@${p.address}${p.port === 22 ? "" : `:${p.port}`}`;

/** One leg as the host's own settings describe it: address, login, key and policy. */
function legPlan(r: Resolved, keepAlive: number): Plan {
  if (isBare(r.host.data))
    fail("invalid", "This host has no connection yet. Add SSH in its settings.");
  const keysOnly = policy.keysOnly(r.host.vaultId);
  const auth: Record<string, unknown>[] = [];
  const sshId = !!r.identity?.data.ssh_id;
  // SSH ID: this browser's device keys and the SSH ID's security keys, before the identity's key.
  if (sshId) auth.push(...sshid.authMethods(r.identity?.data.ssh_id_key_type ?? null));
  // An OpenID key signs in with its provider right before connecting (`prepare`).
  if (r.key && opkssh.isOpkssh(r.key.data)) auth.push({ type: "opksshKey", keyId: r.key.id });
  else if (r.key) {
    auth.push({
      type: "publicKey",
      privateKey: r.key.data.private_key,
      passphrase: r.key.data.passphrase ?? null,
      certificate: r.certificate?.data.certificate ?? null,
      label: r.key.data.label,
    });
  }
  return {
    hostId: r.host.id,
    vaultId: r.host.vaultId,
    label: r.host.data.label,
    address: r.host.data.address,
    port: r.ssh.port ?? 22,
    ipVersion: ipVersion(r.host.data.ip_version),
    extraAddresses: r.host.data.extra_addresses ?? [],
    // An SSH ID identity logs in as the handle unless it names a user ("" means none).
    // eslint-disable-next-line @typescript-eslint/prefer-nullish-coalescing
    username: r.identity?.data.username || (sshId ? (sshid.handle() ?? "") : ""),
    auth,
    env: r.ssh.env_variables ?? [],
    colorScheme: r.ssh.color_scheme ?? null,
    keepAlive: r.ssh.keep_alive_interval ?? keepAlive,
    keysOnly,
    identity: r.key?.data.label ?? r.identity?.data.label ?? null,
    ...(r.identity?.data.password && !keysOnly ? { password: r.identity.data.password } : {}),
  };
}

/**
 * The host's jump hosts, in the order saved on its chain. Like the desktop, a hop's own chain is
 * not followed: the target's chain is the route. A hop that is missing or in another vault stops
 * the connection rather than being skipped, so the host is never reached another way.
 */
function chainOf(r: Resolved): Resolved[] {
  const chainId = r.ssh.host_chain_id;
  if (!chainId) return [];
  const chain = get<{ host_ids: Uuid[] }>(chainId, "host_chain");
  if (chain?.vaultId !== r.host.vaultId)
    fail("not_found", "The jump host chain of this host is missing from its vault.");
  return chain.data.host_ids
    .filter((id) => id !== r.host.id)
    .map((id) => {
      const h = get<Host>(id, "host");
      if (h?.vaultId !== r.host.vaultId)
        fail("not_found", "A jump host of this host is missing from its vault.");
      return resolveToConnect(id);
    });
}

function planFor(target: Target): Plan {
  const keepAlive = Number(s().settings.keepAliveSeconds ?? 30);
  if (target.kind === "quick") {
    const t = target as { address: string; username?: string | null; port?: number | null };
    return {
      hostId: null,
      vaultId: null,
      label: t.address,
      address: t.address,
      port: t.port ?? 22,
      ipVersion: "auto",
      extraAddresses: [],
      username: t.username ?? "",
      auth: [],
      env: [],
      colorScheme: null,
      keepAlive,
    };
  }
  if (target.kind !== "host")
    fail("unsupported", "The web app connects to SSH hosts only (no local shell, serial or Mosh).");
  const t = target as { host_id: Uuid; admin?: boolean };
  const r: Resolved = t.admin ? resolveToConnectAsAdmin(t.host_id) : resolveToConnect(t.host_id);
  const chain = chainOf(r);
  // The first leg is the one the relay dials. Only it could use a proxy, and the browser has
  // no way to go through one yet; going around it would take another path than the owner set up.
  const first = chain[0] ?? r;
  if (first.ssh.proxy_id)
    fail(
      "unsupported",
      "This host connects through a proxy, which the web app does not support yet.",
    );
  const direct = [...chain, r].map((leg) => vpn.directOrRefuse(leg.ssh.transport_id));
  if (!chain.length && policy.jumpHostRequired(r.host.vaultId))
    fail("forbidden", "team policy requires a jump host for this host; add one to its chain");
  return {
    ...legPlan(r, keepAlive),
    directVpn: direct[chain.length],
    hops: chain.map((h, i) => ({ ...legPlan(h, keepAlive), directVpn: direct[i] })),
  };
}

async function ticket(id: Uuid, leg: Plan): Promise<string> {
  const { address, port, ipVersion, extraAddresses } = leg;
  const c = config();
  if (!c.relayUrl)
    fail("not_configured", "This Labterm Web has no relay configured (config.json).");
  let token: string | null;
  if (unattended.has(id)) {
    // No sign-in pop-up for an automatic reconnect (the browser would block it anyway).
    token = await oidc.idTokenQuiet();
    if (!token) {
      blocked.add(id);
      fail("auth", "Sign in again to reconnect");
    }
  } else token = await oidc.idToken();
  const res = await fetch(`${c.relayUrl}/v1/tickets`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    // Auto and no extra addresses are the relay's defaults, so only what is set is sent: older
    // relays refuse unknown fields, and plain hosts keep working with them.
    body: JSON.stringify({
      host: address,
      port,
      ...(ipVersion === "auto" ? {} : { ipVersion }),
      ...(extraAddresses.length ? { extraHosts: extraAddresses } : {}),
    }),
    credentials: "omit",
  }).catch(() => fail("network", "Cannot reach the relay at {url}", { url: c.relayUrl }));
  const body = (await res.json().catch(() => ({}))) as {
    ticket?: string;
    error?: string;
    message?: string;
  };
  if (!res.ok || !body.ticket) {
    const kind = body.error === "not_allowed" ? "forbidden" : "relay";
    const why = body.message ?? tr("The relay refused (HTTP {status})", { status: res.status });
    if (leg.directVpn)
      fail(
        kind,
        "{why}. This host's VPN network {name} can't be joined from the browser, so the relay dials the host directly; the relay's allowlist must cover it.",
        { why: why.replace(/\.$/, ""), name: leg.directVpn },
      );
    fail(kind, why);
  }
  return `${c.relayUrl.replace(/^http/, "ws")}/v1/connect?ticket=${encodeURIComponent(body.ticket)}`;
}

function hostKeyInfo(k: { host: string; keyType: string; fingerprint: string; publicKey: string }) {
  return { host: k.host, key_type: k.keyType, fingerprint: k.fingerprint, public_key: k.publicKey };
}

/** What a connection to `target` needs: the relay ticket, pins, sign-in methods and prompts. */
/** A leg's sign-in methods, in the order the desktop tries them. */
async function legAuth(id: Uuid, leg: Plan): Promise<Record<string, unknown>[]> {
  const auth: Record<string, unknown>[] = [];
  for (const m of leg.auth) {
    if (m.type !== "opksshKey") auth.push(m);
    else {
      const k = require<SshKey>(String(m.keyId), "ssh_key");
      // An automatic reconnect doesn't open the OpenID sign-in; it skips the key.
      if (unattended.has(id) && opkssh.needsSignIn(k)) blocked.add(id);
      else auth.push(await opkssh.preConnect(k));
    }
  }
  if (!leg.keysOnly) {
    if (leg.password) auth.push({ type: "password", password: leg.password });
    auth.push({ type: "keyboardInteractive" }, { type: "askPassword" });
  }
  return auth;
}

/** What a connection to `target` needs: the relay ticket, pins, sign-in methods and prompts. */
export async function prepare(id: Uuid, target: Target) {
  const plan = planFor(target);
  const hops = plan.hops ?? [];
  const targetStr = () => display(plan);
  for (const leg of [...hops, plan]) {
    if (leg.username) continue;
    const a = await ask(id, leg.address, { kind: "username", host: leg.address, retry: false });
    const v = typeof a?.value === "string" ? a.value.trim() : "";
    if (!v) fail("cancelled", "No username");
    leg.username = v;
  }
  await loadWasm();
  // The relay dials the first leg only; later legs run inside SSH, end to end.
  const first = hops[0] ?? plan;
  const url = await ticket(id, first);
  const auth = await legAuth(id, plan);
  const hopOptions = [];
  for (const h of hops)
    hopOptions.push({
      host: h.address,
      port: h.port,
      username: h.username,
      knownHosts: pins(h.vaultId),
      auth: await legAuth(id, h),
    });
  // labterm-web-wasm sets `hop` (user@host[:port]) on prompts for a jump host.
  const promptTarget = (data: Record<string, unknown>) =>
    typeof data.hop === "string" ? data.hop : targetStr();
  const prompt = async (kind: string, data: Record<string, unknown>) => {
    if (kind === "password") {
      const a = await ask(id, promptTarget(data), {
        kind: "password",
        username: typeof data.username === "string" ? data.username : plan.username,
        retry: !!data.retry,
      });
      return typeof a?.value === "string" ? a.value : null;
    }
    if (kind === "interactive") {
      const a = await ask(id, promptTarget(data), {
        kind: "interactive",
        name: data.name,
        instructions: data.instructions,
        questions: data.questions,
      });
      return Array.isArray(a?.answers) ? a.answers : null;
    }
    if (kind === "webauthn")
      return webauthn.sign(data as unknown as Parameters<typeof webauthn.sign>[0], async () => {
        const a = await ask(id, promptTarget(data), {
          kind: "security_key",
          key_label: typeof data.label === "string" ? data.label : "",
        });
        return a?.kind === "confirm";
      });
    return null;
  };

  return {
    plan,
    targetStr,
    /** Jump hosts as the session info shows them. */
    via: hops.map(display),
    prompt,
    options: {
      url,
      host: plan.address,
      port: plan.port,
      username: plan.username,
      knownHosts: pins(plan.vaultId),
      auth,
      hops: hopOptions,
    },
  };
}

/** Turns what labterm-web-wasm rejects with into the desktop's errors (and the host-key prompt). */
export async function connectFailed(id: Uuid, targetStr: string, e: unknown): Promise<never> {
  const err = e as {
    kind?: string;
    verdict?: { status: string; key?: never; old?: never; new?: never };
    tried?: string[];
    offered?: string[];
    message?: string;
  };
  if (err.kind === "host_key" && err.verdict) {
    const v = err.verdict as unknown as {
      status: string;
      key?: Parameters<typeof hostKeyInfo>[0];
      old?: Parameters<typeof hostKeyInfo>[0];
      new?: Parameters<typeof hostKeyInfo>[0];
    };
    const verdict =
      v.status === "changed" && v.old && v.new
        ? { status: "changed", old: hostKeyInfo(v.old), new: hostKeyInfo(v.new) }
        : v.key
          ? { status: "unknown", key: hostKeyInfo(v.key) }
          : null;
    if (verdict) await ask(id, targetStr, { kind: "host_key", verdict });
    fail(
      "host_key",
      v.status === "changed"
        ? "The host key differs from your known hosts. Nothing was sent."
        : "This host is not in your known hosts. Trust it from Labterm on a trusted device first.",
    );
  }
  if (err.kind === "auth")
    fail("auth", "Sign-in refused (tried {tried}; the server offers {offered})", {
      tried: err.tried?.length ? err.tried.join(", ") : "–",
      offered: err.offered?.length ? err.offered.join(", ") : "–",
    });
  if (err.kind === "key" || err.kind === "transport")
    fail(err.kind, err.message ?? "Connection failed");
  throw e;
}

async function run(id: Uuid, sess: Sess, target: Target, cols: number, rows: number) {
  const relayHost = new URL(config().relayUrl).host;
  sessionEvent({ type: "progress", id, hop: null, phase: { kind: "connecting", via: relayHost } });
  const t0 = performance.now();
  const since = () => Math.round(performance.now() - t0);
  const { plan, targetStr, via, prompt, options } = await prepare(id, target);
  sess.info.target = targetStr();
  sess.info.via = [...sess.info.via, ...via];
  debuglog.info(
    "ssh",
    `connecting to ${targetStr()} via relay ${relayHost} (prepared in ${since()} ms)`,
  );

  const onEvent = (e: {
    type: string;
    data?: Uint8Array;
    phase?: string;
    method?: string;
    code?: number | null;
    signal?: string | null;
    text?: string;
    reason?: string;
    /** The jump host a progress step is for; absent for the target. */
    hop?: string;
  }) => {
    if (sess.closed && e.type !== "closed") return;
    switch (e.type) {
      case "data":
        if (e.data) out(sess, e.data);
        break;
      case "progress":
        debuglog.info(
          "ssh",
          `${e.hop ?? targetStr()}: ${e.phase ?? "?"}${e.method ? ` (${e.method})` : ""} at ${since()} ms`,
        );
        if (e.phase === "auth")
          sessionEvent({
            type: "progress",
            id,
            hop: e.hop ?? null,
            phase: { kind: "auth", method: e.method },
          });
        else if (e.phase === "security_key_touch")
          sessionEvent({
            type: "progress",
            id,
            hop: e.hop ?? null,
            phase: { kind: "security_key_touch", key: e.method ?? "" },
          });
        else if (e.phase === "handshake" || e.phase === "host_key")
          sessionEvent({ type: "progress", id, hop: e.hop ?? null, phase: { kind: e.phase } });
        break;
      case "banner":
        out(sess, enc.encode((e.text ?? "").replace(/\r?\n/g, "\r\n")));
        break;
      case "exit":
        sessionEvent({ type: "exit", id, code: e.code ?? null, signal: e.signal ?? null });
        break;
      case "closed":
        finish(id);
        break;
    }
  };
  // "Wake before connecting": the packet goes out from the host's "wake through" host, then the
  // connection is retried while the host doesn't answer yet.
  const waking = wol.beforeConnect(plan.hostId);
  const wakeProgress = (via: string) =>
    sessionEvent({ type: "progress", id, hop: null, phase: { kind: "connecting", via } });
  if (waking && plan.hostId) {
    wakeProgress("Wake-on-LAN");
    try {
      await wol.wake(plan.hostId, id);
    } catch (e) {
      debuglog.warn("wol", `${targetStr()}: ${debuglog.errorText(e)}`);
    }
  }
  const deadline = Date.now() + wol.WAKE_WAIT_MS;
  const connectOnce = () =>
    w.connect(
      {
        ...options,
        term:
          typeof s().settings.termType === "string"
            ? (s().settings.termType as string)
            : "xterm-256color",
        cols,
        rows,
        env: plan.env,
      },
      onEvent,
      prompt,
    );
  try {
    for (;;) {
      try {
        sess.ssh = await connectOnce();
        break;
      } catch (e) {
        const d = asDesktopError(e);
        if (
          !waking ||
          sess.closed ||
          !wol.retryable(d.kind, d.message) ||
          Date.now() + wol.RETRY_EVERY_MS >= deadline
        )
          throw e;
        wakeProgress("Wake-on-LAN: waiting for the host to start");
        await new Promise((r) => setTimeout(r, wol.RETRY_EVERY_MS));
      }
    }
  } catch (e) {
    debuglog.warn("ssh", `${targetStr()}: failed after ${since()} ms: ${debuglog.errorText(e)}`);
    const entry = { ...logEntry(plan, targetStr(), relayHost), connect_ms: since() };
    try {
      return await connectFailed(id, targetStr(), e);
    } catch (err) {
      const d = asDesktopError(err);
      history.connected(entry, { kind: d.kind, message: d.message });
      throw err;
    }
  }
  debuglog.info("ssh", `${targetStr()}: connected in ${since()} ms`);
  if (sess.closed) {
    sess.ssh.close();
    return;
  }
  sess.historyId = history.connected({
    ...logEntry(plan, targetStr(), relayHost),
    connect_ms: since(),
  });
  sess.info = { ...sess.info, state: "connected" };
  sessionEvent({ type: "connected", id, info: sess.info });
  sess.keepalive = setInterval(() => sess.ssh?.keepalive(), Math.max(10, plan.keepAlive) * 1000);
  if (plan.hostId) {
    const map = (s().settings["hatch.lastConnected"] ?? {}) as Record<string, string>;
    s().settings["hatch.lastConnected"] = { ...map, [plan.hostId]: new Date().toISOString() };
    changed();
  }
}

/** What the connection log keeps about an attempt: target, path and login, no secrets. */
function logEntry(plan: Plan, target: string, relayHost: string) {
  const hops = plan.hops ?? [];
  return {
    host_id: plan.hostId,
    label: plan.label,
    target,
    protocol: "ssh",
    path: hops.length ? "jump" : "relay",
    via: hops.length ? hops.map((h) => h.label) : [relayHost],
    identity: plan.identity ?? null,
  };
}

function finish(id: Uuid) {
  const sess = sessions.get(id);
  if (!sess) return;
  if (sess.keepalive) clearInterval(sess.keepalive);
  sess.closed = true;
  if (sess.historyId && isUnlocked()) history.finished(sess.historyId);
  sessions.delete(id);
  sessionEvent({ type: "closed", id });
}

export function open(a: {
  id: Uuid;
  target: Target;
  cols: number;
  rows: number;
  output: OutputChannel;
  /** An automatic reconnect: fails with `needs_user` instead of asking. */
  unattended?: boolean;
}) {
  let plan: Plan;
  try {
    plan = planFor(a.target);
  } catch (e) {
    throw asDesktopError(e);
  }
  const info: SessionInfo = {
    id: a.id,
    protocol: "ssh",
    title: plan.label,
    target: `${plan.username || "?"}@${plan.address}`,
    hostId: plan.hostId,
    startedAt: new Date().toISOString(),
    state: "connecting",
    algorithms: null,
    via: config().relayUrl ? [new URL(config().relayUrl).host] : [],
    colorScheme: plan.colorScheme,
    shell: null,
    shellIntegration: null,
  };
  const sess: Sess = {
    info,
    output: a.output,
    backlog: [],
    ssh: null,
    keepalive: null,
    closed: false,
  };
  sessions.set(a.id, sess);
  setTimeout(() => sessionEvent({ type: "connecting", id: a.id, info }), 0);
  if (a.unattended) unattended.add(a.id);
  void run(a.id, sess, a.target, a.cols, a.rows)
    .catch((e: unknown) => {
      const err = asDesktopError(e);
      const kind = blocked.has(a.id) && err.kind !== "cancelled" ? "needs_user" : err.kind;
      if (!sess.closed) {
        sessionEvent({ type: "error", id: a.id, message: err.message, kind });
        finish(a.id);
      }
    })
    .finally(() => {
      unattended.delete(a.id);
      blocked.delete(a.id);
    });
  return info;
}

export function attach(a: { id: Uuid; output: OutputChannel }) {
  const sess = sessions.get(a.id);
  if (!sess) return null;
  sess.output = a.output;
  for (const b of sess.backlog.splice(0)) out(sess, b);
  return null;
}

export function write(a: { id: Uuid; data: string }) {
  sessions.get(a.id)?.ssh?.write(enc.encode(a.data));
  return null;
}

export function resize(a: { id: Uuid; cols: number; rows: number }) {
  sessions.get(a.id)?.ssh?.resize(a.cols, a.rows);
  return null;
}

export function close(a: { id: Uuid }) {
  const sess = sessions.get(a.id);
  if (!sess) return null;
  sess.ssh?.close();
  finish(a.id);
  return null;
}

export function closeAll() {
  for (const id of [...sessions.keys()]) close({ id });
  for (const r of prompts.values()) r(null);
  prompts.clear();
}

export function list() {
  return [...sessions.values()].map((x) => x.info);
}
