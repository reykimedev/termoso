// The Agent tab in the browser (issue #323, step 1): the desktop's `ai_agent_*` and `ai_keys_*`
// commands. labterm-web-wasm holds the model loop (labterm-agent) and carries out tool plans on its
// own SSH connection to the session's host (same host-key check and sign-in as Files). This file
// does the HTTPS call to the Claude API with the member's own key, straight from the browser: the
// key never goes to the Labterm server or the relay.
import { emit } from "@tauri-apps/api/event";
import { fail } from "./errors";
import { type Host } from "./model";
import { LOCAL_VAULT, type Ent, type Uuid, get, list, put, remove, s } from "./state";
import { hostOfSession, prepare, sessionInfo } from "./terminal";
import { loadWasm, w } from "./wasm";

const EVENT = "ai-agent://event";
const KIND = "ai_key";
const MAX_KEY = 512;

// ── API keys ─────────────────────────────────────────────────────────────

interface AiKey {
  label: string;
  provider: string;
  api_key: string;
  model?: string | null;
  default?: boolean;
  [k: string]: unknown;
}

interface AiKeyForm {
  id?: Uuid | null;
  label: string;
  api_key?: string | null;
  model?: string | null;
  default?: boolean;
}

/** This browser's vault and our own personal vault: keys are never read from anywhere else. */
function ownVaults(): Set<Uuid> {
  return new Set(
    s()
      .vaults.filter((v) => v.kind === "local" || (v.kind === "personal" && v.key && v.key_self))
      .map((v) => v.id),
  );
}

/** Where new keys go: the personal vault once signed in, else this browser's vault. */
function homeVault(): Uuid {
  return s().vaults.find((v) => v.kind === "personal" && v.key && v.key_self)?.id ?? LOCAL_VAULT;
}

const keys = (): Ent<AiKey>[] => {
  const own = ownVaults();
  return list<AiKey>(KIND).filter((e) => own.has(e.vaultId));
};

function card(e: Ent<AiKey>) {
  const k = e.data.api_key.trim();
  return {
    id: e.id,
    vault_id: e.vaultId,
    label: e.data.label,
    provider: e.data.provider,
    hint: Array.from(k).slice(-4).join(""),
    model: e.data.model ?? null,
    default: !!e.data.default,
  };
}

export const keysList = () =>
  keys()
    .sort(
      (a, b) =>
        Number(!!b.data.default) - Number(!!a.data.default) ||
        a.data.label.localeCompare(b.data.label),
    )
    .map(card);

export function keysSave(form: AiKeyForm) {
  const label = form.label.trim();
  if (!label) fail("invalid", "Give the key a name");
  const prev = form.id ? keys().find((k) => k.id === form.id) : undefined;
  if (form.id && !prev) fail("not_found", "Not found: {kind}", { kind: KIND });
  const apiKey = form.api_key?.trim() ?? prev?.data.api_key ?? "";
  if (!apiKey) fail("invalid", "Paste the API key");
  if (apiKey.length > MAX_KEY || /\s/.test(apiKey))
    fail("invalid", "That does not look like an API key");
  const others = keys().filter((k) => k.id !== prev?.id);
  const isDefault = !!form.default || others.every((k) => !k.data.default);
  if (isDefault)
    for (const k of others.filter((k) => k.data.default))
      put(KIND, k.vaultId, k.id, { ...k.data, default: false });
  const e = put<AiKey>(KIND, prev?.vaultId ?? homeVault(), prev?.id ?? null, {
    ...(prev?.data ?? {}),
    label,
    provider: "anthropic",
    api_key: apiKey,
    model: form.model ?? prev?.data.model ?? null,
    default: isDefault,
  });
  return card(e);
}

export function keysDelete(id: Uuid) {
  if (!keys().some((k) => k.id === id)) fail("not_found", "Not found: {kind}", { kind: KIND });
  remove(id);
  return null;
}

function secret(id: Uuid | null | undefined): Ent<AiKey> {
  const all = keys();
  const k = id ? all.find((e) => e.id === id) : (all.find((e) => e.data.default) ?? all[0]);
  if (!k) fail("not_found", "Add a Claude API key first");
  return k;
}

// ── agents ───────────────────────────────────────────────────────────────

type WasmSftp = Awaited<ReturnType<typeof w.connectSftp>>;

interface Pending {
  id: string;
  decision: { kind: "allow" | "ask" | "deny" };
  plan: unknown;
  result: { content: string; is_error: boolean } | null;
}

type Turn =
  | { turn: "done"; stop_reason: string | null }
  | { turn: "refused"; category: string | null }
  | { turn: "tools"; calls: Pending[] };

interface Live {
  id: Uuid;
  session: InstanceType<typeof w.AgentSession>;
  sftp: WasmSftp;
  key: string;
  /** Bumped by Stop: work started before it drops its outcome. */
  gen: number;
  abort: AbortController | null;
  running: boolean;
}

const agents = new Map<Uuid, Live>();

function live(id: Uuid): Live {
  const a = agents.get(id);
  if (!a) fail("not_found", "The Agent was closed");
  return a;
}

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

const send = (a: Live, e: Record<string, unknown>) => void emit(EVENT, { agentId: a.id, ...e });

export async function models() {
  await loadWasm();
  return w.AgentSession.models() as unknown;
}

interface StartForm {
  sessionId: Uuid;
  folder?: string | null;
  keyId?: Uuid | null;
  model?: string | null;
  effort?: string | null;
}

export async function start(form: StartForm) {
  const info = sessionInfo(form.sessionId);
  const hostId = hostOfSession(form.sessionId);
  if (!info || !hostId) fail("not_found", "The Agent needs a saved host's SSH session");
  const key = secret(form.keyId);
  const id = crypto.randomUUID();
  const { options, prompt } = await prepare(id, {
    kind: "host",
    host_id: hostId,
  });
  const sftp = await w.connectSftp(options, () => undefined, prompt);
  try {
    const home = (await sftp.home()) as string;
    const typed = form.folder?.trim() ?? "";
    const folder = typed ? w.AgentSession.resolveFolder(home, typed) : home;
    const [dir] = (await sftp
      .list(folder)
      .catch(() => fail("invalid", "Folder {folder} not found", { folder }))) as [string, unknown];
    const host = get<Host>(hostId, "host");
    const model =
      form.model ??
      key.data.model ??
      (w.AgentSession.models() as { defaultModel: string }).defaultModel;
    const effort = form.effort ?? "medium";
    const session = new w.AgentSession({
      model,
      effort,
      host: {
        label: info.title,
        user: info.target.includes("@") ? info.target.split("@")[0] : null,
        os: host?.data.os_name ?? null,
        shell: info.shell,
      },
      place: { folder: dir, home },
      fallbacks: true,
    });
    agents.set(id, {
      id,
      session,
      sftp,
      key: key.data.api_key,
      gen: 0,
      abort: null,
      running: false,
    });
    return { agentId: id, folder: dir, model, effort, host: info.title };
  } catch (e) {
    await (sftp.close() as Promise<unknown>).catch(() => undefined);
    sftp.free();
    throw e;
  }
}

export function prompt(id: Uuid, text: string) {
  const a = live(id);
  try {
    a.session.user(text);
  } catch (e) {
    send(a, { type: "error", message: errText(e) });
    return null;
  }
  void drive(a);
  return null;
}

export function answer(id: Uuid, callId: string, ans: string) {
  const a = live(id);
  try {
    const plan = a.session.answer(callId, ans) as unknown;
    if (plan === null || plan === undefined)
      send(a, {
        type: "result",
        id: callId,
        result: { content: "Denied.", is_error: true },
      });
  } catch (e) {
    send(a, { type: "error", message: errText(e) });
  }
  void drive(a);
  return null;
}

export function stop(id: Uuid) {
  const a = live(id);
  a.gen++;
  a.abort?.abort();
  a.session.stop();
  send(a, { type: "state", state: "idle" });
  return null;
}

export function close(id: Uuid) {
  const a = agents.get(id);
  if (!a) return null;
  agents.delete(id);
  a.gen++;
  a.abort?.abort();
  void (a.sftp.close() as Promise<unknown>).catch(() => undefined).then(() => a.sftp.free());
  a.session.free();
  return null;
}

export function closeAll() {
  for (const id of [...agents.keys()]) close(id);
}

const stateOf = (a: Live) => a.session.state() as "idle" | "model" | "tools";

/** Runs the loop until it waits for the user. One at a time per agent. */
async function drive(a: Live) {
  if (a.running) return;
  a.running = true;
  try {
    while (agents.has(a.id)) {
      const st = stateOf(a);
      if (st === "model") await modelTurn(a);
      else if (st === "tools" && (await runAllowed(a))) continue;
      else break;
    }
  } finally {
    a.running = false;
  }
}

async function modelTurn(a: Live) {
  const gen = a.gen;
  send(a, { type: "state", state: "model" });
  const ctrl = new AbortController();
  a.abort = ctrl;
  try {
    const req = a.session.request() as {
      url: string;
      headers: [string, string][];
      body: string;
    };
    const headers = new Headers(req.headers);
    headers.set("x-api-key", a.key);
    // The Claude API answers browsers only with this; the key is the member's own.
    headers.set("anthropic-dangerous-direct-browser-access", "true");
    const resp = await fetch(req.url, {
      method: "POST",
      headers,
      body: req.body,
      signal: ctrl.signal,
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (!resp.ok) throw new Error(w.AgentSession.httpError(resp.status, await resp.text()));
    if (!resp.body) throw new Error("empty response");
    const reader = resp.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      for (const delta of a.session.push(value) as unknown[]) send(a, { type: "delta", delta });
      if (a.session.isDone()) break;
    }
    await reader.cancel().catch(() => undefined);
    const turn = a.session.finish() as Turn;
    if (turn.turn === "done")
      send(a, {
        type: "done",
        stop_reason: turn.stop_reason,
        usage: a.session.usage() as unknown,
      });
    else if (turn.turn === "refused") send(a, { type: "refused", category: turn.category });
    else
      for (const call of turn.calls) {
        send(a, { type: "call", call });
        if (call.result) send(a, { type: "result", id: call.id, result: call.result });
      }
  } catch (e) {
    if (gen === a.gen) {
      a.session.abortModel();
      const message = e instanceof TypeError ? "cannot reach the Claude API" : errText(e);
      send(a, { type: "error", message });
    }
  } finally {
    if (a.abort === ctrl) a.abort = null;
  }
  if (gen === a.gen) send(a, { type: "state", state: stateOf(a) });
}

/** Carries out allowed calls without a result. False when none was due. */
async function runAllowed(a: Live): Promise<boolean> {
  const due = (a.session.pending() as Pending[]).filter(
    (p) => p.decision.kind === "allow" && !p.result,
  );
  if (due.length === 0) return false;
  const gen = a.gen;
  send(a, { type: "state", state: "tools" });
  for (const p of due) {
    send(a, { type: "running", id: p.id });
    const result = (await a.sftp.agentRun(p.plan)) as {
      content: string;
      is_error: boolean;
    };
    if (gen !== a.gen || !agents.has(a.id)) return true;
    send(a, { type: "result", id: p.id, result });
    try {
      a.session.complete(p.id, result.content, result.is_error);
    } catch (e) {
      send(a, { type: "error", message: errText(e) });
    }
  }
  return true;
}
