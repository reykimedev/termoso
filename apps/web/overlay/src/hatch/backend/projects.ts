// Claude Code projects in the browser: the desktop's `projects_*` and `project_*` commands
// (src-tauri/src/projects.rs, docs/CLAUDE_CODE.md). Projects are vault entities like on the
// desktop. Sessions are read with the read-only list script (labterm_agent::claude_code, in
// labterm-web-wasm) over one SSH connection per host, with the same host-key check and sign-in
// as Files; starting or attaching one types the command into a normal terminal tab.
import { fail } from "./errors";
import { type Host } from "./model";
import { type Ent, type Uuid, get, list, put, remove } from "./state";
import { prepare } from "./terminal";
import { loadWasm, w } from "./wasm";

const KIND = "project";

interface Project {
  label: string;
  host_id: Uuid;
  path: string;
  icon?: string | null;
  color?: string | null;
  notes?: string;
  sort_order?: number;
  [k: string]: unknown;
}

interface ProjectForm {
  id?: Uuid | null;
  label: string;
  host_id?: Uuid | null;
  path: string;
  icon?: string | null;
  color?: string | null;
  notes?: string;
}

/** labterm_agent::claude_code::Session, as the panel sends it back for Attach. */
type Session = Record<string, unknown>;

const hostName = (id: Uuid): string | null => {
  const h = get<Host>(id, "host");
  if (!h) return null;
  return h.data.label || h.data.address;
};

/** Same as labterm-client `projects::display_label`. */
function displayLabel(d: Project): string {
  const label = d.label.trim();
  if (label) return label;
  const path = d.path.trim().replace(/\/+$/, "");
  const last = path.split("/").pop();
  if (last) return last;
  return d.path.trim();
}

function card(e: Ent<Project>) {
  const d = e.data;
  return {
    id: e.id,
    vault_id: e.vaultId,
    label: displayLabel(d),
    host_id: d.host_id,
    host_label: hostName(d.host_id),
    path: d.path,
    icon: d.icon ?? null,
    color: d.color ?? null,
    notes: d.notes ?? "",
    sort_order: d.sort_order ?? 0,
  };
}

export const listProjects = (vaultId: Uuid | null) =>
  list<Project>(KIND, vaultId)
    .map(card)
    .sort(
      (a, b) =>
        a.sort_order - b.sort_order ||
        a.label.toLowerCase().localeCompare(b.label.toLowerCase()) ||
        a.id.localeCompare(b.id),
    );

const opt = (v: string | null | undefined) => {
  const t = v?.trim();
  if (!t) return null;
  return t;
};

export async function save(form: ProjectForm) {
  if (!form.host_id) fail("invalid", "Pick the host the project is on.");
  const host = get<Host>(form.host_id, "host");
  if (!host) fail("not_found", "Not found: {kind}", { kind: "host" });
  await loadWasm();
  try {
    w.claudeCodeCheckPath(form.path);
  } catch (e) {
    fail("invalid", String(e instanceof Error ? e.message : e));
  }
  if (form.label.length > 200 || (form.notes ?? "").length > 64 * 1024)
    fail("invalid", "The label or the notes are too long.");
  const prev = form.id ? get<Project>(form.id, KIND) : null;
  if (form.id && !prev) fail("not_found", "Not found: {kind}", { kind: KIND });
  if (prev && prev.vaultId !== host.vaultId)
    fail("invalid", "A project stays in its vault: pick a host from the same vault.");
  const d: Project = {
    ...(prev?.data ?? {}),
    label: form.label.trim(),
    host_id: form.host_id,
    path: form.path.trim(),
    icon: opt(form.icon),
    color: opt(form.color),
    notes: form.notes ?? "",
    sort_order: prev?.data.sort_order ?? 0,
  };
  // A new project lives in its host's vault, so everyone who can open the host sees it.
  return card(put<Project>(KIND, host.vaultId, prev?.id ?? null, d));
}

export function del(id: Uuid) {
  if (!get<Project>(id, KIND)) fail("not_found", "Not found: {kind}", { kind: KIND });
  remove(id);
  return null;
}

// ── sessions ─────────────────────────────────────────────────────────────

type WasmSftp = Awaited<ReturnType<typeof w.connectSftp>>;

/** One SSH connection per host while the panel is open. */
const conns = new Map<Uuid, WasmSftp>();

async function drop(hostId: Uuid) {
  const c = conns.get(hostId);
  conns.delete(hostId);
  if (!c) return;
  await (c.close() as Promise<unknown>).catch(() => undefined);
  c.free();
}

export async function sessions(projectId: Uuid) {
  const p = get<Project>(projectId, KIND);
  if (!p) fail("not_found", "Not found: {kind}", { kind: KIND });
  const hostId = p.data.host_id;
  if (!get<Host>(hostId, "host")) fail("not_found", "Not found: {kind}", { kind: "host" });
  await loadWasm();
  let conn = conns.get(hostId);
  if (!conn) {
    // Prompts (password, passphrase) show as dialogs: no pane carries this id.
    const { options, prompt } = await prepare(crypto.randomUUID(), {
      kind: "host",
      host_id: hostId,
    });
    conn = await w.connectSftp(options, () => undefined, prompt);
    conns.set(hostId, conn);
  }
  try {
    const state = (await conn.claudeCodeList()) as {
      tmux: string | null;
      claude: string | null;
    };
    return {
      project_id: projectId,
      tmux: state.tmux ?? null,
      claude: state.claude ?? null,
      sessions: w.claudeCodeInProject(state, p.data.path) as unknown,
    };
  } catch (e) {
    // A broken connection is opened again on the next refresh.
    await drop(hostId);
    throw e;
  }
}

export async function startCommand(projectId: Uuid) {
  const p = get<Project>(projectId, KIND);
  if (!p) fail("not_found", "Not found: {kind}", { kind: KIND });
  await loadWasm();
  const [nonce = 0] = crypto.getRandomValues(new Uint32Array(1));
  return w.claudeCodeStart(p.data.path, displayLabel(p.data), nonce);
}

export async function attachCommand(session: Session) {
  await loadWasm();
  return w.claudeCodeAttach(session);
}

export async function closeAll() {
  for (const id of [...conns.keys()]) await drop(id);
  return null;
}
