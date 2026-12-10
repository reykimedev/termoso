// Kubernetes clusters and their dashboards in the browser: the desktop's `clusters_*` and
// `cluster_*` commands (src-tauri/src/clusters.rs). Clusters are vault entities like on the
// desktop. A dashboard reads with the read-only kubectl script (labterm-dash, in
// labterm-web-wasm) over its own SSH connection to the host, with the same host-key check and
// sign-in as Files. The API server source needs TLS inside the browser through an SSH host or a
// VPN network; until that lands it says so and points to the kubectl source.
import { fail } from "./errors";
import { type Host } from "./model";
import { LOCAL_VAULT, type Ent, type Uuid, get, list, put, remove, s } from "./state";
import { prepare } from "./terminal";
import { loadWasm, w } from "./wasm";

const KIND = "cluster";
const NAMESPACE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const CONTEXT = /^[A-Za-z0-9._@:/-]{1,253}$/;

interface Cluster {
  label: string;
  source: "kubectl" | "api";
  server?: string;
  tls_server_name?: string | null;
  ca_pem?: string | null;
  auth?: string;
  token?: string | null;
  client_cert_pem?: string | null;
  client_key_pem?: string | null;
  host_id?: Uuid | null;
  transport_id?: Uuid | null;
  context?: string | null;
  namespaces?: string[];
  group_id?: Uuid | null;
  tag_ids?: Uuid[];
  icon?: string | null;
  color?: string | null;
  notes?: string;
  sort_order?: number;
  tools?: ClusterTool[];
  [k: string]: unknown;
}

/** labterm-proto `ClusterTool`. */
interface ClusterTool {
  kind: string;
  namespace?: string;
  service?: string;
  port?: string;
  scheme?: string;
  path?: string;
  web_link_id?: Uuid | null;
  host_id?: Uuid | null;
  link_scheme?: string;
  link_port?: number | null;
  off?: boolean;
}

/** labterm-dash `tools::Tool`: a Service that serves Alertmanager or VictoriaLogs. */
interface ToolRef {
  kind: string;
  namespace: string;
  service: string;
  port: string;
  scheme: string;
  path: string;
}

const TOOL_KINDS = ["alertmanager", "victorialogs"] as const;

const toolRef = (t: ClusterTool): ToolRef => ({
  kind: t.kind,
  namespace: t.namespace ?? "",
  service: t.service ?? "",
  port: t.port ?? "",
  scheme: t.scheme ?? "",
  path: t.path ?? "",
});

/** Same as labterm-dash `Tool::spec`. */
const specOf = (tools: ClusterTool[] | undefined, kind: string) => {
  const t = tools?.find((x) => x.kind === kind);
  if (!t) return "";
  if (t.off) return "off";
  if (!t.service) return "";
  return `${t.scheme === "https" ? "https://" : ""}${t.namespace}/${t.service}:${t.port}${t.path ?? ""}`;
};

interface ClusterForm {
  id?: Uuid | null;
  vault_id?: Uuid | null;
  label: string;
  source: string;
  server: string;
  tls_server_name?: string | null;
  ca_pem?: string | null;
  auth: string;
  token?: string | null;
  client_cert_pem?: string | null;
  client_key_pem?: string | null;
  host_id?: Uuid | null;
  transport_id?: Uuid | null;
  context?: string | null;
  namespaces: string[];
  group_id?: Uuid | null;
  tag_ids?: Uuid[];
  icon?: string | null;
  color?: string | null;
  notes?: string;
  alertmanager?: string | null;
  victorialogs?: string | null;
  grafana?: {
    web_link_id?: Uuid | null;
    host_id: Uuid | null;
    scheme: string;
    port: number;
  } | null;
}

type KubeAuth =
  | { kind: "token"; token: string }
  | { kind: "client_cert"; cert_pem: string; key_pem: string }
  | { kind: "unsupported"; reason: string };

interface Candidate {
  context: string;
  current: boolean;
  server: string;
  tls_server_name?: string | null;
  ca_pem?: string | null;
  namespace?: string | null;
  auth: KubeAuth;
  warnings: string[];
}

const hostName = (id: Uuid | null | undefined): string | null => {
  const h = get<Host>(id, "host");
  if (!h) return null;
  return h.data.label || h.data.address;
};

function card(e: Ent<Cluster>) {
  const d = e.data;
  return {
    id: e.id,
    vault_id: e.vaultId,
    label: d.label,
    source: d.source,
    server: d.server ?? "",
    tls_server_name: d.tls_server_name ?? null,
    auth: d.auth ?? "",
    has_token: !!d.token,
    has_client_cert: !!d.client_cert_pem && !!d.client_key_pem,
    has_ca: !!d.ca_pem,
    host_id: d.host_id ?? null,
    host_label: hostName(d.host_id),
    transport_id: d.transport_id ?? null,
    context: d.context ?? null,
    namespaces: d.namespaces ?? [],
    // A group deleted elsewhere leaves the cluster at the top level (labterm-client `live_group`).
    group_id: d.group_id && get(d.group_id, "group")?.vaultId === e.vaultId ? d.group_id : null,
    tag_ids: d.tag_ids ?? [],
    icon: d.icon ?? null,
    color: d.color ?? null,
    notes: d.notes ?? "",
    sort_order: d.sort_order ?? 0,
    alertmanager: specOf(d.tools, "alertmanager"),
    victorialogs: specOf(d.tools, "victorialogs"),
    grafana: (() => {
      const g = d.tools?.find((t) => t.kind === "grafana" && !t.off);
      if (g?.web_link_id) return { web_link_id: g.web_link_id, host_id: null, scheme: "", port: 0 };
      return g?.host_id && g.link_port
        ? { host_id: g.host_id, scheme: g.link_scheme ?? "https", port: g.link_port }
        : null;
    })(),
  };
}

function homeVault(): Uuid {
  return s().vaults.find((v) => v.kind === "personal" && v.key && v.key_self)?.id ?? LOCAL_VAULT;
}

export const listClusters = (vaultId: Uuid | null) =>
  list<Cluster>(KIND, vaultId)
    .sort(
      (a, b) =>
        (a.data.sort_order ?? 0) - (b.data.sort_order ?? 0) ||
        a.data.label.localeCompare(b.data.label),
    )
    .map(card);

const opt = (v: string | null | undefined) => {
  const t = v?.trim();
  if (!t) return null;
  return t;
};

function validate(d: Cluster) {
  if (!d.label) fail("invalid", "Give the cluster a name.");
  for (const ns of d.namespaces ?? [])
    if (!NAMESPACE.test(ns)) fail("invalid", "Not a namespace name: {ns}", { ns });
  if (d.source === "kubectl") {
    if (!d.host_id) fail("invalid", "Pick the SSH host that runs kubectl.");
    if (d.context && !CONTEXT.test(d.context))
      fail("invalid", "Not a usable context name: {context}", { context: d.context });
    return;
  }
  if (!/^https:\/\/[^/@\s]+/.test(d.server ?? ""))
    fail("invalid", "the API server address must start with https://");
  if (d.ca_pem && !d.ca_pem.includes("-----BEGIN CERTIFICATE-----"))
    fail("invalid", "The CA must be one or more PEM certificates (-----BEGIN CERTIFICATE-----).");
  if (d.auth === "token" && !d.token) fail("invalid", "Enter the token.");
  if (d.auth === "client_cert" && (!d.client_cert_pem || !d.client_key_pem))
    fail("invalid", "Enter the client certificate and its key.");
}

export async function save(form: ClusterForm) {
  const prev = form.id ? get<Cluster>(form.id, KIND) : null;
  if (form.id && !prev) fail("not_found", "Not found: {kind}", { kind: KIND });
  const d: Cluster = { ...(prev?.data ?? { label: "", source: "kubectl" }) };
  const label = form.label.trim();
  if (label) d.label = label;
  d.source = form.source === "api" ? "api" : "kubectl";
  d.server = form.server.trim();
  d.tls_server_name = opt(form.tls_server_name);
  if (form.ca_pem != null) d.ca_pem = opt(form.ca_pem);
  d.auth = ["token", "client_cert"].includes(form.auth) ? form.auth : "";
  if (form.token != null) d.token = opt(form.token);
  if (form.client_cert_pem != null) d.client_cert_pem = opt(form.client_cert_pem);
  if (form.client_key_pem != null) d.client_key_pem = opt(form.client_key_pem);
  d.host_id = form.host_id ?? null;
  d.transport_id = form.transport_id ?? null;
  d.context = opt(form.context);
  d.namespaces = [...new Set(form.namespaces.map((n) => n.trim()).filter(Boolean))];
  d.group_id = form.group_id ?? null;
  d.tag_ids = form.tag_ids ?? [];
  d.icon = opt(form.icon);
  d.color = opt(form.color);
  d.notes = form.notes ?? "";
  let tools = [...(d.tools ?? [])];
  for (const kind of TOOL_KINDS) {
    const spec = form[kind];
    if (spec == null) continue;
    await loadWasm();
    const parsed = w.clusterToolSpec(kind, spec) as { off: boolean; tool?: ToolRef } | null;
    tools = tools.filter((t) => t.kind !== kind);
    if (parsed?.off) tools.push({ kind, off: true });
    else if (parsed?.tool) tools.push({ ...parsed.tool });
  }
  if (form.grafana) {
    tools = tools.filter((t) => t.kind !== "grafana");
    if (form.grafana.web_link_id)
      tools.push({ kind: "grafana", web_link_id: form.grafana.web_link_id });
    else if (form.grafana.host_id)
      tools.push({
        kind: "grafana",
        host_id: form.grafana.host_id,
        link_scheme: form.grafana.scheme,
        link_port: form.grafana.port,
      });
  }
  d.tools = tools;
  validate(d);
  const e = put<Cluster>(KIND, prev?.vaultId ?? form.vault_id ?? homeVault(), prev?.id ?? null, d);
  return card(e);
}

export function del(id: Uuid) {
  if (!get<Cluster>(id, KIND)) fail("not_found", "Not found: {kind}", { kind: KIND });
  remove(id);
  return null;
}

export async function importParse(text: string): Promise<Candidate[]> {
  await loadWasm();
  return w.kubeconfigParse(text) as Candidate[];
}

export function importPicked(vaultId: Uuid | null, groupId: Uuid | null, picked: Candidate[]) {
  return picked.map((c) => {
    const notes = [...c.warnings];
    const d: Cluster = {
      label: c.context,
      source: "api",
      server: c.server,
      tls_server_name: c.tls_server_name ?? null,
      ca_pem: c.ca_pem ?? null,
      namespaces: c.namespace ? [c.namespace] : [],
      group_id: groupId,
      auth: "",
    };
    if (c.auth.kind === "token") {
      d.auth = "token";
      d.token = c.auth.token;
    } else if (c.auth.kind === "client_cert") {
      d.auth = "client_cert";
      d.client_cert_pem = c.auth.cert_pem;
      d.client_key_pem = c.auth.key_pem;
    } else notes.push(`Sign-in: ${c.auth.reason}`);
    d.notes = notes.join("\n");
    validate(d);
    return card(put<Cluster>(KIND, vaultId ?? homeVault(), null, d));
  });
}

// ── dashboards ───────────────────────────────────────────────────────────

type WasmSftp = Awaited<ReturnType<typeof w.connectSftp>>;

/** One SSH connection per open dashboard tab, kept between reads. */
const tabs = new Map<Uuid, { clusterId: Uuid; conn: WasmSftp }>();

/** The Policies view's last read per tab, for the policy explorer. */
const policyReads = new Map<Uuid, { raw: string; label: string }>();

async function drop(paneId: Uuid) {
  const t = tabs.get(paneId);
  tabs.delete(paneId);
  policyReads.delete(paneId);
  if (!t) return;
  await (t.conn.close() as Promise<unknown>).catch(() => undefined);
  t.conn.free();
}

/** The cluster and this tab's SSH connection to its kubectl host, opened when needed. */
async function open(paneId: Uuid, clusterId: Uuid) {
  const c = get<Cluster>(clusterId, KIND);
  if (!c) fail("not_found", "Not found: {kind}", { kind: KIND });
  if (c.data.source !== "kubectl")
    fail(
      "unsupported",
      "Labterm Web reads clusters with kubectl on an SSH host for now. Switch this cluster to that, or open it in Labterm on your computer.",
    );
  const hostId = c.data.host_id;
  if (!hostId || !get<Host>(hostId, "host"))
    fail("invalid", "Pick the SSH host that runs kubectl.");
  let t = tabs.get(paneId);
  if (t && t.clusterId !== clusterId) {
    await drop(paneId);
    t = undefined;
  }
  if (!t) {
    const { options, prompt } = await prepare(paneId, { kind: "host", host_id: hostId });
    const conn = await w.connectSftp(options, () => undefined, prompt);
    t = { clusterId, conn };
    tabs.set(paneId, t);
  }
  return { c: c.data, hostId, conn: t.conn };
}

/** Runs `f` on the tab's connection; a broken connection is opened again on the next read. */
async function onTab<T>(
  paneId: Uuid,
  clusterId: Uuid,
  f: (c: Cluster, conn: WasmSftp, hostId: Uuid) => Promise<T>,
): Promise<T> {
  const { c, hostId, conn } = await open(paneId, clusterId);
  try {
    return await f(c, conn, hostId);
  } catch (e) {
    await drop(paneId);
    throw e;
  }
}

export function read(paneId: Uuid, clusterId: Uuid) {
  return onTab(
    paneId,
    clusterId,
    async (c, conn, hostId) =>
      (await conn.kubeRead(
        c.context ?? undefined,
        c.namespaces ?? [],
        `kubectl on ${hostName(hostId) ?? "host"}`,
        Date.now(),
      )) as unknown,
  );
}

/** Every listable kind, for the resources browser. */
export function kinds(paneId: Uuid, clusterId: Uuid) {
  return onTab(
    paneId,
    clusterId,
    async (c, conn) => (await conn.kubeKinds(c.context ?? undefined)) as unknown,
  );
}

/** One kind's objects as a table. */
export function listKind(paneId: Uuid, clusterId: Uuid, kind: unknown) {
  return onTab(
    paneId,
    clusterId,
    async (c, conn) =>
      (await conn.kubeList(c.context ?? undefined, c.namespaces ?? [], kind)) as unknown,
  );
}

/** One object as YAML; a Secret's values only when `reveal`. */
export function object(
  paneId: Uuid,
  clusterId: Uuid,
  o: { kind: unknown; namespace: string | null; name: string; reveal: boolean },
) {
  return onTab(
    paneId,
    clusterId,
    async (c, conn) =>
      (await conn.kubeGet(
        c.context ?? undefined,
        o.kind,
        o.namespace ?? undefined,
        o.name,
        o.reveal,
      )) as unknown,
  );
}

/** Alertmanager and VictoriaLogs: the ones the cluster names, plus the ones found by name. */
export function tools(paneId: Uuid, clusterId: Uuid) {
  return onTab(paneId, clusterId, async (c, conn) => {
    const have: ToolRef[] = [];
    const look: string[] = [];
    for (const kind of TOOL_KINDS) {
      const t = c.tools?.find((x) => x.kind === kind);
      if (t?.off) continue;
      if (t?.service) have.push(toolRef(t));
      else look.push(kind);
    }
    const notes: string[] = [];
    if (look.length) {
      try {
        have.push(...((await conn.kubeTools(c.context ?? undefined, look)) as ToolRef[]));
      } catch (e) {
        notes.push(`Could not look for Alertmanager and VictoriaLogs: ${String(e)}`);
      }
    }
    have.sort((a, b) => a.kind.localeCompare(b.kind));
    return { tools: have, notes };
  });
}

/** Network policies and Kyverno, read with kubectl on the cluster's host. */
export function policies(paneId: Uuid, clusterId: Uuid) {
  return onTab(paneId, clusterId, async (c, conn, hostId) => {
    const raw = (await conn.kubePolicyRead(c.context ?? undefined, c.namespaces ?? [])) as string;
    const label = `kubectl on ${hostName(hostId) ?? "host"}`;
    policyReads.set(paneId, { raw, label });
    return w.policyRender(raw, label) as unknown;
  });
}

function lastPolicies(paneId: Uuid) {
  const r = policyReads.get(paneId);
  if (!r) fail("invalid", "open the Policies view first");
  return r;
}

/** The policy explorer's source picker, from the Policies view's last read. */
export function policySources(paneId: Uuid) {
  return w.policySources(lastPolicies(paneId).raw) as unknown;
}

/** What a source may reach (or what may reach it), from the Policies view's last read. */
export function policyReach(paneId: Uuid, source: unknown, direction: unknown) {
  const r = lastPolicies(paneId);
  return w.policyReach(r.raw, source, direction, r.label) as unknown;
}

export function alerts(paneId: Uuid, clusterId: Uuid, tool: ToolRef) {
  return onTab(
    paneId,
    clusterId,
    async (c, conn, hostId) =>
      (await conn.kubeAlerts(
        c.context ?? undefined,
        tool,
        `${tool.service} in ${tool.namespace} via kubectl on ${hostName(hostId) ?? "host"}`,
        Date.now(),
      )) as unknown,
  );
}

export function logs(
  paneId: Uuid,
  clusterId: Uuid,
  q: { tool: ToolRef; query: string; range: string },
) {
  return onTab(
    paneId,
    clusterId,
    async (c, conn, hostId) =>
      (await conn.kubeLogs(
        c.context ?? undefined,
        q.tool,
        q.query,
        q.range,
        `${q.tool.service} in ${q.tool.namespace} via kubectl on ${hostName(hostId) ?? "host"}`,
      )) as unknown,
  );
}

export async function close(paneId: Uuid) {
  await drop(paneId);
  return null;
}

export async function closeAll() {
  for (const id of [...tabs.keys()]) await drop(id);
}

export function readCa(): never {
  fail("unsupported", "Reading the CA over SSH is not in the browser yet. Paste the CA instead.");
}
