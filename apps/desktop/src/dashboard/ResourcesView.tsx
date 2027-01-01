import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Drawer,
  IconButton,
  List,
  ListItemButton,
  ListItemText,
  ListSubheader,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import * as ipc from "@/ipc/commands";
import {
  errorMessage,
  type DashRow,
  type KubeKind,
  type ResourceList,
  type Uuid,
} from "@/ipc/types";
import { tr } from "@/i18n";
import { copyText } from "@/terminal/store";
import { TableView } from "./TableView";
import { parseObject } from "./tableFilter";

const kindKey = (k: KubeKind) => `${k.name}.${k.group}/${k.version}`;
const groupLabel = (g: string) => g || tr("Core");

/** Kinds most people look for first, shown above the API groups. */
const COMMON = [
  "pods",
  "deployments.apps",
  "statefulsets.apps",
  "daemonsets.apps",
  "services",
  "ingresses.networking.k8s.io",
  "configmaps",
  "secrets",
  "persistentvolumeclaims",
  "jobs.batch",
  "cronjobs.batch",
  "nodes",
  "namespaces",
  "events",
  "resourcequotas",
  "limitranges",
];
const builtin = (kind: string, name: string, group = "", namespaced = true): KubeKind => ({
  group,
  version: "v1",
  kind,
  name,
  namespaced,
  short_names: [],
});

/** Kinds the overview links to, as in labterm_dash::resources::builtin_kind. */
const BUILTIN = [
  builtin("Pod", "pods"),
  builtin("Node", "nodes", "", false),
  builtin("Namespace", "namespaces", "", false),
  builtin("Service", "services"),
  builtin("PersistentVolumeClaim", "persistentvolumeclaims"),
  builtin("Deployment", "deployments", "apps"),
  builtin("StatefulSet", "statefulsets", "apps"),
  builtin("DaemonSet", "daemonsets", "apps"),
  builtin("ReplicaSet", "replicasets", "apps"),
  builtin("Job", "jobs", "batch"),
  builtin("CronJob", "cronjobs", "batch"),
];

/** What the YAML drawer needs for an overview object (`Pod/app/web-1`), if its kind is known. */
export function openOf(object: string): Open | null {
  const { kind, namespace, name } = parseObject(object);
  const k = BUILTIN.find((b) => b.kind === kind);
  return k ? { kind: k, namespace, name } : null;
}

const commonId = (k: KubeKind) => (k.group ? `${k.name}.${k.group}` : k.name);

export interface Open {
  kind: KubeKind;
  namespace: string | null;
  name: string;
}

/**
 * Every kind the cluster lists (CRDs included), one kind's objects as kubectl-style columns,
 * and the YAML of one object. Reads on demand only: nothing polls here.
 */
export function ResourcesView({
  paneId,
  clusterId,
  query,
  reloadKey,
}: {
  paneId: Uuid;
  clusterId: Uuid;
  query: string;
  reloadKey: number;
}) {
  const [kinds, setKinds] = useState<KubeKind[] | null>(null);
  const [kindFilter, setKindFilter] = useState("");
  const [kind, setKind] = useState<KubeKind | null>(null);
  const [list, setList] = useState<ResourceList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState<Open | null>(null);
  const seq = useRef(0);

  const loadKinds = useCallback(async () => {
    try {
      const k = await ipc.clusterKinds(paneId, clusterId);
      setKinds(k);
      setError(null);
      setKind((cur) => cur ?? k.find((x) => x.name === "pods" && !x.group) ?? k[0] ?? null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [paneId, clusterId]);

  const loadList = useCallback(
    async (k: KubeKind) => {
      const mine = ++seq.current;
      setLoading(true);
      try {
        const l = await ipc.clusterList(paneId, clusterId, k);
        if (mine !== seq.current) return;
        setList(l);
        setError(null);
      } catch (e) {
        if (mine !== seq.current) return;
        setList(null);
        setError(errorMessage(e));
      } finally {
        if (mine === seq.current) setLoading(false);
      }
    },
    [paneId, clusterId],
  );

  // Deferred a tick so the reads start outside the render that scheduled them.
  useEffect(() => {
    const t = window.setTimeout(() => void loadKinds(), 0);
    return () => window.clearTimeout(t);
  }, [loadKinds]);
  useEffect(() => {
    if (!kind) return;
    const t = window.setTimeout(() => void loadList(kind), 0);
    return () => window.clearTimeout(t);
  }, [kind, loadList, reloadKey]);

  const sections = useMemo(() => {
    const f = kindFilter.trim().toLowerCase();
    const match = (k: KubeKind) =>
      !f ||
      k.kind.toLowerCase().includes(f) ||
      k.name.includes(f) ||
      k.group.includes(f) ||
      k.short_names.some((s) => s === f);
    const all = (kinds ?? []).filter(match);
    const common = COMMON.map((id) => all.find((k) => commonId(k) === id)).filter(
      (k): k is KubeKind => !!k,
    );
    const groups = new Map<string, KubeKind[]>();
    for (const k of all) {
      const g = groups.get(k.group) ?? [];
      g.push(k);
      groups.set(k.group, g);
    }
    const rest = [...groups.entries()].sort(([a], [b]) =>
      a === "" ? -1 : b === "" ? 1 : a.localeCompare(b),
    );
    return { common, rest };
  }, [kinds, kindFilter]);

  const openRow = (row: DashRow) => {
    if (!kind) return;
    const slash = row.id.indexOf("/");
    setOpen(
      slash < 0
        ? { kind, namespace: null, name: row.id }
        : { kind, namespace: row.id.slice(0, slash), name: row.id.slice(slash + 1) },
    );
  };

  const item = (k: KubeKind) => (
    <ListItemButton
      key={kindKey(k)}
      dense
      selected={kind ? kindKey(kind) === kindKey(k) : false}
      onClick={() => setKind(k)}
    >
      <ListItemText
        primary={k.kind}
        secondary={k.group ? `${k.name}.${k.group}` : k.name}
        slotProps={{ secondary: { noWrap: true, variant: "caption" } }}
      />
    </ListItemButton>
  );

  return (
    <Box sx={{ display: "flex", gap: 2, minHeight: 0, minWidth: 0 }}>
      <Box
        sx={{
          width: 240,
          flexShrink: 0,
          borderRight: 1,
          borderColor: "divider",
          pr: 1,
        }}
      >
        <TextField
          size="small"
          fullWidth
          placeholder={tr("Find a kind")}
          value={kindFilter}
          onChange={(e) => setKindFilter(e.target.value)}
          sx={{ mb: 1 }}
        />
        {!kinds ? (
          <Typography color="text.secondary" variant="body2">
            {tr("Loading resource kinds…")}
          </Typography>
        ) : (
          <List dense disablePadding sx={{ maxHeight: "70vh", overflow: "auto" }}>
            {sections.common.length > 0 && (
              <>
                <ListSubheader disableSticky>{tr("Common")}</ListSubheader>
                {sections.common.map(item)}
              </>
            )}
            {sections.rest.map(([g, ks]) => (
              <Box key={g || "core"}>
                <ListSubheader disableSticky>{groupLabel(g)}</ListSubheader>
                {ks.map(item)}
              </Box>
            ))}
          </List>
        )}
      </Box>
      <Stack spacing={1.5} sx={{ flex: 1, minWidth: 0 }}>
        {kind && (
          <Typography variant="subtitle1">
            {kind.kind}{" "}
            <Typography component="span" variant="body2" color="text.secondary">
              {kind.group ? `${kind.group}/${kind.version}` : kind.version}
              {list && ` · ${list.table.rows.length}`}
              {loading && ` · ${tr("loading…")}`}
            </Typography>
          </Typography>
        )}
        {error && (
          <Alert
            severity="error"
            action={
              <Button
                color="inherit"
                size="small"
                onClick={() => void (kind ? loadList(kind) : loadKinds())}
              >
                {tr("Try again")}
              </Button>
            }
          >
            {error}
          </Alert>
        )}
        {list?.notes.map((n, i) => (
          <Alert key={i} severity="info" variant="outlined" sx={{ py: 0 }}>
            {n}
          </Alert>
        ))}
        {list && (
          <TableView key={list.table.id} table={list.table} query={query} onRowClick={openRow} />
        )}
      </Stack>
      <ObjectDrawer
        paneId={paneId}
        clusterId={clusterId}
        open={open}
        onClose={() => setOpen(null)}
      />
    </Box>
  );
}

/** YAML of one object. Secret values stay hidden until "Show values". */
export function ObjectDrawer({
  paneId,
  clusterId,
  open,
  onClose,
}: {
  paneId: Uuid;
  clusterId: Uuid;
  open: Open | null;
  onClose: () => void;
}) {
  return (
    <Drawer
      anchor="right"
      open={!!open}
      onClose={onClose}
      slotProps={{
        paper: { className: "labterm-selectable", sx: { width: "min(720px, 90vw)", p: 2 } },
      }}
    >
      {open && (
        <ObjectBody
          key={`${kindKey(open.kind)} ${open.namespace ?? ""} ${open.name}`}
          paneId={paneId}
          clusterId={clusterId}
          open={open}
          onClose={onClose}
        />
      )}
    </Drawer>
  );
}

function ObjectBody({
  paneId,
  clusterId,
  open,
  onClose,
}: {
  paneId: Uuid;
  clusterId: Uuid;
  open: Open;
  onClose: () => void;
}) {
  const [reveal, setReveal] = useState(false);
  // The answer remembers which read it belongs to, so a stale one is never shown.
  const [res, setRes] = useState<{ reveal: boolean; yaml?: string; error?: string } | null>(null);
  const isSecret = open.kind.kind === "Secret" && !open.kind.group;

  useEffect(() => {
    let gone = false;
    ipc
      .clusterObject(paneId, clusterId, { ...open, reveal })
      .then((yaml) => !gone && setRes({ reveal, yaml }))
      .catch((e: unknown) => !gone && setRes({ reveal, error: errorMessage(e) }));
    return () => {
      gone = true;
    };
  }, [paneId, clusterId, open, reveal]);

  const cur = res?.reveal === reveal ? res : null;
  const yaml = cur?.yaml ?? null;
  return (
    <Stack spacing={1.5} sx={{ minHeight: 0, height: "100%" }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
        <Typography variant="h6" noWrap sx={{ flex: 1, minWidth: 0 }}>
          {open.kind.kind} {open.namespace ? `${open.namespace}/` : ""}
          {open.name}
        </Typography>
        {isSecret && (
          <Button size="small" onClick={() => setReveal((r) => !r)}>
            {reveal ? tr("Hide values") : tr("Show values")}
          </Button>
        )}
        <Tooltip title={tr("Copy")}>
          <span>
            <IconButton size="small" disabled={!yaml} onClick={() => yaml && void copyText(yaml)}>
              <ContentCopyRoundedIcon fontSize="small" />
            </IconButton>
          </span>
        </Tooltip>
        <IconButton size="small" onClick={onClose} aria-label={tr("Close")}>
          <CloseRoundedIcon />
        </IconButton>
      </Stack>
      {cur?.error && <Alert severity="error">{cur.error}</Alert>}
      {!cur && <Typography color="text.secondary">{tr("Loading…")}</Typography>}
      {yaml && (
        <Box
          component="pre"
          sx={{
            m: 0,
            flex: 1,
            overflow: "auto",
            fontFamily: "monospace",
            fontSize: 13,
            bgcolor: "action.hover",
            borderRadius: 1,
            p: 1.5,
          }}
        >
          {yaml}
        </Box>
      )}
    </Stack>
  );
}
