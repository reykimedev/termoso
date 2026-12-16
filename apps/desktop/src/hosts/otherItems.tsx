import { useMemo, useState, type ReactElement, type ReactNode } from "react";
import { Chip, Stack } from "@mui/material";
import LanguageRoundedIcon from "@mui/icons-material/LanguageRounded";
import HubRoundedIcon from "@mui/icons-material/HubRounded";
import DnsRoundedIcon from "@mui/icons-material/DnsRounded";
import AppsRoundedIcon from "@mui/icons-material/AppsRounded";
import InventoryRoundedIcon from "@mui/icons-material/InventoryRounded";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import type { ClusterCard, GroupNode, LabdexCard, Uuid, WebItemCard } from "@/ipc/types";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { toast } from "@/components/Snackbar";
import { tr } from "@/i18n";
import { ClusterEditDialog, clustersKey } from "@/dashboard/ClusterEditDialog";
import { KubeconfigImportDialog } from "@/dashboard/KubeconfigImportDialog";
import { openCluster } from "@/dashboard/ClustersList";
import { LabdexEditDialog, labdexKey } from "@/dashboard/LabdexEditDialog";
import { labdexWay, openLabdex } from "@/dashboard/LabdexList";
import { openWebItem } from "./open";
import { WebItemEditDialog, webItemsKey } from "./WebItemEditDialog";

/** Which kinds the Items list shows. */
export type ItemKind = "all" | "hosts" | "web" | "clusters" | "labdex";

/** Kinds whose view hides the hosts-only controls (connect, Team steps). */
export const notHosts = (k: ItemKind) => k === "web" || k === "clusters" || k === "labdex";

// Labterm Web can't read Labdex yet (no CORS on Labdex's API).
export const LAB_ITEMS = import.meta.env.VITE_LABTERM_WEB !== "1";

/** A web link or cluster in the Items list, next to the groups and hosts. */
export interface OtherItem {
  id: Uuid;
  kind: "web" | "cluster" | "labdex";
  label: string;
  subtitle: string;
  icon: ReactElement;
  onOpen: () => void;
  onEdit?: () => void;
  onDelete?: () => void;
  sortOrder: number;
}

/** "kubectl on cp-1", "https://… · through jump". */
function clusterWay(c: ClusterCard): string {
  if (c.source === "kubectl")
    return tr("kubectl on {host}", { host: c.host_label ?? tr("(missing host)") });
  if (c.host_label) return `${c.server} · ${tr("through {host}", { host: c.host_label })}`;
  return c.server;
}

function matches(q: string, parts: (string | null | undefined)[]) {
  return !q || parts.join(" ").toLowerCase().includes(q);
}

/** The All / Hosts / Web links / Clusters chips above the Items list. */
export function KindChips({ kind, onChange }: { kind: ItemKind; onChange: (k: ItemKind) => void }) {
  const chips: { k: ItemKind; label: string; icon: ReactElement }[] = [
    { k: "all", label: tr("All"), icon: <AppsRoundedIcon /> },
    { k: "hosts", label: tr("Hosts"), icon: <DnsRoundedIcon /> },
    { k: "web", label: tr("Web links"), icon: <LanguageRoundedIcon /> },
    { k: "clusters", label: tr("Clusters"), icon: <HubRoundedIcon /> },
    ...(LAB_ITEMS
      ? [{ k: "labdex" as ItemKind, label: tr("Lab"), icon: <InventoryRoundedIcon /> }]
      : []),
  ];
  return (
    <Stack direction="row" spacing={0.75} role="radiogroup" aria-label={tr("Show")}>
      {chips.map((c) => (
        <Chip
          key={c.k}
          size="small"
          role="radio"
          aria-checked={kind === c.k}
          icon={c.icon}
          label={c.label}
          color={kind === c.k ? "primary" : "default"}
          variant={kind === c.k ? "filled" : "outlined"}
          onClick={() => onChange(c.k)}
          sx={{ "& .MuiChip-icon": { fontSize: 16 } }}
        />
      ))}
    </Stack>
  );
}

/**
 * The vault's web links and clusters for the Items list, with the same placing rules as hosts:
 * browsing shows the open group's own items, a search or tag filter shows the whole `scope`
 * (null = the vault). Also counts them per group, for the group cards, and owns their dialogs.
 */
export function useOtherItems({
  vaultId,
  kind,
  groupId,
  filtering,
  scope,
  tagIds,
  query,
  readOnly,
  groups,
}: {
  vaultId: Uuid | null;
  kind: ItemKind;
  groupId: Uuid | null;
  filtering: boolean;
  scope: ReadonlySet<Uuid> | null;
  tagIds: ReadonlySet<Uuid>;
  query: string;
  readOnly: boolean;
  groups: GroupNode[] | undefined;
}): {
  items: OtherItem[];
  /** Web links and clusters in each group and the groups under it. */
  countIn: (g: Uuid) => number;
  loading: boolean;
  newWebLink: () => void;
  newCluster: () => void;
  newLabdex: () => void;
  importKubeconfig: () => void;
  dialogs: ReactNode;
} {
  const qc = useQueryClient();
  const webItems = useQuery({
    queryKey: [...webItemsKey, vaultId],
    queryFn: () => ipc.webItemsList(vaultId),
  });
  const clusters = useQuery({
    queryKey: [...clustersKey, vaultId],
    queryFn: () => ipc.clustersList(vaultId),
  });
  const labdex = useQuery({
    queryKey: [...labdexKey, vaultId],
    queryFn: () => ipc.labdexList(vaultId),
    enabled: LAB_ITEMS,
  });
  const [editLabdex, setEditLabdex] = useState<LabdexCard | null | undefined>(undefined);
  const [editLink, setEditLink] = useState<WebItemCard | null | undefined>(undefined);
  const [editCluster, setEditCluster] = useState<ClusterCard | null | undefined>(undefined);
  const [importing, setImporting] = useState(false);
  const [deleting, setDeleting] = useState<
    | { kind: "web"; item: WebItemCard }
    | { kind: "cluster"; item: ClusterCard }
    | { kind: "labdex"; item: LabdexCard }
    | null
  >(null);

  const q = query.trim().toLowerCase();
  const items = useMemo(() => {
    const placed = (g: Uuid | null, tags: Uuid[]) =>
      (filtering ? !scope || (g !== null && scope.has(g)) : g === groupId) &&
      [...tagIds].every((t) => tags.includes(t));
    const out: OtherItem[] = [];
    if (kind === "all" || kind === "web") {
      for (const w of webItems.data ?? []) {
        if (!placed(w.group_id, w.tag_ids)) continue;
        if (!matches(q, [w.label, w.url, w.notes, ...w.routes.map((r) => r.label)])) continue;
        out.push({
          id: w.id,
          kind: "web",
          label: w.label,
          subtitle: `${w.url} · ${w.routes.map((r) => r.label).join(tr(", then "))}`,
          icon: <LanguageRoundedIcon />,
          sortOrder: w.sort_order,
          onOpen: () => openWebItem(w),
          onEdit: readOnly ? undefined : () => setEditLink(w),
          onDelete: readOnly ? undefined : () => setDeleting({ kind: "web", item: w }),
        });
      }
    }
    if (kind === "all" || kind === "clusters") {
      for (const c of clusters.data ?? []) {
        if (!placed(c.group_id, c.tag_ids)) continue;
        if (!matches(q, [c.label, c.server, c.host_label, c.context, c.notes, ...c.namespaces]))
          continue;
        out.push({
          id: c.id,
          kind: "cluster",
          label: c.label,
          subtitle: [clusterWay(c), c.namespaces.join(", ")].filter(Boolean).join(" · "),
          icon: <HubRoundedIcon />,
          sortOrder: c.sort_order,
          onOpen: () => openCluster(c),
          onEdit: readOnly ? undefined : () => setEditCluster(c),
          onDelete: readOnly ? undefined : () => setDeleting({ kind: "cluster", item: c }),
        });
      }
    }
    if (LAB_ITEMS && (kind === "all" || kind === "labdex")) {
      // Labdex sources have no group or tags yet: they sit at the vault's top level.
      for (const l of labdex.data ?? []) {
        if (filtering ? !!scope || tagIds.size > 0 : groupId !== null) continue;
        if (!matches(q, [l.label, l.url, l.host_label, l.notes])) continue;
        out.push({
          id: l.id,
          kind: "labdex",
          label: l.label,
          subtitle: labdexWay(l),
          icon: <InventoryRoundedIcon />,
          sortOrder: 0,
          onOpen: () => openLabdex(l),
          onEdit: readOnly ? undefined : () => setEditLabdex(l),
          onDelete: readOnly ? undefined : () => setDeleting({ kind: "labdex", item: l }),
        });
      }
    }
    // Kinds mix: manual order, then name (one shared order with hosts comes in step 3).
    return out.sort((a, b) => a.sortOrder - b.sortOrder || a.label.localeCompare(b.label));
  }, [
    webItems.data,
    clusters.data,
    labdex.data,
    kind,
    filtering,
    scope,
    groupId,
    tagIds,
    q,
    readOnly,
  ]);

  const countIn = useMemo(() => {
    const parent = new Map((groups ?? []).map((g) => [g.id, g.parentId]));
    const counts = new Map<Uuid, number>();
    const add = (g: Uuid | null) => {
      // `seen` ends the walk on a parent cycle from a sync conflict.
      const seen = new Set<Uuid>();
      while (g && !seen.has(g)) {
        seen.add(g);
        counts.set(g, (counts.get(g) ?? 0) + 1);
        g = parent.get(g) ?? null;
      }
    };
    if (kind === "all" || kind === "web") for (const w of webItems.data ?? []) add(w.group_id);
    if (kind === "all" || kind === "clusters") for (const c of clusters.data ?? []) add(c.group_id);
    return (g: Uuid) => counts.get(g) ?? 0;
  }, [groups, webItems.data, clusters.data, kind]);

  const remove = async () => {
    if (!deleting) return;
    try {
      if (deleting.kind === "labdex") {
        await ipc.labdexDelete(deleting.item.id);
        await qc.invalidateQueries({ queryKey: labdexKey });
      } else if (deleting.kind === "web") {
        await ipc.webItemDelete(deleting.item.id);
        await qc.invalidateQueries({ queryKey: webItemsKey });
      } else {
        await ipc.clusterDelete(deleting.item.id);
        await qc.invalidateQueries({ queryKey: clustersKey });
      }
    } catch (e) {
      toast(String(e), "error");
    }
    setDeleting(null);
  };

  const dialogs = (
    <>
      {editLink !== undefined && (
        <WebItemEditDialog
          item={editLink}
          groupId={groupId}
          onClose={() => setEditLink(undefined)}
        />
      )}
      {editCluster !== undefined && (
        <ClusterEditDialog
          open
          cluster={editCluster}
          groupId={groupId}
          onClose={(saved) => {
            setEditCluster(undefined);
            if (saved && !editCluster) openCluster(saved);
          }}
        />
      )}
      {editLabdex !== undefined && (
        <LabdexEditDialog
          open
          source={editLabdex}
          onClose={(saved) => {
            setEditLabdex(undefined);
            if (saved && !editLabdex) openLabdex(saved);
          }}
        />
      )}
      {importing && <KubeconfigImportDialog open onClose={() => setImporting(false)} />}
      <ConfirmDialog
        open={!!deleting}
        title={
          deleting?.kind === "cluster"
            ? tr("Delete cluster?")
            : deleting?.kind === "labdex"
              ? tr("Delete Labdex source?")
              : tr("Delete web link?")
        }
        danger
        confirmLabel={tr("Delete")}
        onCancel={() => setDeleting(null)}
        onConfirm={() => void remove()}
      >
        {deleting?.kind === "cluster"
          ? tr("{name} is removed from the vault. Nothing changes in the cluster.", {
              name: deleting.item.label,
            })
          : deleting?.kind === "labdex"
            ? tr("{name} is removed from the vault. Nothing changes in Labdex.", {
                name: deleting.item.label,
              })
            : tr("{name} is removed from the vault.", { name: deleting?.item.label ?? "" })}
      </ConfirmDialog>
    </>
  );

  return {
    items,
    countIn,
    loading: webItems.isLoading || clusters.isLoading || (LAB_ITEMS && labdex.isLoading),
    newWebLink: () => setEditLink(null),
    newCluster: () => setEditCluster(null),
    newLabdex: () => setEditLabdex(null),
    importKubeconfig: () => setImporting(true),
    dialogs,
  };
}
