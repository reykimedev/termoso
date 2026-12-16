import { useMemo, useState } from "react";
import { Box, Button, IconButton, Stack, Tooltip } from "@mui/material";
import HubRoundedIcon from "@mui/icons-material/HubRounded";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import UploadFileRoundedIcon from "@mui/icons-material/UploadFileRounded";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import { useGroups } from "@/ipc/hooks";
import type { ClusterCard, Uuid } from "@/ipc/types";
import { CardGrid, EntityCard, IconTile, Loading, SectionTitle } from "@/components/ui";
import { EmptyState } from "@/components/EmptyState";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { toast } from "@/components/Snackbar";
import { openTerminal } from "@/terminal/store";
import { tr } from "@/i18n";
import { ClusterEditDialog, clustersKey } from "./ClusterEditDialog";
import { KubeconfigImportDialog } from "./KubeconfigImportDialog";

/** Open a cluster's dashboard in a tab. */
export function openCluster(c: Pick<ClusterCard, "id" | "vault_id" | "label">) {
  openTerminal({ kind: "cluster", cluster_id: c.id, vault_id: c.vault_id, label: c.label });
}

function how(c: ClusterCard): string {
  if (c.source === "kubectl")
    return tr("kubectl on {host}", { host: c.host_label ?? tr("(missing host)") });
  if (c.host_label) return `${c.server} · ${tr("through {host}", { host: c.host_label })}`;
  return c.server;
}

/** The Items page's clusters: the Clusters chip on its own, or a section of All. */
export function ClustersList({
  query,
  vaultId,
  embedded = false,
  level,
  scope = null,
  newRequest = 0,
  importRequest = 0,
  tagIds = [],
}: {
  query: string;
  vaultId: Uuid | null;
  /** A section of the All view: a title instead of its own buttons, nothing when empty. */
  embedded?: boolean;
  /** Only clusters directly in this group (null = top level); undefined = use `scope`. */
  level?: Uuid | null;
  /** Groups to show (a group and those below it); null = the whole vault. */
  scope?: Set<Uuid> | null;
  /** Bumped by the page's "New cluster" / "Import kubeconfig" to open those dialogs. */
  newRequest?: number;
  importRequest?: number;
  /** Every one of these tags must be on the cluster. */
  tagIds?: Uuid[];
}) {
  const qc = useQueryClient();
  const clusters = useQuery({
    queryKey: [...clustersKey, vaultId],
    queryFn: () => ipc.clustersList(vaultId),
  });
  const groups = useGroups(vaultId);
  const [editing, setEditing] = useState<ClusterCard | null | undefined>(undefined);
  const [importing, setImporting] = useState(false);
  const [deleting, setDeleting] = useState<ClusterCard | null>(null);

  // Requests from the page's New menu open the dialogs (state adjusted while rendering).
  const [seen, setSeen] = useState({ newRequest, importRequest });
  if (newRequest !== seen.newRequest || importRequest !== seen.importRequest) {
    if (newRequest !== seen.newRequest) setEditing(null);
    if (importRequest !== seen.importRequest) setImporting(true);
    setSeen({ newRequest, importRequest });
  }

  const q = query.trim().toLowerCase();
  const shown = useMemo(
    () =>
      (clusters.data ?? []).filter(
        (c) =>
          (level !== undefined
            ? c.group_id === level
            : !scope || (c.group_id !== null && scope.has(c.group_id))) &&
          tagIds.every((t) => c.tag_ids.includes(t)) &&
          (!q ||
            [c.label, c.server, c.host_label ?? "", c.context ?? "", ...c.namespaces]
              .join(" ")
              .toLowerCase()
              .includes(q)),
      ),
    [clusters.data, q, level, scope, tagIds],
  );
  const groupName = (id: Uuid | null) =>
    id ? (groups.data ?? []).find((g) => g.id === id)?.label : undefined;

  const remove = async () => {
    if (!deleting) return;
    try {
      await ipc.clusterDelete(deleting.id);
      await qc.invalidateQueries({ queryKey: clustersKey });
    } catch (e) {
      toast(String(e), "error");
    }
    setDeleting(null);
  };

  const dialogs = (
    <>
      {editing !== undefined && (
        <ClusterEditDialog
          open
          cluster={editing ?? null}
          onClose={(saved) => {
            setEditing(undefined);
            if (saved && !editing) openCluster(saved);
          }}
        />
      )}
      {importing && <KubeconfigImportDialog open onClose={() => setImporting(false)} />}
      <ConfirmDialog
        open={!!deleting}
        title={tr("Delete cluster?")}
        danger
        confirmLabel={tr("Delete")}
        onCancel={() => setDeleting(null)}
        onConfirm={() => void remove()}
      >
        {tr("{name} is removed from the vault. Nothing changes in the cluster.", {
          name: deleting?.label ?? "",
        })}
      </ConfirmDialog>
    </>
  );

  if (embedded && shown.length === 0) return dialogs;

  return (
    <Box sx={embedded ? { mt: 3 } : undefined}>
      {embedded ? (
        <SectionTitle>{tr("Clusters")}</SectionTitle>
      ) : (
        <Stack direction="row" spacing={1} sx={{ mb: 2 }}>
          <Button
            startIcon={<AddRoundedIcon />}
            variant="contained"
            onClick={() => setEditing(null)}
          >
            {tr("New cluster")}
          </Button>
          <Button startIcon={<UploadFileRoundedIcon />} onClick={() => setImporting(true)}>
            {tr("Import kubeconfig")}
          </Button>
        </Stack>
      )}
      {clusters.isLoading ? (
        <Loading />
      ) : shown.length === 0 ? (
        <EmptyState
          icon={<HubRoundedIcon />}
          title={q ? tr("No clusters match") : tr("No clusters yet")}
          description={
            q
              ? undefined
              : tr(
                  "Add a Kubernetes cluster to see its nodes, workloads, pods and warnings. Read it with kubectl on one of your SSH hosts, or from its API server.",
                )
          }
        />
      ) : (
        <CardGrid>
          {shown.map((c) => (
            <EntityCard
              key={c.id}
              tile={<IconTile tone="info">{<HubRoundedIcon />}</IconTile>}
              title={c.label}
              subtitle={how(c)}
              meta={[
                groupName(c.group_id),
                c.namespaces.length ? c.namespaces.join(", ") : undefined,
              ]
                .filter(Boolean)
                .join(" · ")}
              onClick={() => openCluster(c)}
              actions={
                <>
                  <Tooltip title={tr("Edit")}>
                    <IconButton
                      size="small"
                      onClick={(e) => {
                        e.stopPropagation();
                        setEditing(c);
                      }}
                    >
                      <EditOutlinedIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                  <Tooltip title={tr("Delete")}>
                    <IconButton
                      size="small"
                      onClick={(e) => {
                        e.stopPropagation();
                        setDeleting(c);
                      }}
                    >
                      <DeleteOutlineRoundedIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                </>
              }
            />
          ))}
        </CardGrid>
      )}
      {dialogs}
    </Box>
  );
}
