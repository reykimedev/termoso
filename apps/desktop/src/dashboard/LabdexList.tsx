import { useMemo, useState } from "react";
import { Box, Button, IconButton, Stack, Tooltip } from "@mui/material";
import InventoryRoundedIcon from "@mui/icons-material/InventoryRounded";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import type { LabdexCard, Uuid } from "@/ipc/types";
import { CardGrid, EntityCard, IconTile, Loading } from "@/components/ui";
import { EmptyState } from "@/components/EmptyState";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { toast } from "@/components/Snackbar";
import { openTerminal } from "@/terminal/store";
import { tr } from "@/i18n";
import { LabdexEditDialog, labdexKey } from "./LabdexEditDialog";

/** Open a Labdex source in a Lab tab. */
export function openLabdex(c: Pick<LabdexCard, "id" | "vault_id" | "label">) {
  openTerminal({ kind: "labdex", source_id: c.id, vault_id: c.vault_id, label: c.label });
}

function how(c: LabdexCard): string {
  if (c.host_label) return `${c.url} · ${tr("through {host}", { host: c.host_label })}`;
  return c.url;
}

/** The Hosts page's Lab view: saved Labdex sources. */
export function LabdexList({ query, vaultId }: { query: string; vaultId: Uuid | null }) {
  const qc = useQueryClient();
  const sources = useQuery({
    queryKey: [...labdexKey, vaultId],
    queryFn: () => ipc.labdexList(vaultId),
  });
  const [editing, setEditing] = useState<LabdexCard | null | undefined>(undefined);
  const [deleting, setDeleting] = useState<LabdexCard | null>(null);

  const q = query.trim().toLowerCase();
  const shown = useMemo(
    () =>
      (sources.data ?? []).filter(
        (c) =>
          !q || [c.label, c.url, c.host_label ?? "", c.notes].join(" ").toLowerCase().includes(q),
      ),
    [sources.data, q],
  );

  const remove = async () => {
    if (!deleting) return;
    try {
      await ipc.labdexDelete(deleting.id);
      await qc.invalidateQueries({ queryKey: labdexKey });
    } catch (e) {
      toast(String(e), "error");
    }
    setDeleting(null);
  };

  return (
    <Box>
      <Stack direction="row" spacing={1} sx={{ mb: 2 }}>
        <Button startIcon={<AddRoundedIcon />} variant="contained" onClick={() => setEditing(null)}>
          {tr("New Labdex source")}
        </Button>
      </Stack>
      {sources.isLoading ? (
        <Loading />
      ) : shown.length === 0 ? (
        <EmptyState
          icon={<InventoryRoundedIcon />}
          title={q ? tr("No Labdex sources match") : tr("No Labdex sources yet")}
          description={
            q
              ? undefined
              : tr(
                  "Connect your Labdex inventory to see every host, whether it is up, and what has drifted, in one tab. Labterm only reads Labdex.",
                )
          }
        />
      ) : (
        <CardGrid>
          {shown.map((c) => (
            <EntityCard
              key={c.id}
              tile={<IconTile tone="info">{<InventoryRoundedIcon />}</IconTile>}
              title={c.label}
              subtitle={how(c)}
              meta={c.has_token ? undefined : tr("No token yet")}
              onClick={() => openLabdex(c)}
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
      {editing !== undefined && (
        <LabdexEditDialog
          open
          source={editing ?? null}
          onClose={(saved) => {
            setEditing(undefined);
            if (saved && !editing) openLabdex(saved);
          }}
        />
      )}
      <ConfirmDialog
        open={!!deleting}
        title={tr("Delete Labdex source?")}
        danger
        confirmLabel={tr("Delete")}
        onCancel={() => setDeleting(null)}
        onConfirm={() => void remove()}
      >
        {tr("{name} is removed from the vault. Nothing changes in Labdex.", {
          name: deleting?.label ?? "",
        })}
      </ConfirmDialog>
    </Box>
  );
}
