import { useMemo, useState } from "react";
import {
  Box,
  Button,
  IconButton,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  ListSubheader,
  Stack,
  Tooltip,
} from "@mui/material";
import LanguageRoundedIcon from "@mui/icons-material/LanguageRounded";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import { useGroups } from "@/ipc/hooks";
import type { Uuid, WebItemCard } from "@/ipc/types";
import { EmptyState } from "@/components/EmptyState";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Loading } from "@/components/ui";
import { toast } from "@/components/Snackbar";
import { tr } from "@/i18n";
import { openWebItem } from "./open";
import { WebItemEditDialog, webItemsKey } from "./WebItemEditDialog";

/** How a link is reached: its routes in order. */
function ways(w: WebItemCard): string {
  return w.routes.map((r) => r.label).join(tr(", then "));
}

/**
 * The Hosts page's Web links view: the vault's web link items under the open
 * group (`groups`, null = all), tag- and text-filtered, grouped by group. A
 * click opens the link in a tab.
 */
export function WebLinksList({
  vaultId,
  groups: scope,
  groupId,
  tagIds,
  query,
  readOnly,
}: {
  vaultId: Uuid | null;
  /** Groups to show; null = the whole vault. */
  groups: Set<Uuid> | null;
  /** The open group, for new links. */
  groupId: Uuid | null;
  tagIds: Uuid[];
  query: string;
  readOnly: boolean;
}) {
  const qc = useQueryClient();
  const items = useQuery({
    queryKey: [...webItemsKey, vaultId],
    queryFn: () => ipc.webItemsList(vaultId),
  });
  const groupList = useGroups(vaultId);
  const [editing, setEditing] = useState<WebItemCard | null | undefined>(undefined);
  const [deleting, setDeleting] = useState<WebItemCard | null>(null);
  const q = query.trim().toLowerCase();

  const sections = useMemo(() => {
    const label = new Map((groupList.data ?? []).map((g) => [g.id, g.label]));
    const shown = (items.data ?? []).filter(
      (w) =>
        (!scope || (w.group_id !== null && scope.has(w.group_id))) &&
        tagIds.every((t) => w.tag_ids.includes(t)) &&
        (!q ||
          [w.label, w.url, w.notes, ...w.routes.map((r) => r.label)]
            .join(" ")
            .toLowerCase()
            .includes(q)),
    );
    const byGroup = new Map<string, WebItemCard[]>();
    for (const w of shown) {
      const key = w.group_id ? (label.get(w.group_id) ?? "") : "";
      byGroup.set(key, [...(byGroup.get(key) ?? []), w]);
    }
    return [...byGroup.entries()].sort(([a], [b]) =>
      a === "" ? -1 : b === "" ? 1 : a.localeCompare(b),
    );
  }, [items.data, groupList.data, scope, tagIds, q]);

  const remove = async () => {
    if (!deleting) return;
    try {
      await ipc.webItemDelete(deleting.id);
      await qc.invalidateQueries({ queryKey: webItemsKey });
    } catch (e) {
      toast(String(e), "error");
    }
    setDeleting(null);
  };

  return (
    <Box>
      {!readOnly && (
        <Stack direction="row" spacing={1} sx={{ mb: 2 }}>
          <Button
            startIcon={<AddRoundedIcon />}
            variant="contained"
            onClick={() => setEditing(null)}
          >
            {tr("New web link")}
          </Button>
        </Stack>
      )}
      {items.isLoading ? (
        <Loading />
      ) : sections.length === 0 ? (
        <EmptyState
          icon={<LanguageRoundedIcon />}
          title={q ? tr("No web links match") : tr("No web links here yet")}
          description={
            q
              ? undefined
              : tr(
                  "Add the web UIs you use: an address and how to reach it, directly, over a VPN network or through one of your SSH hosts.",
                )
          }
        />
      ) : (
        sections.map(([group, rows]) => (
          <List
            key={group}
            dense
            subheader={
              <ListSubheader disableSticky sx={{ bgcolor: "transparent", px: 0 }}>
                {group || tr("No group")}
              </ListSubheader>
            }
          >
            {rows.map((w) => (
              <ListItemButton key={w.id} onClick={() => openWebItem(w)} sx={{ borderRadius: 1 }}>
                <ListItemIcon sx={{ minWidth: 44 }}>
                  <LanguageRoundedIcon />
                </ListItemIcon>
                <ListItemText
                  primary={w.label}
                  secondary={`${w.url} · ${ways(w)}`}
                  slotProps={{ secondary: { noWrap: true } }}
                />
                {!readOnly && (
                  <>
                    <Tooltip title={tr("Edit")}>
                      <IconButton
                        size="small"
                        onClick={(e) => {
                          e.stopPropagation();
                          setEditing(w);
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
                          setDeleting(w);
                        }}
                      >
                        <DeleteOutlineRoundedIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                  </>
                )}
              </ListItemButton>
            ))}
          </List>
        ))
      )}
      {editing !== undefined && (
        <WebItemEditDialog item={editing} groupId={groupId} onClose={() => setEditing(undefined)} />
      )}
      <ConfirmDialog
        open={!!deleting}
        title={tr("Delete web link?")}
        danger
        confirmLabel={tr("Delete")}
        onCancel={() => setDeleting(null)}
        onConfirm={() => void remove()}
      >
        {tr("{name} is removed from the vault.", { name: deleting?.label ?? "" })}
      </ConfirmDialog>
    </Box>
  );
}
