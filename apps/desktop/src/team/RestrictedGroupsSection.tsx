import { useState } from "react";
import { Alert, Box, Button, Chip, Stack, Typography } from "@mui/material";
import LockRoundedIcon from "@mui/icons-material/LockRounded";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { goToSettingsWith } from "@/app/navigation";
import { useVaults } from "@/ipc/hooks";
import { tr } from "@/i18n";
import * as ipc from "@/ipc/commands";
import { errorMessage, type LocalVault, type RestrictedGroup } from "@/ipc/types";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useSnackbar } from "@/components/Snackbar";
import { Section } from "./Section";
import {
  RestrictDialog,
  RestrictedMembersDialog,
  useMyFingerprint,
} from "./RestrictedGroupDialogs";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

export const restrictedGroupsKey = (vaultId: string) =>
  ["account", "restricted-groups", vaultId] as const;

export const useRestrictedGroups = (vaultId: string | null) =>
  useQuery({
    queryKey: restrictedGroupsKey(vaultId ?? ""),
    queryFn: () => ipc.restrictedGroups(vaultId ?? ""),
    enabled: vaultId !== null,
    staleTime: 30_000,
  });

/** Groups you manage that still owe a key rotation. */
export const owedRotations = (groups: RestrictedGroup[] | undefined) =>
  (groups ?? []).filter((g) => g.manager && g.rotation_owed);

export const groupLabel = (g: RestrictedGroup) => g.name ?? tr("Locked group");

/**
 * Restricted groups of a team vault: parts with their own key. After someone
 * leaves one, its managers rotate the key so a copy the person kept is useless
 * for anything changed later.
 */
export function RestrictedGroupsSection({ vault }: { vault: LocalVault }) {
  const groups = useRestrictedGroups(vault.id);
  const qc = useQueryClient();
  const snack = useSnackbar();
  const [confirm, setConfirm] = useState<RestrictedGroup | null>(null);
  const [takingOver, setTakingOver] = useState<RestrictedGroup | null>(null);
  const [restricting, setRestricting] = useState(false);
  const [open, setOpen] = useState<RestrictedGroup | null>(null);
  const fingerprint = useMyFingerprint();
  const rotate = useMutation({
    mutationFn: (g: RestrictedGroup) => ipc.restrictedGroupRotate(vault.id, g.id),
    onSuccess: (_, g) => {
      snack.notify(tr("Key of {name} rotated", { name: groupLabel(g) }));
      setConfirm(null);
    },
    onError: (e) => snack.error(errorMessage(e)),
    onSettled: () => qc.invalidateQueries({ queryKey: restrictedGroupsKey(vault.id) }),
  });
  const takeOver = useMutation({
    mutationFn: (g: RestrictedGroup) => ipc.restrictedGroupTakeOver(vault.id, g.id),
    onSuccess: (_, g) => {
      snack.notify(tr("You manage {name} now. Rotate its key next.", { name: groupLabel(g) }));
      setTakingOver(null);
    },
    onError: (e) => snack.error(errorMessage(e)),
    onSettled: () => qc.invalidateQueries({ queryKey: restrictedGroupsKey(vault.id) }),
  });

  const list = groups.data ?? [];
  // Labterm Web doesn't sync restricted groups yet (#232).
  const canRestrict = !IS_WEB && vault.role !== "viewer";
  if (list.length === 0 && !canRestrict) return null;
  const owed = owedRotations(list);

  return (
    <Section
      title={tr("Restricted groups")}
      description={tr(
        "Parts of this vault with their own key. Only the people in a group can read its hosts.",
      )}
      actions={
        canRestrict ? (
          <Button size="small" onClick={() => setRestricting(true)}>
            {tr("Restrict a group")}
          </Button>
        ) : undefined
      }
    >
      {owed.length > 0 && (
        <Alert severity="warning" sx={{ mb: 1.5 }}>
          {owed.length === 1 && owed[0]
            ? tr(
                "Someone left {name}. Rotate its key so they can't read what changes from now on.",
                { name: groupLabel(owed[0]) },
              )
            : tr(
                "Someone left {count} groups you manage. Rotate their keys so they can't read what changes from now on.",
                { count: owed.length },
              )}
        </Alert>
      )}
      {list.some((g) => g.can_take_over) && (
        <Alert severity="info" sx={{ mb: 1.5 }}>
          {tr(
            "A group you're in has no manager left in this vault. You can take it over to add people and rotate its key.",
          )}
        </Alert>
      )}
      <Stack spacing={1}>
        {list.map((g) => (
          <Box
            key={g.id}
            role={g.unlocked ? "button" : undefined}
            onClick={g.unlocked ? () => setOpen(g) : undefined}
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 1.25,
              cursor: g.unlocked ? "pointer" : "default",
            }}
          >
            <LockRoundedIcon fontSize="small" color="action" />
            <Box sx={{ flex: 1, minWidth: 0 }}>
              <Typography variant="body2" noWrap>
                {groupLabel(g)}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                {tr("{count} people · key version {version}", {
                  count: g.members,
                  version: g.key_version,
                })}
              </Typography>
              {g.taken_over_by && (
                <Typography variant="caption" color="warning.main" sx={{ display: "block" }}>
                  {tr("Taken over by {name} after its managers left", {
                    name: g.taken_over_by,
                  })}
                </Typography>
              )}
            </Box>
            {g.manager && <Chip size="small" label={tr("You manage")} />}
            {g.rotation_owed && !g.manager && (
              <Chip size="small" color="warning" label={tr("Rotation owed")} />
            )}
            {g.can_take_over && (
              <Button
                size="small"
                variant="outlined"
                disabled={takeOver.isPending}
                onClick={(e) => {
                  e.stopPropagation();
                  setTakingOver(g);
                }}
              >
                {tr("Take over")}
              </Button>
            )}
            {g.manager && g.rotation_owed && (
              <Button
                size="small"
                variant="contained"
                color="warning"
                disabled={!g.unlocked || rotate.isPending}
                onClick={(e) => {
                  e.stopPropagation();
                  setConfirm(g);
                }}
              >
                {tr("Rotate key")}
              </Button>
            )}
          </Box>
        ))}
      </Stack>
      {fingerprint.data && (
        <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 1.5 }}>
          {tr("Your fingerprint, for a manager adding you:")}{" "}
          <Box component="span" sx={{ fontFamily: "monospace" }}>
            {fingerprint.data}
          </Box>
        </Typography>
      )}
      {restricting && (
        <RestrictDialog
          vault={vault}
          onClose={() => setRestricting(false)}
          onDone={() => {
            setRestricting(false);
            void qc.invalidateQueries({ queryKey: restrictedGroupsKey(vault.id) });
          }}
        />
      )}
      {open && (
        <RestrictedMembersDialog
          vault={vault}
          group={list.find((g) => g.id === open.id) ?? open}
          label={groupLabel(open)}
          onClose={() => setOpen(null)}
        />
      )}
      <ConfirmDialog
        open={takingOver !== null}
        title={tr("Take over {name}?", { name: takingOver ? groupLabel(takingOver) : "" })}
        confirmLabel={tr("Take over")}
        busy={takeOver.isPending}
        onCancel={() => setTakingOver(null)}
        onConfirm={() => takingOver && takeOver.mutate(takingOver)}
      >
        {tr(
          "Every manager of this group has left the vault. You become its manager, and the managers who left are taken out of it. Everyone in the group sees that you took it over. Rotate its key afterwards.",
        )}
      </ConfirmDialog>
      <ConfirmDialog
        open={confirm !== null}
        title={tr("Rotate the key of {name}?", { name: confirm ? groupLabel(confirm) : "" })}
        confirmLabel={tr("Rotate key")}
        busy={rotate.isPending}
        onCancel={() => setConfirm(null)}
        onConfirm={() => confirm && rotate.mutate(confirm)}
      >
        {tr(
          "Everything in the group is re-encrypted with a new key and sealed to the people still in it. Whoever left keeps only what they could already read.",
        )}
      </ConfirmDialog>
    </Section>
  );
}

/**
 * Shown above the hosts while a restricted group you manage owes a key
 * rotation, so it doesn't wait until someone opens the vault's settings.
 */
export function RotationOwedBanner() {
  const vaults = useVaults();
  const team = (vaults.data ?? []).filter((v) => v.kind === "team" && v.unlocked);
  const lists = useQueries({
    queries: team.map((v) => ({
      queryKey: restrictedGroupsKey(v.id),
      queryFn: () => ipc.restrictedGroups(v.id),
      staleTime: 30_000,
    })),
  });
  const [hidden, setHidden] = useState(false);
  const hit = team
    .map((vault, i) => ({ vault, owed: owedRotations(lists[i]?.data) }))
    .find((x) => x.owed.length > 0);
  if (hidden || !hit) return null;
  const { vault, owed } = hit;
  return (
    <Alert
      severity="warning"
      variant="outlined"
      onClose={() => setHidden(true)}
      sx={{ borderRadius: 0, borderLeft: 0, borderRight: 0, borderTop: 0, py: 0 }}
      action={
        <Button size="small" onClick={() => goToSettingsWith({ kind: "vault", id: vault.id })}>
          {tr("Review")}
        </Button>
      }
    >
      {owed.length === 1 && owed[0]
        ? tr("Someone left {name} in {vault}. Rotate its key.", {
            name: groupLabel(owed[0]),
            vault: vault.name,
          })
        : tr("Someone left {count} restricted groups in {vault}. Rotate their keys.", {
            count: owed.length,
            vault: vault.name,
          })}
    </Alert>
  );
}

/**
 * Inside a remove or leave dialog: restricted groups whose only remaining
 * manager is the person leaving. Nobody could add people to them or rotate
 * their keys afterwards, so this asks for another manager first.
 */
export function OrphanedGroupsWarning({
  vaultIds,
  userId,
  me,
  open,
}: {
  vaultIds: string[];
  userId: string;
  me: boolean;
  open: boolean;
}) {
  const lists = useQueries({
    queries: vaultIds.map((id) => ({
      queryKey: ["account", "restricted-groups-orphaned", id, userId] as const,
      queryFn: () => ipc.restrictedGroupsOrphanedBy(id, userId),
      enabled: open && !IS_WEB,
      staleTime: 0,
    })),
  });
  const groups = lists.flatMap((l) => l.data ?? []);
  const first = groups[0];
  if (!open || !first) return null;
  const one = groups.length === 1;
  let text: string;
  if (me) {
    text = one
      ? tr(
          "You're the only manager of {name}. Make someone else a manager first, or nobody can add people to it or rotate its key.",
          { name: groupLabel(first) },
        )
      : tr(
          "You're the only manager of {count} restricted groups. Make someone else a manager of each first, or nobody can add people to them or rotate their keys.",
          { count: groups.length },
        );
  } else {
    text = one
      ? tr(
          "{name} has no other manager. Make someone else a manager first, or nobody can add people to it or rotate its key.",
          { name: groupLabel(first) },
        )
      : tr(
          "{count} restricted groups have no other manager. Make someone else a manager of each first, or nobody can add people to them or rotate their keys.",
          { count: groups.length },
        );
  }
  return (
    <Alert severity="warning" sx={{ mt: 1.5 }}>
      {text}
    </Alert>
  );
}
