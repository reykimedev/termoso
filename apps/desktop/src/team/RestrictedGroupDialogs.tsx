import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  MenuItem,
  Select,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { tr, trn } from "@/i18n";
import * as ipc from "@/ipc/commands";
import { useGroups } from "@/ipc/hooks";
import {
  errorMessage,
  type LocalVault,
  type RestrictedGroup,
  type RestrictedGroupMember,
  type RestrictedMode,
  type Uuid,
} from "@/ipc/types";
import { useSnackbar } from "@/components/Snackbar";
import { blockerText, Dependencies } from "@/hosts/VaultTransferDialog";

const membersKey = (vaultId: Uuid, id: Uuid) =>
  ["account", "restricted-group-members", vaultId, id] as const;

/** Your own fingerprint, for teammates to compare before they add you. */
export function useMyFingerprint() {
  return useQuery({
    queryKey: ["account", "signing-fingerprint"],
    queryFn: ipc.mySigningFingerprint,
    staleTime: Infinity,
  });
}

/**
 * "Restrict a group": pick a group of the vault, preview what moves in and
 * what is copied in, then make it a restricted group with you as manager.
 */
export function RestrictDialog({
  vault,
  onClose,
  onDone,
}: {
  vault: LocalVault;
  onClose: () => void;
  onDone: () => void;
}) {
  const snack = useSnackbar();
  const groups = useGroups(vault.id);
  const [groupId, setGroupId] = useState<Uuid>("");
  const plan = useQuery({
    queryKey: ["restrict-plan", groupId],
    queryFn: () => ipc.restrictGroupPlan(groupId),
    enabled: groupId !== "",
  });
  const run = useMutation({
    mutationFn: () => ipc.restrictGroup(groupId),
    onSuccess: () => {
      snack.notify(tr("Group restricted"));
      onDone();
    },
    onError: (e) => snack.error(errorMessage(e)),
  });
  const p = plan.data;
  const blocked = p?.blocked ?? [];
  return (
    <Dialog open onClose={run.isPending ? undefined : onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{tr("Restrict a group")}</DialogTitle>
      <DialogContent>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          {tr(
            "The group and everything in it get their own key. Only the people you add can read its hosts.",
          )}
        </Typography>
        <Select
          size="small"
          fullWidth
          displayEmpty
          value={groupId}
          onChange={(e) => setGroupId(e.target.value)}
          sx={{ mb: 2 }}
        >
          <MenuItem value="" disabled>
            {tr("Choose a group")}
          </MenuItem>
          {(groups.data ?? []).map((g) => (
            <MenuItem key={g.id} value={g.id}>
              {g.label}
            </MenuItem>
          ))}
        </Select>
        {plan.isLoading && <CircularProgress size={20} />}
        {plan.error && <Alert severity="error">{errorMessage(plan.error)}</Alert>}
        {blocked.map((b, i) => (
          <Alert key={i} severity="error" sx={{ mb: 1 }}>
            {b.label ? `“${b.label}”: ` : ""}
            {blockerText(b.reason)}
          </Alert>
        ))}
        {p && blocked.length === 0 && (
          <Stack spacing={1.5}>
            <Typography variant="body2">
              {[
                p.groups ? trn(p.groups, "{count} group", "{count} groups") : "",
                p.hosts ? trn(p.hosts, "{count} host", "{count} hosts") : "",
              ]
                .filter(Boolean)
                .join(tr(" and "))}
            </Typography>
            <Alert severity="warning">
              {tr(
                "Everyone else in the vault loses these hosts, but their apps have synced them already. If that matters, change the passwords and keys on the hosts afterwards.",
              )}
            </Alert>
            <Typography variant="caption" color="text.secondary">
              {tr(
                "The group moves to the top level of the vault and starts with only you in it. Add people next. What its hosts use from the rest of the vault is copied in, so a VPN network or key may appear twice.",
              )}
            </Typography>
            {p.dependencies.length > 0 && <Dependencies deps={p.dependencies} />}
          </Stack>
        )}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button color="inherit" onClick={onClose} disabled={run.isPending}>
          {tr("Cancel")}
        </Button>
        <Button
          variant="contained"
          onClick={() => run.mutate()}
          disabled={run.isPending || !p || blocked.length > 0}
        >
          {run.isPending ? tr("Working…") : tr("Restrict")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

const memberName = (m: RestrictedGroupMember) =>
  m.display_name ?? m.email ?? tr("Someone who left the vault");

/**
 * Who is in a restricted group. Managers add people after comparing their
 * fingerprint with them (in person, a call, a chat you trust), remove them,
 * and change what they may do.
 */
export function RestrictedMembersDialog({
  vault,
  group,
  label,
  onClose,
}: {
  vault: LocalVault;
  group: RestrictedGroup;
  label: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const snack = useSnackbar();
  const members = useQuery({
    queryKey: membersKey(vault.id, group.id),
    queryFn: () => ipc.restrictedGroupMembers(vault.id, group.id),
  });
  const [adding, setAdding] = useState<RestrictedGroupMember | null>(null);
  const op = useMutation({
    mutationFn: (f: () => Promise<unknown>) => f(),
    onError: (e) => snack.error(errorMessage(e)),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: membersKey(vault.id, group.id) });
      void qc.invalidateQueries({ queryKey: ["account", "restricted-groups", vault.id] });
    },
  });
  const list = members.data ?? [];
  const inside = list.filter((m) => m.mode !== null);
  const outside = list.filter((m) => m.mode === null);
  const manage = group.manager;
  const lastManager = inside.filter((m) => m.manager).length <= 1;

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{label}</DialogTitle>
      <DialogContent>
        {members.isLoading && <CircularProgress size={20} />}
        {members.error && <Alert severity="error">{errorMessage(members.error)}</Alert>}
        <Typography variant="overline" color="text.secondary">
          {tr("In this group")}
        </Typography>
        <Stack spacing={1} sx={{ mb: 2 }}>
          {inside.map((m) => (
            <Box key={m.user_id} sx={{ display: "flex", alignItems: "center", gap: 1 }}>
              <Box sx={{ flex: 1, minWidth: 0 }}>
                <Typography variant="body2" noWrap>
                  {memberName(m)}
                </Typography>
                <Typography
                  variant="caption"
                  color="text.secondary"
                  sx={{ fontFamily: "monospace" }}
                >
                  {m.fingerprint ?? ""}
                </Typography>
              </Box>
              {m.left_vault && <Chip size="small" color="warning" label={tr("Left the vault")} />}
              {m.key_changed && <Chip size="small" color="error" label={tr("Key changed")} />}
              {manage ? (
                <>
                  <Select
                    size="small"
                    value={m.mode ?? "read"}
                    disabled={op.isPending || m.manager}
                    onChange={(e) =>
                      op.mutate(() =>
                        ipc.restrictedGroupSetMode(vault.id, group.id, m.user_id, e.target.value),
                      )
                    }
                  >
                    <MenuItem value="read">{tr("Can view")}</MenuItem>
                    <MenuItem value="edit">{tr("Can edit")}</MenuItem>
                  </Select>
                  <FormControlLabel
                    control={
                      <Checkbox
                        size="small"
                        checked={m.manager}
                        disabled={op.isPending || (m.manager && lastManager)}
                        onChange={(e) =>
                          op.mutate(() =>
                            ipc.restrictedGroupSetManager(
                              vault.id,
                              group.id,
                              m.user_id,
                              e.target.checked,
                            ),
                          )
                        }
                      />
                    }
                    label={tr("Manager")}
                  />
                  <Button
                    size="small"
                    color="error"
                    disabled={op.isPending || (m.manager && lastManager)}
                    onClick={() =>
                      op.mutate(() =>
                        ipc.restrictedGroupRemoveMember(vault.id, group.id, m.user_id),
                      )
                    }
                  >
                    {tr("Remove")}
                  </Button>
                </>
              ) : (
                <Chip
                  size="small"
                  label={
                    m.manager ? tr("Manager") : m.mode === "edit" ? tr("Can edit") : tr("Can view")
                  }
                />
              )}
            </Box>
          ))}
        </Stack>
        {manage && outside.length > 0 && (
          <>
            <Typography variant="overline" color="text.secondary">
              {tr("Others in the vault")}
            </Typography>
            <Stack spacing={1}>
              {outside.map((m) => (
                <Box key={m.user_id} sx={{ display: "flex", alignItems: "center", gap: 1 }}>
                  <Typography variant="body2" sx={{ flex: 1, minWidth: 0 }} noWrap>
                    {memberName(m)}
                  </Typography>
                  <Button
                    size="small"
                    disabled={op.isPending || !m.fingerprint}
                    onClick={() => setAdding(m)}
                  >
                    {m.fingerprint ? tr("Add") : tr("No key yet")}
                  </Button>
                </Box>
              ))}
            </Stack>
          </>
        )}
        {manage && group.rotation_owed && (
          <Alert severity="warning" sx={{ mt: 2 }}>
            {tr(
              "Someone's access ended. Rotate the group's key in the list once you're done here.",
            )}
          </Alert>
        )}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose}>{tr("Close")}</Button>
      </DialogActions>
      {adding && (
        <AddMemberDialog
          member={adding}
          busy={op.isPending}
          onCancel={() => setAdding(null)}
          onAdd={(mode, fingerprint) =>
            op.mutate(() =>
              ipc
                .restrictedGroupAddMember(vault.id, group.id, adding.user_id, mode, fingerprint)
                .then(() => setAdding(null)),
            )
          }
        />
      )}
    </Dialog>
  );
}

/** Compare the fingerprint with the person, then add them. */
function AddMemberDialog({
  member,
  busy,
  onCancel,
  onAdd,
}: {
  member: RestrictedGroupMember;
  busy: boolean;
  onCancel: () => void;
  onAdd: (mode: RestrictedMode, fingerprint: string) => void;
}) {
  const [typed, setTyped] = useState("");
  const [mode, setMode] = useState<RestrictedMode>("read");
  const norm = (s: string) => s.replace(/[\s:-]/g, "").toUpperCase();
  const matches = member.fingerprint !== null && norm(typed) === norm(member.fingerprint);
  return (
    <Dialog open onClose={onCancel} maxWidth="xs" fullWidth>
      <DialogTitle>{tr("Add {name}", { name: memberName(member) })}</DialogTitle>
      <DialogContent>
        <Typography variant="body2" sx={{ mb: 1.5 }}>
          {tr(
            "Ask them for the fingerprint their app shows under Restricted groups in this vault's settings, over a channel you trust, and type it here. It must match:",
          )}
        </Typography>
        <Typography sx={{ fontFamily: "monospace", mb: 1.5 }}>{member.fingerprint}</Typography>
        <TextField
          size="small"
          fullWidth
          autoFocus
          label={tr("Fingerprint they read to you")}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          error={typed !== "" && !matches}
          helperText={typed !== "" && !matches ? tr("Doesn't match. Don't add them.") : " "}
        />
        <Select size="small" fullWidth value={mode} onChange={(e) => setMode(e.target.value)}>
          <MenuItem value="read">{tr("Can view")}</MenuItem>
          <MenuItem value="edit">{tr("Can edit")}</MenuItem>
        </Select>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button color="inherit" onClick={onCancel} disabled={busy}>
          {tr("Cancel")}
        </Button>
        <Button
          variant="contained"
          disabled={busy || !matches}
          onClick={() => onAdd(mode, member.fingerprint ?? "")}
        >
          {tr("Add")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
