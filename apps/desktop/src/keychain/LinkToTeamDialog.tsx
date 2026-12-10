import { useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  ListSubheader,
  MenuItem,
  TextField,
  Typography,
} from "@mui/material";
import { useSnackbar } from "@/components/Snackbar";
import { AdminChip } from "@/components/AdminChip";
import * as ipc from "@/ipc/commands";
import { keys, useIdentities, useOverlays, useVaults } from "@/ipc/hooks";
import { errorMessage, type IdentityCard, type KeyCard, type Uuid } from "@/ipc/types";
import { tr, trn } from "@/i18n";

/** What the member picked in their own vault: a credential, or a key to wrap into one. */
type Pick = { kind: "identity"; card: IdentityCard } | { kind: "key"; card: KeyCard };

const pickId = (p: Pick) => (p.kind === "identity" ? `i:${p.card.id}` : `k:${p.card.id}`);

/** Only credentials that log in with a key can fill a team login (links are keys only). */
const keyBased = (i: IdentityCard) => i.sshKeyId !== null || i.hasCertificate || i.sshId;

/**
 * "Link to team credential…" for keys and credentials selected in your own
 * vault: one row per member credential of your team vaults, each filled with
 * one of the selection. Bare keys become credentials of your vault on save.
 */
export function LinkToTeamDialog({
  open,
  ownVaultId,
  keys: selKeys,
  identities: selIds,
  onClose,
  onDone,
}: {
  open: boolean;
  ownVaultId: Uuid;
  keys: KeyCard[];
  identities: IdentityCard[];
  onClose: () => void;
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const vaults = useVaults();
  const all = useIdentities(null);
  const overlays = useOverlays();
  const [choice, setChoice] = useState<Record<Uuid, string>>({});
  const [busy, setBusy] = useState(false);

  const picks: Pick[] = useMemo(
    () => [
      ...selIds.filter(keyBased).map((card) => ({ kind: "identity" as const, card })),
      ...selKeys.filter((k) => !k.opkssh).map((card) => ({ kind: "key" as const, card })),
    ],
    [selIds, selKeys],
  );
  const skipped = selIds.length + selKeys.length - picks.length;
  const teams = (vaults.data ?? []).filter((v) => v.kind === "team" && v.unlocked);
  const members = (all.data ?? []).filter(
    (i) => i.perMember && teams.some((t) => t.id === i.vaultId),
  );
  const linkOf = (memberId: Uuid) =>
    (overlays.data ?? []).find((o) => o.scope === "credential" && o.targetId === memberId);
  // An admin login takes only an admin credential; a bare key becomes a normal one.
  const fits = (m: IdentityCard, p: Pick) =>
    p.kind === "identity" ? p.card.isAdmin === m.isAdmin : !m.isAdmin;
  /** With one fitting pick, logins you haven't linked yet start filled with it. */
  const initial = (m: IdentityCard): string => {
    const fitting = picks.filter((p) => fits(m, p));
    return !linkOf(m.id) && fitting.length === 1 && fitting[0] ? pickId(fitting[0]) : "";
  };
  const valueOf = (m: IdentityCard) => choice[m.id] ?? initial(m);
  const changes = members.filter((m) => valueOf(m) !== "");

  const save = async () => {
    setBusy(true);
    let done = 0;
    try {
      const wrapped = new Map<string, Uuid>();
      for (const m of changes) {
        const p = picks.find((x) => pickId(x) === valueOf(m));
        if (!p) continue;
        let identityId: Uuid;
        if (p.kind === "identity") {
          identityId = p.card.id;
        } else {
          // Empty username: the team login's name rule applies.
          const made =
            wrapped.get(p.card.id) ??
            (
              await ipc.identitySave({
                id: null,
                vaultId: ownVaultId,
                label: p.card.label,
                username: "",
                password: null,
                totpSecret: null,
                sshKeyId: p.card.id,
                sshCertificateId: null,
                sshId: false,
                sshIdKeyType: null,
              })
            ).id;
          wrapped.set(p.card.id, made);
          identityId = made;
        }
        const current = linkOf(m.id);
        await ipc.overlaySave({
          id: current?.id ?? null,
          vaultId: current?.vaultId ?? ownVaultId,
          targetVaultId: m.vaultId,
          scope: "credential",
          targetId: m.id,
          identityId,
          adminIdentityId: null,
          oidcKeyId: null,
          agentForwarding: current?.agentForwarding ?? false,
          forwardX11: current?.forwardX11 ?? false,
        });
        done++;
      }
      snackbar.notify(trn(done, "Linked 1 team login", "Linked {count} team logins"));
      onDone();
      onClose();
    } catch (e) {
      snackbar.error(errorMessage(e));
    } finally {
      void qc.invalidateQueries({ queryKey: keys.overlays });
      void qc.invalidateQueries({ queryKey: ["identities"] });
      void qc.invalidateQueries({ queryKey: ["hosts"] });
      setBusy(false);
    }
  };

  const label = (p: Pick) =>
    p.kind === "identity"
      ? p.card.username
        ? `${p.card.label} (${p.card.username})`
        : p.card.label
      : `${p.card.label} · ${tr("key")}`;

  return (
    <Dialog open={open} onClose={busy ? undefined : onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{tr("Link to team credential")}</DialogTitle>
      <DialogContent sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
        <Typography variant="body2" color="text.secondary">
          {tr(
            "Pick which of your keys fills each team login. The team never sees which one you linked.",
          )}
        </Typography>
        {skipped > 0 && (
          <Alert severity="info">
            {trn(
              skipped,
              "1 selected item logs in without a key and can't be linked.",
              "{count} selected items log in without a key and can't be linked.",
            )}
          </Alert>
        )}
        {members.length === 0 ? (
          <Typography variant="body2">
            {tr(
              "None of your team vaults has a member credential yet. A vault manager makes one in the team vault's Keychain with “Member credential”.",
            )}
          </Typography>
        ) : (
          teams
            .filter((t) => members.some((m) => m.vaultId === t.id))
            .map((t) => (
              <Box key={t.id} sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}>
                <Typography variant="subtitle2">{t.name}</Typography>
                {members
                  .filter((m) => m.vaultId === t.id)
                  .map((m) => {
                    const fitting = picks.filter((p) => fits(m, p));
                    const current = linkOf(m.id);
                    return (
                      <Box key={m.id} sx={{ display: "flex", alignItems: "center", gap: 1.5 }}>
                        <Box sx={{ flex: 1, minWidth: 0 }}>
                          <Box sx={{ display: "flex", alignItems: "center", gap: 1, minWidth: 0 }}>
                            <Typography variant="body2" noWrap>
                              {m.label}
                            </Typography>
                            {m.isAdmin && <AdminChip />}
                          </Box>
                          <Typography variant="caption" color="text.secondary" noWrap>
                            {current
                              ? tr("Linked to {label}", {
                                  label: current.identityLabel ?? tr("a credential"),
                                })
                              : tr("Not linked")}
                          </Typography>
                        </Box>
                        <TextField
                          select
                          size="small"
                          value={valueOf(m)}
                          disabled={fitting.length === 0}
                          onChange={(e) => setChoice((c) => ({ ...c, [m.id]: e.target.value }))}
                          sx={{ width: 240 }}
                          slotProps={{
                            select: { displayEmpty: true },
                            htmlInput: { "aria-label": m.label },
                          }}
                        >
                          <MenuItem value="">
                            <em>{current ? tr("Keep as is") : tr("Leave unlinked")}</em>
                          </MenuItem>
                          {fitting.length > 0 && <ListSubheader>{tr("Selected")}</ListSubheader>}
                          {fitting.map((p) => (
                            <MenuItem key={pickId(p)} value={pickId(p)}>
                              {label(p)}
                            </MenuItem>
                          ))}
                        </TextField>
                      </Box>
                    );
                  })}
              </Box>
            ))
        )}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button color="inherit" disabled={busy} onClick={onClose}>
          {tr("Cancel")}
        </Button>
        <Button variant="contained" disabled={busy || changes.length === 0} onClick={save}>
          {changes.length > 1 ? tr("Link {n} logins", { n: changes.length }) : tr("Link")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
