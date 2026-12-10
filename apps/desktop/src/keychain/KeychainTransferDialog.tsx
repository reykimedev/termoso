import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  ToggleButton,
  ToggleButtonGroup,
  Typography,
} from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useSnackbar } from "@/components/Snackbar";
import * as ipc from "@/ipc/commands";
import { useVaults } from "@/ipc/hooks";
import { errorMessage, type IdentityCard, type KeyCard, type Uuid } from "@/ipc/types";
import { vaultHint, vaultIcon } from "@/app/vault";
import { tr, trn } from "@/i18n";

/** What to move or copy; one key, one credential or a whole selection. */
export interface KeychainTransferRequest {
  keys: KeyCard[];
  identities: IdentityCard[];
  mode: "move" | "copy";
}

/**
 * "Move to vault…" / "Copy to vault…" for keys and credentials: one dialog for a single item
 * and for a selection, so personal keys reach a team vault (or any other vault) in one step.
 */
export function KeychainTransferDialog({
  request,
  vaultId,
  readOnly,
  onClose,
  onDone,
}: {
  request: KeychainTransferRequest | null;
  vaultId: Uuid;
  /** View-only source vault: copying only. */
  readOnly?: boolean;
  onClose: () => void;
  onDone?: () => void;
}) {
  return (
    <Dialog open={request !== null} onClose={onClose} maxWidth="xs" fullWidth>
      {request && (
        <Body
          request={request}
          vaultId={vaultId}
          readOnly={!!readOnly}
          onClose={onClose}
          onDone={onDone}
        />
      )}
    </Dialog>
  );
}

/** "“laptop”" for one item, else "2 keys and 3 credentials". */
export function keychainWhat(keys: number, identities: number, first?: string): string {
  if (keys + identities === 1 && first) return `“${first}”`;
  return [
    keys ? trn(keys, "{count} key", "{count} keys") : "",
    identities ? trn(identities, "{count} credential", "{count} credentials") : "",
  ]
    .filter(Boolean)
    .join(tr(" and "));
}

function Body({
  request,
  vaultId,
  readOnly,
  onClose,
  onDone,
}: {
  request: KeychainTransferRequest;
  vaultId: Uuid;
  readOnly: boolean;
  onClose: () => void;
  onDone?: () => void;
}) {
  const snackbar = useSnackbar();
  const qc = useQueryClient();
  const vaults = useVaults();
  // Items with limited access (a team rule) can be copied at most, never moved.
  const moveDenied = readOnly || [...request.keys, ...request.identities].some((c) => !!c.access);
  const [mode, setMode] = useState(moveDenied ? "copy" : request.mode);
  const [target, setTarget] = useState<Uuid | null>(null);
  const move = mode === "move";
  const others = (vaults.data ?? []).filter((v) => v.id !== vaultId);
  const targetVault = others.find((v) => v.id === target);
  const what = keychainWhat(
    request.keys.length,
    request.identities.length,
    request.keys[0]?.label ?? request.identities[0]?.label,
  );

  const transfer = useMutation({
    mutationFn: (vaultId: Uuid) =>
      ipc.keychainTransfer({
        keyIds: request.keys.map((k) => k.id),
        identityIds: request.identities.map((i) => i.id),
        vaultId,
        move,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["sshKeys"] });
      void qc.invalidateQueries({ queryKey: ["identities"] });
      void qc.invalidateQueries({ queryKey: ["hosts"] });
      snackbar.notify(
        move
          ? tr("Moved {what} to {name}", { what, name: targetVault?.name ?? "" })
          : tr("Copied {what} to {name}", { what, name: targetVault?.name ?? "" }),
      );
      onDone?.();
      onClose();
    },
  });

  return (
    <>
      <DialogTitle>
        {move ? tr("Move {what} to vault", { what }) : tr("Copy {what} to vault", { what })}
      </DialogTitle>
      <DialogContent sx={{ px: 1.5 }}>
        <Box sx={{ px: 1.5, pb: 1.5 }}>
          <ToggleButtonGroup
            exclusive
            size="small"
            value={mode}
            onChange={(_e, v: "move" | "copy" | null) => v && setMode(v)}
          >
            <ToggleButton value="move" disabled={moveDenied}>
              {tr("Move")}
            </ToggleButton>
            <ToggleButton value="copy">{tr("Copy")}</ToggleButton>
          </ToggleButtonGroup>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            {move
              ? tr(
                  "The originals are removed here. Hosts that used a moved credential keep working with their own copy.",
                )
              : tr("The originals stay here. Keys a credential uses are copied along once.")}
          </Typography>
        </Box>
        {others.length === 0 ? (
          <Typography variant="body2" color="text.secondary" sx={{ px: 1.5, py: 1 }}>
            {tr(
              "No other vaults on this device. Sign in and enable sync to get a personal vault, or join a team to share keys.",
            )}
          </Typography>
        ) : (
          <List dense disablePadding aria-label={tr("Target vault")}>
            {others.map((v) => (
              <ListItemButton
                key={v.id}
                selected={target === v.id}
                disabled={!v.unlocked || v.role === "viewer"}
                onClick={() => setTarget(v.id)}
                sx={{ borderRadius: 1.5 }}
              >
                <ListItemIcon sx={{ minWidth: 32 }}>{vaultIcon(v)}</ListItemIcon>
                <ListItemText primary={v.name} secondary={vaultHint(v)} />
              </ListItemButton>
            ))}
          </List>
        )}
        {transfer.error && (
          <Alert severity="error" sx={{ mx: 1.5, mt: 1.5 }}>
            {errorMessage(transfer.error)}
          </Alert>
        )}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button color="inherit" onClick={onClose} disabled={transfer.isPending}>
          {tr("Cancel")}
        </Button>
        <Button
          variant="contained"
          onClick={() => targetVault && transfer.mutate(targetVault.id)}
          disabled={!targetVault || transfer.isPending}
        >
          {transfer.isPending ? tr("Working…") : move ? tr("Move") : tr("Copy")}
        </Button>
      </DialogActions>
    </>
  );
}
