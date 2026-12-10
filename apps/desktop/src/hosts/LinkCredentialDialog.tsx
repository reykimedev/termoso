import { useQuery } from "@tanstack/react-query";
import {
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Typography,
} from "@mui/material";
import * as ipc from "@/ipc/commands";
import { keys } from "@/ipc/hooks";
import type { Uuid } from "@/ipc/types";
import { tr } from "@/i18n";
import { MyCredentialsSection } from "./MyCredentialsSection";

/**
 * Shown when a connect stops at a team member credential the member hasn't
 * linked yet: pick one of your own credentials for it, then connect again.
 */
export function LinkCredentialDialog({
  hostId,
  admin,
  open,
  onClose,
  onConnect,
}: {
  hostId: Uuid;
  admin: boolean;
  open: boolean;
  onClose: () => void;
  onConnect: () => void;
}) {
  // Under the overlays key, so saving a link refreshes it.
  const unlinked = useQuery({
    queryKey: [...keys.overlays, "unlinked", hostId, admin],
    queryFn: () => ipc.overlayUnlinkedForHost(hostId, admin),
    enabled: open,
  });
  const target = unlinked.data;
  const linked = unlinked.isSuccess && target === null;

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{tr("Link your credential")}</DialogTitle>
      <DialogContent sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
        {unlinked.isLoading ? (
          <CircularProgress size={24} sx={{ alignSelf: "center" }} />
        ) : target ? (
          <>
            <Typography variant="body2" color="text.secondary">
              {tr(
                "This host logs in with the team's “{label}”. Each member links a credential of their own to it; nobody else sees which one.",
                { label: target.label },
              )}
            </Typography>
            <MyCredentialsSection
              vaultId={target.vaultId}
              scope="credential"
              targetId={target.id}
              memberAdmin={target.isAdmin}
            />
          </>
        ) : (
          <Typography variant="body2">
            {linked
              ? tr("Your credential is linked. Connect again to use it.")
              : tr("Couldn't find the team credential to link.")}
          </Typography>
        )}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button color="inherit" onClick={onClose}>
          {tr("Close")}
        </Button>
        <Button variant="contained" disabled={!linked} onClick={onConnect}>
          {tr("Connect")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
