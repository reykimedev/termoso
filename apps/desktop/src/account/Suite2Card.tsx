import { Alert, Button, Link, Typography } from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { openUrl } from "@tauri-apps/plugin-opener";
import { SectionCard, SettingRow } from "@/components/ui";
import { useSnackbar } from "@/components/Snackbar";
import * as ipc from "@/ipc/commands";
import { keys, useSuite2Status } from "@/ipc/hooks";
import { errorMessage } from "@/ipc/types";
import { tr } from "@/i18n";

/**
 * The account's CNSA 2.0 fingerprint, for teammates to compare, and the
 * suggestion to make a new recovery key once the account got its suite 2
 * keys on this device (the old recovery key cannot restore them).
 */
export function Suite2Card({ serverUrl }: { serverUrl: string }) {
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const status = useSuite2Status(true);
  const dismiss = useMutation({
    mutationFn: ipc.accountSuite2DismissNudge,
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.suite2 }),
    onError: (e) => snackbar.error(errorMessage(e)),
  });
  const s = status.data;
  if (!s) return null;
  const portal = `${serverUrl.replace(/\/+$/, "")}/account`;
  return (
    <SectionCard title={tr("Post-quantum keys")}>
      {s.recoveryNudge && (
        <Alert
          severity="info"
          sx={{ mb: 1.5 }}
          action={
            <Button color="inherit" size="small" onClick={() => dismiss.mutate()}>
              {tr("Done")}
            </Button>
          }
        >
          {tr(
            "Your account now has CNSA 2.0 keys. Your recovery key was made before them and cannot restore them: make a new recovery key in your web account.",
          )}{" "}
          <Link component="button" type="button" onClick={() => void openUrl(portal)}>
            {tr("Open web account")}
          </Link>
        </Alert>
      )}
      <SettingRow
        label={tr("Account fingerprint")}
        hint={tr(
          "Covers your classic and your CNSA 2.0 (ML-KEM-1024, ML-DSA-87) account keys. Teammates can compare it with what their app shows for you.",
        )}
        last
        control={
          <Typography
            variant="body2"
            sx={{ fontFamily: "monospace", maxWidth: 260, textAlign: "right", userSelect: "all" }}
          >
            {s.shortFingerprint}
          </Typography>
        }
      />
    </SectionCard>
  );
}
