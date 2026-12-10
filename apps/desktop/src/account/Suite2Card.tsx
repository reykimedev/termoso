import { Alert, Button, Link, Typography } from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { openUrl } from "@tauri-apps/plugin-opener";
import { SectionCard, SettingRow } from "@/components/ui";
import { useSnackbar } from "@/components/Snackbar";
import * as ipc from "@/ipc/commands";
import { keys, useSuite2Status, useVaultUpgrades } from "@/ipc/hooks";
import { errorMessage, type VaultUpgrade } from "@/ipc/types";
import { tr } from "@/i18n";

/**
 * The account's CNSA 2.0 fingerprint, for teammates to compare, the
 * suggestion to make a new recovery key once the account got its suite 2
 * keys on this device (the old recovery key cannot restore them), and the
 * vaults that still use classic keys, each with an Upgrade button.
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
  const upgrades = useVaultUpgrades(!!status.data);
  const upgrade = useMutation({
    mutationFn: (v: VaultUpgrade) => ipc.vaultUpgrade(v.vaultId),
    onSuccess: (_, v) => {
      snackbar.notify(tr("{name} now uses CNSA 2.0 keys", { name: v.name }));
      void qc.invalidateQueries({ queryKey: keys.vaultUpgrades });
    },
    onError: (e) => snackbar.error(errorMessage(e)),
  });
  const s = status.data;
  if (!s) return null;
  const pending = upgrades.data ?? [];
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
      {pending.some((v) => v.waitingFor.length === 0) && (
        <Alert severity="warning" sx={{ mb: 1.5 }}>
          {tr(
            "Some of your vaults still use classic keys, which a future quantum computer could break from today's copies. Upgrade them to CNSA 2.0: Labterm makes a new vault key and re-encrypts every item.",
          )}
        </Alert>
      )}
      {pending.map((v) => (
        <SettingRow
          key={v.vaultId}
          label={v.personal ? tr("Personal vault") : v.name}
          hint={
            v.waitingFor.length > 0
              ? tr("Waiting for an updated Labterm app: {names}", {
                  names: v.waitingFor.join(", "),
                })
              : tr("Classic keys (X25519)")
          }
          control={
            <Button
              size="small"
              variant="outlined"
              disabled={v.waitingFor.length > 0 || upgrade.isPending}
              onClick={() => upgrade.mutate(v)}
            >
              {upgrade.isPending && upgrade.variables.vaultId === v.vaultId
                ? tr("Upgrading…")
                : tr("Upgrade")}
            </Button>
          }
        />
      ))}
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
