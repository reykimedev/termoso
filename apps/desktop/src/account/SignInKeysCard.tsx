import { useState } from "react";
import {
  Alert,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import KeyRoundedIcon from "@mui/icons-material/KeyRounded";
import UsbRoundedIcon from "@mui/icons-material/UsbRounded";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import {
  EntityCard,
  IconTile,
  Loading,
  SectionCard,
  SettingRow,
  ToolIconButton,
} from "@/components/ui";
import { useSnackbar } from "@/components/Snackbar";
import * as ipc from "@/ipc/commands";
import { keys, useMfaStatus } from "@/ipc/hooks";
import { errorMessage, type MfaStatus, type WebauthnCredentialInfo } from "@/ipc/types";
import { sizes } from "@/theme/theme";
import { tr, trn, trx } from "@/i18n";
import { isReauthCancelled, withReauth } from "./reauth";
import { wantsPin } from "./securityKey";

/** Hardware keys needed before "security keys only" can be turned on, and kept while it is on. */
const MIN_KEYS = 2;

const hardwareKeys = (credentials: WebauthnCredentialInfo[]) =>
  credentials.filter((c) => !c.synced).length;

/** A waiting recovery-phrase reset of this account, with a way to stop it. */
function RecoveryWaitAlert({ readyAt }: { readyAt: string }) {
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const cancel = useMutation({
    mutationFn: ipc.accountCancelRecoveryWait,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: keys.mfa });
      snackbar.notify(tr("Recovery cancelled"));
    },
    onError: (e) => snackbar.error(errorMessage(e)),
  });
  return (
    <Alert
      severity="warning"
      action={
        <Button
          color="inherit"
          size="small"
          disabled={cancel.isPending}
          onClick={() => cancel.mutate()}
        >
          {tr("Cancel recovery")}
        </Button>
      }
    >
      {tr(
        "Someone entered your recovery phrase. It can reset your password from {when} on. If this wasn't you, cancel it now.",
        { when: new Date(readyAt).toLocaleString() },
      )}
    </Alert>
  );
}

/** Name the key, touch it, and give its PIN when the key asks (USB on Linux and macOS). */
function AddKeyDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const [name, setName] = useState("");
  const [pin, setPin] = useState("");
  const [needPin, setNeedPin] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const add = useMutation({
    mutationFn: () =>
      withReauth(() => ipc.accountSecurityKeyAdd(name.trim(), needPin && pin ? pin : null)),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: keys.mfa });
      snackbar.notify(tr("Security key added"));
      onClose();
    },
    onError: (e) => {
      if (isReauthCancelled(e)) return;
      if (wantsPin(e)) {
        // The first try without a PIN only finds out that the key has one.
        if (needPin) setError(errorMessage(e));
        setNeedPin(true);
        setPin("");
        return;
      }
      setError(errorMessage(e));
    },
  });
  return (
    <Dialog open onClose={add.isPending ? undefined : onClose} maxWidth="xs" fullWidth>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setError(null);
          add.mutate();
        }}
      >
        <DialogTitle>{tr("Add security key")}</DialogTitle>
        <DialogContent sx={{ display: "grid", gap: 2 }}>
          {error && <Alert severity="error">{error}</Alert>}
          <DialogContentText>
            {tr(
              "Plug in the key, give it a name, then touch it when it blinks. Sign-in asks for the key's PIN, so the key needs one.",
            )}
          </DialogContentText>
          <TextField
            autoFocus
            label={tr("Name")}
            placeholder={tr("YubiKey 5C")}
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            disabled={add.isPending}
          />
          {needPin && (
            <TextField
              autoFocus
              label={tr("Security key PIN")}
              type="password"
              value={pin}
              onChange={(e) => setPin(e.target.value)}
              disabled={add.isPending}
            />
          )}
          {add.isPending && (
            <Typography variant="body2" color="text.secondary">
              {tr("Touch your security key…")}
            </Typography>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button color="inherit" onClick={onClose} disabled={add.isPending}>
            {tr("Cancel")}
          </Button>
          <Button
            type="submit"
            variant="contained"
            disabled={add.isPending || name.trim() === "" || (needPin && pin === "")}
          >
            {tr("Add key")}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}

function KeyRow({
  c,
  keysOnly,
  kept,
  onRemove,
}: {
  c: WebauthnCredentialInfo;
  keysOnly: boolean;
  kept: boolean;
  onRemove: () => void;
}) {
  const used = c.last_used_at
    ? tr("last used {date}", { date: new Date(c.last_used_at).toLocaleDateString() })
    : tr("never used");
  return (
    <EntityCard
      dense
      sx={{ bgcolor: "surface.highest", "&:hover": { bgcolor: "surface.highest" } }}
      tile={
        <IconTile size={sizes.tileSmall} tone={c.synced && keysOnly ? "warning" : "neutral"}>
          {c.synced ? <KeyRoundedIcon /> : <UsbRoundedIcon />}
        </IconTile>
      }
      title={
        <>
          {c.name}
          {c.synced && <Chip size="small" label={tr("Synced passkey")} sx={{ ml: 1 }} />}
        </>
      }
      subtitle={
        c.synced && keysOnly
          ? tr("Not accepted while security keys only is on")
          : `${tr("added {date}", { date: new Date(c.created_at).toLocaleDateString() })} · ${used}`
      }
      actions={
        <ToolIconButton
          title={
            kept
              ? tr("The last two hardware keys stay while security keys only is on")
              : tr("Remove this key")
          }
          disabled={kept}
          onClick={onRemove}
        >
          <DeleteOutlineRoundedIcon fontSize="small" />
        </ToolIconButton>
      }
    />
  );
}

function KeysOnlyRow({
  mfa,
  busy,
  onChange,
}: {
  mfa: MfaStatus;
  busy: boolean;
  onChange: (on: boolean) => void;
}) {
  const on = mfa.security_keys_only ?? false;
  const missing = Math.max(0, MIN_KEYS - hardwareKeys(mfa.webauthn_credentials));
  return (
    <SettingRow
      label={tr("Security keys only")}
      hint={
        on
          ? tr(
              "Sign-in takes a hardware key and its PIN. Authenticator, backup and email codes don't work, and the recovery phrase waits 72 hours.",
            )
          : missing > 0
            ? trn(
                missing,
                "Add one more hardware key first, so a lost key doesn't lock you out.",
                "Add two hardware keys first, so a lost key doesn't lock you out.",
              )
            : tr(
                "Sign in with a hardware key and its PIN only. Authenticator codes, backup codes, email codes and synced passkeys stop working.",
              )
      }
      last
      control={
        on ? (
          <Button variant="tonal" disabled={busy} onClick={() => onChange(false)}>
            {tr("Turn off")}
          </Button>
        ) : (
          <Button variant="contained" disabled={busy || missing > 0} onClick={() => onChange(true)}>
            {tr("Turn on")}
          </Button>
        )
      }
    />
  );
}

/** Security keys for signing in to the Labterm account, and the "security keys only" setting. */
export function SignInKeysCard() {
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const mfa = useMfaStatus(true);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<WebauthnCredentialInfo | null>(null);
  const [confirmOnly, setConfirmOnly] = useState<boolean | null>(null);
  const op = useMutation({
    mutationFn: (job: () => Promise<string>) => withReauth(job),
    onSuccess: (msg) => {
      setRemoving(null);
      setConfirmOnly(null);
      void qc.invalidateQueries({ queryKey: keys.mfa });
      snackbar.notify(msg);
    },
    onError: (e) => {
      if (!isReauthCancelled(e)) snackbar.error(errorMessage(e));
    },
  });

  const data = mfa.data;
  const keysOnly = data?.security_keys_only ?? false;
  const kept =
    keysOnly && data !== undefined && hardwareKeys(data.webauthn_credentials) <= MIN_KEYS;

  return (
    <SectionCard
      title={tr("Sign-in security keys")}
      description={tr(
        "Hardware keys (a YubiKey or similar) as the second step when you sign in to this account. They are separate from keys that unlock a vault.",
      )}
      action={
        <Button
          variant="tonal"
          startIcon={<KeyRoundedIcon />}
          disabled={!data}
          onClick={() => setAdding(true)}
        >
          {tr("Add key")}
        </Button>
      }
    >
      {mfa.isPending ? (
        <Loading pt={2} />
      ) : !data ? (
        <Typography variant="body2" color="error">
          {errorMessage(mfa.error)}
        </Typography>
      ) : (
        <Stack spacing={1}>
          {data.recovery_ready_at && <RecoveryWaitAlert readyAt={data.recovery_ready_at} />}
          {data.webauthn_credentials.length === 0 ? (
            <Typography variant="body2" color="text.secondary">
              {tr("No security keys yet.")}
            </Typography>
          ) : (
            data.webauthn_credentials.map((c) => (
              <KeyRow
                key={c.id}
                c={c}
                keysOnly={keysOnly}
                kept={kept && !c.synced}
                onRemove={() => setRemoving(c)}
              />
            ))
          )}
          <KeysOnlyRow mfa={data} busy={op.isPending} onChange={setConfirmOnly} />
        </Stack>
      )}

      {adding && <AddKeyDialog onClose={() => setAdding(false)} />}
      {removing && (
        <ConfirmDialog
          open
          title={tr("Remove security key?")}
          confirmLabel={tr("Remove")}
          danger
          busy={op.isPending}
          onCancel={() => setRemoving(null)}
          onConfirm={() => {
            const id = removing.id;
            op.mutate(async () => {
              await ipc.accountSecurityKeyDelete(id);
              return tr("Security key removed");
            });
          }}
        >
          {trx("{name} no longer works for signing in to this account.", {
            name: <b>{removing.name}</b>,
          })}
        </ConfirmDialog>
      )}
      {confirmOnly !== null && (
        <ConfirmDialog
          open
          title={
            confirmOnly ? tr("Turn on security keys only?") : tr("Turn off security keys only?")
          }
          confirmLabel={confirmOnly ? tr("Turn on") : tr("Turn off")}
          danger={!confirmOnly}
          busy={op.isPending}
          onCancel={() => setConfirmOnly(null)}
          onConfirm={() => {
            const enabled = confirmOnly;
            op.mutate(async () => {
              const st = await ipc.accountSetSecurityKeysOnly(enabled);
              qc.setQueryData(keys.mfa, st);
              return st.security_keys_only
                ? tr("Security keys only is on")
                : tr("Security keys only is off");
            });
          }}
        >
          {confirmOnly
            ? tr(
                "Your authenticator app and backup codes are deleted. Every sign-in then needs one of your hardware keys and its PIN, on every device. You confirm with your password and a key.",
              )
            : tr(
                "Authenticator codes, backup codes and email codes can be set up again, and the recovery phrase resets your password without waiting.",
              )}
        </ConfirmDialog>
      )}
    </SectionCard>
  );
}
