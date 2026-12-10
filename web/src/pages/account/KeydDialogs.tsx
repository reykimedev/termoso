// `labterm keyd` devices (docs/KEYD.md): a headless device on an automation host that reads
// one suite 2 team vault. Its ML-KEM-1024 key pair is made in this tab; the server gets the
// public key and the sealed vault key only, and the private key leaves the page solely inside
// the enrolment file.

import { useState } from "react";
import { tr, trx } from "@/i18n";
import {
  Alert,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  Radio,
  RadioGroup,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import DownloadRoundedIcon from "@mui/icons-material/DownloadRounded";
import LockOutlinedIcon from "@mui/icons-material/LockOutlined";
import { useMutation } from "@tanstack/react-query";
import { errorMessage } from "@/api/client";
import { bridgesApi } from "@/api/endpoints";
import type { Bridge, KeydEnrolment, Vault } from "@/api/types";
import { UnlockCancelled, withStepUp } from "@/auth/unlock";
import { CopyField } from "@/components/CopyField";
import { useSnackbar } from "@/components/Snackbar";
import { generateKemKeyPair, loadCrypto } from "@/crypto";
import { sealForKeyd } from "@/vaults/keys";

const MAX_NAME = 64;

export function enrolmentFileName(bridge: Bridge): string {
  const slug = bridge.name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return `labterm-keyd-${slug || bridge.id.slice(0, 8)}.json`;
}

function downloadJson(name: string, value: unknown) {
  const blob = new Blob([JSON.stringify(value, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function CreateKeydDialog({
  vaults,
  onClose,
  onCreated,
}: {
  vaults: Vault[];
  onClose: () => void;
  onCreated: (enrolment: KeydEnrolment, bridge: Bridge) => void;
}) {
  const snack = useSnackbar();
  const [name, setName] = useState("");
  const [vaultId, setVaultId] = useState<string>(vaults.length === 1 ? (vaults[0]?.id ?? "") : "");
  const vault = vaults.find((v) => v.id === vaultId);

  const create = useMutation({
    mutationFn: async () => {
      if (!vault) throw new Error(tr("Pick a vault"));
      await loadCrypto();
      const pair = generateKemKeyPair();
      const sealed = await sealForKeyd(pair.kemPublicKey, vault);
      const r = await withStepUp(() =>
        bridgesApi.createKeyd(name.trim(), pair.kemPublicKey, {
          vault_id: sealed.vault_id,
          sealed_key: sealed.sealed_key,
        }),
      );
      const enrolment: KeydEnrolment = {
        version: 1,
        server: window.location.origin,
        keyd_id: r.bridge.id,
        token: r.token,
        kem_seed: pair.kemSeed,
        vault_id: vault.id,
        key_version: vault.key_version,
        key_commitment: sealed.key_commitment,
      };
      return { enrolment, bridge: r.bridge };
    },
    onSuccess: ({ enrolment, bridge }) => onCreated(enrolment, bridge),
    onError: (e) => {
      if (!(e instanceof UnlockCancelled)) snack.error(errorMessage(e));
    },
  });

  const canCreate = name.trim().length > 0 && name.trim().length <= MAX_NAME && !!vault;

  return (
    <Dialog open onClose={create.isPending ? undefined : onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{tr("New keyd device")}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 0.5 }}>
          <Typography variant="body2" color="text.secondary">
            {tr(
              "keyd runs on an automation host and serves the SSH keys of one vault to local tools, under a local policy and with an audit line for every use. It can read that vault and nothing else, and never write.",
            )}
          </Typography>
          <TextField
            label={tr("Name")}
            placeholder={tr("automation-01")}
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoFocus
            fullWidth
            slotProps={{ htmlInput: { maxLength: MAX_NAME } }}
            helperText={tr("Shown here, in the team activity log and as a device.")}
          />
          {vaults.length === 0 ? (
            <Alert severity="info">
              {tr(
                "keyd needs a team vault with post-quantum keys (suite 2) that you manage. Create a small vault that holds only the automation keys and the host keys they may reach.",
              )}
            </Alert>
          ) : (
            <RadioGroup value={vaultId} onChange={(e) => setVaultId(e.target.value)}>
              {vaults.map((v) => (
                <FormControlLabel key={v.id} value={v.id} control={<Radio />} label={v.name} />
              ))}
            </RadioGroup>
          )}
          <Alert severity="info" icon={<LockOutlinedIcon fontSize="inherit" />}>
            {tr(
              "The device key pair (ML-KEM-1024) is made in this browser and the vault key is sealed to it here. The server stores only the sealed key. The device pins this vault key: after a key rotation, enrol a new device.",
            )}
          </Alert>
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} disabled={create.isPending} color="inherit">
          {tr("Cancel")}
        </Button>
        <Button
          variant="contained"
          onClick={() => create.mutate()}
          disabled={!canCreate || create.isPending}
        >
          {tr("Create keyd device")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

/** Shown exactly once: the file holds the device private key and token. */
export function EnrolmentDialog({
  enrolment,
  bridge,
  onClose,
}: {
  enrolment: KeydEnrolment;
  bridge: Bridge;
  onClose: () => void;
}) {
  const [downloaded, setDownloaded] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const file = enrolmentFileName(bridge);
  return (
    <Dialog open maxWidth="sm" fullWidth>
      <DialogTitle>{tr("Download the enrolment file")}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 0.5 }}>
          <Alert severity="warning">
            {trx(
              "This file is shown {v1}. It holds the device private key and its token; the server keeps neither. Copy it to the automation host and enrol right away: keyd deletes it after reading. If it is lost, revoke the device and create a new one.",
              { v1: <strong>{tr("once")}</strong> },
            )}
          </Alert>
          <Button
            variant="contained"
            size="large"
            startIcon={<DownloadRoundedIcon />}
            onClick={() => {
              downloadJson(file, enrolment);
              setDownloaded(true);
            }}
            sx={{ alignSelf: "flex-start", maxWidth: "100%", wordBreak: "break-all" }}
          >
            {downloaded ? tr("Download {file} again", { file }) : tr("Download {file}", { file })}
          </Button>
          <Typography variant="subtitle2">{tr("On the automation host")}</Typography>
          <CopyField value={`sudo labterm keyd enrol ${file}`} />
          <FormControlLabel
            control={
              <Checkbox
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
                disabled={!downloaded}
              />
            }
            label={tr("I have saved the file in a safe place")}
          />
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button variant="contained" onClick={onClose} disabled={!confirmed}>
          {tr("Done")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
