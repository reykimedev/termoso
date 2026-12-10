import { useMemo, useState } from "react";
import {
  Alert,
  Autocomplete,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import * as ipc from "@/ipc/commands";
import { errorMessage, type HostCard, type HostKeyScan } from "@/ipc/types";
import { Field, Mono } from "@/components/ui";
import { HostAvatar } from "@/hosts/HostAvatar";
import { tr, trx } from "@/i18n";
import { hostKeyPicks, hostKeyRows, keyTypeLabel, type HostKeyRow } from "./model";

/** "Import from host": pick a saved SSH host, read the private keys in its
 *  `~/.ssh` (Rust keeps the key text; only public data reaches this dialog),
 *  then import the checked ones into the vault. */
export function ImportFromHostDialog({
  vaultId,
  vaultName,
  hosts,
  onClose,
  onImported,
}: {
  vaultId: string;
  vaultName: string;
  hosts: HostCard[];
  onClose: () => void;
  /** Called with a summary once at least one key was imported. */
  onImported: (msg: string) => void;
}) {
  const [host, setHost] = useState<HostCard | null>(null);
  const [scan, setScan] = useState<HostKeyScan | null>(null);
  const [rows, setRows] = useState<HostKeyRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const sshHosts = useMemo(
    () => hosts.filter((h) => h.protocol === "ssh").sort((a, b) => a.label.localeCompare(b.label)),
    [hosts],
  );
  const picks = hostKeyPicks(rows);

  const close = () => {
    if (busy) return;
    if (scan) void ipc.keyHostScanDiscard(scan.scanId).catch(() => undefined);
    onClose();
  };

  const runScan = async () => {
    if (!host) return;
    setBusy(true);
    setError(null);
    try {
      if (scan) await ipc.keyHostScanDiscard(scan.scanId).catch(() => undefined);
      const s = await ipc.keyHostScan(host.id, vaultId);
      setScan(s);
      setRows(hostKeyRows(s.keys, s.hostLabel));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const runImport = async () => {
    if (!scan || picks.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const r = await ipc.keyHostImport(scan.scanId, picks);
      // The scan is consumed either way; failed keys need a new scan.
      setScan(null);
      if (r.failed.length === 0) {
        onImported(
          tr("Imported {n} keys from {target}", { n: r.imported.length, target: scan.target }),
        );
        onClose();
        return;
      }
      if (r.imported.length > 0) {
        onImported(
          tr("Imported {n} keys from {target}", { n: r.imported.length, target: scan.target }),
        );
      }
      setRows([]);
      setError(
        tr("Not imported: {list}. Scan again to retry.", {
          list: r.failed.map((f) => `${f.name}: ${f.error}`).join("; "),
        }),
      );
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const hostKeySummary = (r: HostKeyRow) =>
    [
      keyTypeLabel({ ...r.key, unreadable: false }),
      r.key.fingerprint,
      r.key.encrypted ? tr("passphrase-protected") : null,
      r.key.hasCertificate ? tr("with certificate") : null,
      r.key.existingLabel
        ? tr("already in vault as {label}", { label: r.key.existingLabel })
        : null,
    ]
      .filter(Boolean)
      .join(" · ");

  const update = (i: number, patch: Partial<HostKeyRow>) =>
    setRows((prev) => prev.map((r, j) => (j === i ? { ...r, ...patch } : r)));

  return (
    <Dialog open onClose={close} maxWidth="sm" fullWidth>
      <DialogTitle>{tr("Import keys from host")}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 0.5 }}>
          <Typography variant="body2" color="text.secondary">
            {trx(
              "Connects with the host's current credentials and reads the private keys in {dir} (nothing on the host is changed). The keys you pick are stored in {vault}.",
              { dir: <Mono>~/.ssh</Mono>, vault: <b>{vaultName}</b> },
            )}
          </Typography>
          <Field label={tr("Host")}>
            <Autocomplete
              autoFocus
              options={sshHosts}
              value={host}
              disabled={busy}
              onChange={(_, v) => {
                setHost(v);
                if (scan) void ipc.keyHostScanDiscard(scan.scanId).catch(() => undefined);
                setScan(null);
                setRows([]);
                setError(null);
              }}
              getOptionLabel={(h) => h.label}
              isOptionEqualToValue={(a, b) => a.id === b.id}
              noOptionsText={tr("No SSH hosts")}
              renderOption={(props, h) => {
                const { key, ...rest } = props;
                return (
                  <li key={key} {...rest}>
                    <Stack
                      direction="row"
                      spacing={1.25}
                      sx={{ alignItems: "center", minWidth: 0 }}
                    >
                      <HostAvatar host={h} size={24} />
                      <Stack sx={{ minWidth: 0 }}>
                        <Typography variant="body2" noWrap>
                          {h.label}
                        </Typography>
                        <Mono secondary>
                          {h.username ? `${h.username}@` : ""}
                          {h.address}
                          {h.port !== 22 ? `:${h.port}` : ""}
                        </Mono>
                      </Stack>
                    </Stack>
                  </li>
                );
              }}
              renderInput={(params) => <TextField {...params} placeholder={tr("Choose a host")} />}
            />
          </Field>
          {host && !scan && !error && (
            <Alert severity="info" variant="outlined">
              {tr("You may be asked for the password or to trust the host key.")}
            </Alert>
          )}
          {scan && rows.length === 0 && !error && (
            <Alert severity="info" variant="outlined">
              {trx("No private keys found in {dir} on {target}.", {
                dir: <Mono>~/.ssh</Mono>,
                target: <Mono>{scan.target}</Mono>,
              })}
            </Alert>
          )}
          {rows.map((r, i) => (
            <Stack key={r.key.name} spacing={1}>
              <FormControlLabel
                control={
                  <Checkbox
                    checked={r.checked}
                    disabled={busy || !!r.key.error}
                    onChange={(e) => update(i, { checked: e.target.checked })}
                  />
                }
                label={
                  <Stack sx={{ minWidth: 0 }}>
                    <Mono>{r.key.name}</Mono>
                    <Typography variant="caption" color="text.secondary">
                      {r.key.error ?? hostKeySummary(r)}
                    </Typography>
                  </Stack>
                }
              />
              {r.checked && (
                <Stack spacing={1} sx={{ pl: 4 }}>
                  <TextField
                    size="small"
                    label={tr("Label")}
                    value={r.label}
                    disabled={busy}
                    onChange={(e) => update(i, { label: e.target.value })}
                  />
                  {r.key.encrypted && (
                    <>
                      <TextField
                        size="small"
                        type="password"
                        label={tr("Passphrase")}
                        value={r.passphrase}
                        disabled={busy}
                        onChange={(e) => update(i, { passphrase: e.target.value })}
                      />
                      <FormControlLabel
                        control={
                          <Checkbox
                            size="small"
                            checked={r.remember}
                            disabled={busy}
                            onChange={(e) => update(i, { remember: e.target.checked })}
                          />
                        }
                        label={tr("Remember passphrase")}
                      />
                    </>
                  )}
                </Stack>
              )}
            </Stack>
          ))}
          {error && <Alert severity="error">{error}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={close} disabled={busy} color="inherit">
          {tr("Cancel")}
        </Button>
        {scan && rows.length > 0 ? (
          <Button variant="contained" disabled={busy || picks.length === 0} onClick={runImport}>
            {busy ? tr("Importing…") : tr("Import {n}", { n: picks.length })}
          </Button>
        ) : (
          <Button variant="contained" disabled={!host || busy} onClick={runScan}>
            {busy ? tr("Connecting…") : scan ? tr("Scan again") : tr("Scan host")}
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}
