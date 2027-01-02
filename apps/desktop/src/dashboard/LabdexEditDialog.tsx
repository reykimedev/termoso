import { useMemo, useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import { useDefaultVault, useHosts } from "@/ipc/hooks";
import { errorMessage, type LabdexCard, type LabdexForm, type Uuid } from "@/ipc/types";
import { Field } from "@/components/ui";
import { NewItemVaultField } from "@/hosts/NewItemVaultField";
import { tr } from "@/i18n";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

export const labdexKey = ["labdex"] as const;

/** Add or edit a Labdex source. `source = null` adds one. Mount it fresh for each edit. */
export function LabdexEditDialog({
  open,
  source,
  onClose,
}: {
  open: boolean;
  source: LabdexCard | null;
  onClose: (saved?: LabdexCard) => void;
}) {
  const qc = useQueryClient();
  const defaultVault = useDefaultVault();
  const [vaultPick, setVaultId] = useState<Uuid>("");
  const [label, setLabel] = useState(source?.label ?? "Labdex");
  const [url, setUrl] = useState(source?.url ?? "");
  const [token, setToken] = useState("");
  const [ca, setCa] = useState<string | null>(null);
  const [tlsName, setTlsName] = useState(source?.tls_server_name ?? "");
  const [hostId, setHostId] = useState<Uuid>(source?.host_id ?? "");
  const [transportId, setTransportId] = useState<Uuid>(source?.transport_id ?? "");
  const [notes, setNotes] = useState(source?.notes ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const vaultId = (vaultPick !== "" ? vaultPick : defaultVault.data?.id) ?? "";
  const vault = source?.vault_id ?? vaultId;
  const hosts = useHosts(null);
  const networks = useQuery({
    queryKey: ["vpnNetworks", vault || null],
    queryFn: () => ipc.vpnNetworks(vault || null),
    enabled: !IS_WEB && open,
  });
  const sshHosts = useMemo(
    () =>
      (hosts.data ?? [])
        .filter((h) => h.protocol === "ssh")
        .sort((a, b) => (a.label || a.address).localeCompare(b.label || b.address)),
    [hosts.data],
  );

  const save = async () => {
    setBusy(true);
    setError(null);
    const form: LabdexForm = {
      id: source?.id ?? null,
      vault_id: source ? null : vaultId || null,
      label,
      url,
      token: token.trim() ? token.trim() : null,
      ca_pem: ca,
      tls_server_name: tlsName || null,
      host_id: hostId || null,
      transport_id: transportId || null,
      notes,
    };
    try {
      const saved = await ipc.labdexSave(form);
      await qc.invalidateQueries({ queryKey: labdexKey });
      onClose(saved);
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={busy ? undefined : () => onClose()} maxWidth="sm" fullWidth>
      <DialogTitle>{source ? tr("Edit Labdex source") : tr("New Labdex source")}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <Typography variant="body2" color="text.secondary">
            {tr(
              "Labterm reads your Labdex inventory read-only: hosts, whether they are up, and drift. Create a read-only API token in Labdex (Settings, API tokens); a token that can change Labdex is refused.",
            )}
          </Typography>
          {!source && <NewItemVaultField value={vaultId} onChange={setVaultId} />}
          <Field label={tr("Name")}>
            <TextField value={label} onChange={(e) => setLabel(e.target.value)} autoFocus />
          </Field>
          <Field label={tr("Labdex address")}>
            <TextField
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://labdex.example.com"
              slotProps={{ htmlInput: { spellCheck: false } }}
            />
          </Field>
          <Field label={tr("Read-only API token")}>
            <TextField
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder={source?.has_token ? tr("Saved; type to replace") : "ldx_…"}
              slotProps={{ htmlInput: { spellCheck: false, autoComplete: "off" } }}
            />
          </Field>
          <Field label={tr("Reach it")}>
            <TextField
              select
              value={hostId ? `ssh:${hostId}` : transportId ? `vpn:${transportId}` : ""}
              onChange={(e) => {
                const v = e.target.value;
                setHostId(v.startsWith("ssh:") ? v.slice(4) : "");
                setTransportId(v.startsWith("vpn:") ? v.slice(4) : "");
              }}
            >
              <MenuItem value="">{tr("Directly from this device")}</MenuItem>
              {sshHosts.map((h) => (
                <MenuItem key={h.id} value={`ssh:${h.id}`}>
                  {tr("Through SSH host {host}", { host: h.label || h.address })}
                </MenuItem>
              ))}
              {(networks.data ?? []).map((n) => (
                <MenuItem key={n.id} value={`vpn:${n.id}`}>
                  {tr("VPN network {name}", { name: n.label })}
                </MenuItem>
              ))}
            </TextField>
          </Field>
          <Field label={tr("Pinned CA")}>
            <Stack spacing={1}>
              <Typography variant="body2" color="text.secondary">
                {ca !== null
                  ? ca.trim()
                    ? tr("A new CA will be pinned when you save.")
                    : tr("Labdex's certificate will be checked against public CAs.")
                  : source?.has_ca
                    ? tr("A CA is pinned. Paste a new one to replace it.")
                    : tr(
                        "Leave empty when Labdex has a public certificate. For a private CA, paste it here.",
                      )}
              </Typography>
              <TextField
                multiline
                minRows={2}
                maxRows={8}
                value={ca ?? ""}
                onChange={(e) => setCa(e.target.value)}
                placeholder="-----BEGIN CERTIFICATE-----"
                sx={{ "& textarea": { fontFamily: "monospace", fontSize: 12 } }}
              />
              {source?.has_ca && (
                <Button sx={{ alignSelf: "flex-start" }} onClick={() => setCa("")}>
                  {tr("Remove pinned CA")}
                </Button>
              )}
            </Stack>
          </Field>
          <Field label={tr("TLS server name")}>
            <TextField
              value={tlsName}
              onChange={(e) => setTlsName(e.target.value)}
              placeholder={tr("Only when the certificate names another host")}
            />
          </Field>
          <Field label={tr("Notes")}>
            <TextField
              multiline
              minRows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </Field>
          {error && <Alert severity="error">{error}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={() => onClose()} disabled={busy}>
          {tr("Cancel")}
        </Button>
        <Button variant="contained" onClick={() => void save()} disabled={busy || !label || !url}>
          {tr("Save")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
