import { useState } from "react";
import {
  Box,
  Button,
  Divider,
  FormControlLabel,
  IconButton,
  MenuItem,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import { Field, SectionCard } from "@/components/ui";
import { useHosts } from "@/ipc/hooks";
import * as ipc from "@/ipc/commands";
import { errorMessage, type CertInfo, type RdpForm, type Uuid } from "@/ipc/types";
import { VpnNetworkField } from "@/vpn/VpnNetworkField";
import { useSnackbar } from "@/components/Snackbar";
import { tr } from "@/i18n";
import { CertDialog } from "./CertDialog";
import { CredentialsFields } from "./CredentialsFields";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

/** Desktop sizes the server takes (see `RDP_MIN_SIZE` / `RDP_MAX_SIZE`). */
const MIN_SIZE = 200;
const MAX_SIZE = 8192;

const clampPort = (raw: string) =>
  raw === "" ? null : Math.max(1, Math.min(65535, Number(raw) || 1));
const sizeOf = (raw: string) =>
  raw === "" ? null : Math.max(0, Math.min(MAX_SIZE, Math.floor(Number(raw) || 0)));

/** Whether the section can be saved (the core checks the rest). */
export function rdpSectionValid(v: RdpForm, hasSsh: boolean): boolean {
  if ((v.width === null) !== (v.height === null)) return false;
  if (v.width !== null && v.height !== null && (v.width < MIN_SIZE || v.height < MIN_SIZE))
    return false;
  if (v.viaSsh && (!hasSsh || v.viaHostId !== null)) return false;
  return true;
}

/**
 * A host's RDP section: the remote desktop's port, login, way in and trusted
 * certificates. Alone it makes an RDP-only host: clicking it opens the desktop.
 */
export function RdpSectionCard({
  vaultId,
  hostId,
  value,
  hasSsh,
  inheritedTransportId,
  onChange,
  onRemove,
}: {
  vaultId: Uuid;
  hostId: Uuid | null;
  value: RdpForm;
  /** The host has an SSH section, so "through this host's SSH" is possible. */
  hasSsh: boolean;
  inheritedTransportId?: Uuid | null;
  onChange: (v: RdpForm) => void;
  onRemove: () => void;
}) {
  const snackbar = useSnackbar();
  const hosts = useHosts(vaultId);
  const through = (hosts.data ?? []).filter((h) => h.id !== hostId && h.protocol === "ssh");
  const [pem, setPem] = useState("");
  const [cert, setCert] = useState<CertInfo | null>(null);
  const patch = (p: Partial<RdpForm>) => onChange({ ...value, ...p });
  const fixedSize = value.width !== null || value.height !== null;
  const sizeError =
    fixedSize &&
    (value.width === null ||
      value.height === null ||
      value.width < MIN_SIZE ||
      value.height < MIN_SIZE);

  const checkPem = () =>
    ipc
      .webCertPaste(pem)
      .then(setCert)
      .catch((e: unknown) => snackbar.error(errorMessage(e)));

  return (
    <SectionCard
      title={
        <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
          <Typography variant="subtitle2">{tr("RDP on")}</Typography>
          <TextField
            type="number"
            size="small"
            value={value.port ?? ""}
            onChange={(e) => patch({ port: clampPort(e.target.value) })}
            placeholder="3389"
            aria-label={tr("RDP port")}
            slotProps={{ htmlInput: { min: 1, max: 65535, sx: { textAlign: "center", px: 0.5 } } }}
            sx={{ width: 80 }}
          />
          <Typography variant="subtitle2">{tr("port")}</Typography>
        </Box>
      }
      action={
        <Tooltip title={tr("Remove RDP")}>
          <IconButton size="small" aria-label={tr("Remove RDP")} onClick={onRemove}>
            <CloseRoundedIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      }
    >
      <Typography variant="caption" color="text.secondary">
        {IS_WEB
          ? tr("Remote desktops open in Labterm on your computer. Here you can edit the settings.")
          : tr("Opens the remote desktop in a tab. Remote desktop sessions are never recorded.")}
      </Typography>
      <Divider />
      <CredentialsFields
        vaultId={vaultId}
        ssh={false}
        inlineLabel={tr("Set on this host")}
        value={{
          identityId: value.identityId,
          username: value.username,
          password: value.password,
          hasPassword: value.hasPassword,
          totpSecret: null,
          hasTotp: false,
          sshKeyId: null,
          sshCertificateId: null,
          sshId: false,
          sshIdKeyType: null,
          agentForwarding: false,
          forwardX11: false,
        }}
        onChange={({ identityId, username, password }) => {
          const p: Partial<RdpForm> = {};
          if (identityId !== undefined) p.identityId = identityId;
          if (username !== undefined) p.username = username;
          if (password !== undefined) p.password = password;
          patch(p);
        }}
      />
      {value.identityId === null && (
        <Field label={tr("Domain")}>
          <TextField
            value={value.domain ?? ""}
            placeholder={tr("None")}
            onChange={(e) => patch({ domain: e.target.value })}
            helperText={tr("Windows domain of this login, if it has one.")}
          />
        </Field>
      )}
      <Field label={tr("Security")}>
        <TextField
          select
          value={value.security}
          onChange={(e) => patch({ security: e.target.value })}
          helperText={
            value.security === "tls"
              ? tr("The server shows its own login screen; no password is needed to connect.")
              : undefined
          }
        >
          <MenuItem value="">{tr("Automatic")}</MenuItem>
          <MenuItem value="nla">{tr("Network Level Authentication (NLA)")}</MenuItem>
          <MenuItem value="tls">{tr("TLS only")}</MenuItem>
        </TextField>
      </Field>
      <Field label={tr("Desktop size")}>
        <Stack direction="row" spacing={1} sx={{ alignItems: "flex-start" }}>
          <TextField
            type="number"
            value={value.width ?? ""}
            placeholder={tr("Fit")}
            aria-label={tr("Width")}
            error={sizeError}
            onChange={(e) => patch({ width: sizeOf(e.target.value) })}
            slotProps={{ htmlInput: { min: MIN_SIZE, max: MAX_SIZE } }}
            sx={{ width: 110 }}
          />
          <Typography sx={{ pt: 1 }}>×</Typography>
          <TextField
            type="number"
            value={value.height ?? ""}
            placeholder={tr("Fit")}
            aria-label={tr("Height")}
            error={sizeError}
            onChange={(e) => patch({ height: sizeOf(e.target.value) })}
            slotProps={{ htmlInput: { min: MIN_SIZE, max: MAX_SIZE } }}
            sx={{ width: 110 }}
          />
        </Stack>
        <Typography variant="caption" color={sizeError ? "error" : "text.secondary"}>
          {sizeError
            ? tr("Set both, at least {min} pixels.", { min: MIN_SIZE })
            : tr("Empty follows the tab's size.")}
        </Typography>
      </Field>
      {hasSsh && (
        <FormControlLabel
          control={
            <Switch
              checked={value.viaSsh}
              onChange={(e) =>
                patch({
                  viaSsh: e.target.checked,
                  viaHostId: e.target.checked ? null : value.viaHostId,
                })
              }
            />
          }
          label={tr("Through this host's SSH (to localhost)")}
        />
      )}
      {!value.viaSsh && (
        <Field label={tr("Through SSH host")}>
          <TextField
            select
            value={value.viaHostId ?? ""}
            onChange={(e) => patch({ viaHostId: e.target.value || null })}
            helperText={tr(
              "For a desktop only that machine can reach. It connects on to this address.",
            )}
          >
            <MenuItem value="">{tr("None")}</MenuItem>
            {through.map((h) => (
              <MenuItem key={h.id} value={h.id}>
                {h.label || h.address}
              </MenuItem>
            ))}
          </TextField>
        </Field>
      )}
      {!hasSsh && !value.viaSsh && !value.viaHostId && (
        <VpnNetworkField
          vaultId={vaultId}
          value={value.transportId}
          inheritedId={inheritedTransportId}
          onChange={(id) => patch({ transportId: id })}
        />
      )}
      <Field label={tr("Trusted certificates")}>
        <Stack spacing={1}>
          <Typography variant="caption" color="text.secondary">
            {tr(
              "On the first connection Labterm shows the server's certificate to confirm. A changed certificate stops the connection.",
            )}
          </Typography>
          {value.certPins.map((p) => (
            <Stack key={p} direction="row" spacing={1} sx={{ alignItems: "center" }}>
              <Typography
                variant="body2"
                sx={{ flex: 1, fontFamily: "monospace", fontSize: 12, wordBreak: "break-all" }}
              >
                {p}
              </Typography>
              <Tooltip title={tr("Remove")}>
                <IconButton
                  size="small"
                  aria-label={tr("Remove")}
                  onClick={() => patch({ certPins: value.certPins.filter((x) => x !== p) })}
                >
                  <CloseRoundedIcon fontSize="small" />
                </IconButton>
              </Tooltip>
            </Stack>
          ))}
          {!IS_WEB && (
            <>
              <TextField
                multiline
                minRows={2}
                maxRows={8}
                label={tr("Paste a certificate")}
                placeholder="-----BEGIN CERTIFICATE-----"
                value={pem}
                onChange={(e) => setPem(e.target.value)}
                slotProps={{ input: { sx: { fontFamily: "monospace", fontSize: 12 } } }}
              />
              <Box>
                <Button size="small" disabled={!pem.trim()} onClick={() => void checkPem()}>
                  {tr("Check certificate")}
                </Button>
              </Box>
            </>
          )}
        </Stack>
      </Field>
      {cert && (
        <CertDialog
          cert={cert}
          source={tr(
            "Pasted. Only trust it if you got it from the server itself, for example from its Remote Desktop certificate store.",
          )}
          note={tr(
            "Labterm then trusts this server key for this host's remote desktop, also after a renewal with the same key.",
          )}
          onTrust={() => {
            if (!value.certPins.includes(cert.pin))
              patch({ certPins: [...value.certPins, cert.pin] });
            setPem("");
            setCert(null);
          }}
          onClose={() => setCert(null)}
        />
      )}
    </SectionCard>
  );
}
