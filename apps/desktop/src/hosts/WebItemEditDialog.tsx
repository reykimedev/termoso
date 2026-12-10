import { useMemo, useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  MenuItem,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import ArrowUpwardRoundedIcon from "@mui/icons-material/ArrowUpwardRounded";
import ArrowDownwardRoundedIcon from "@mui/icons-material/ArrowDownwardRounded";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import { useDefaultVault, useGroups, useHosts } from "@/ipc/hooks";
import { errorMessage, type CertInfo, type Uuid, type WebItemCard } from "@/ipc/types";
import { Field } from "@/components/ui";
import { tr } from "@/i18n";
import { CertDialog } from "./CertDialog";
import { NewItemVaultField } from "./NewItemVaultField";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

export const webItemsKey = ["webItems"] as const;

/** A route row in the editor: `direct`, `vpn:<network>` or `ssh:<host>`, plus an SSH target. */
interface RouteRow {
  way: string;
  target: string;
}

function rowsOf(item: WebItemCard | null): RouteRow[] {
  const rows = (item?.routes ?? []).map((r) => ({
    way:
      r.kind === "vpn" && r.transport_id
        ? `vpn:${r.transport_id}`
        : r.kind === "ssh" && r.host_id
          ? `ssh:${r.host_id}`
          : "direct",
    target: r.target ?? "",
  }));
  return rows.length ? rows : [{ way: "direct", target: "" }];
}

/**
 * Add or edit a web link item. `item = null` adds one into `groupId`.
 * Mount it fresh for each edit.
 */
export function WebItemEditDialog({
  item,
  groupId,
  onClose,
}: {
  item: WebItemCard | null;
  groupId?: Uuid | null;
  onClose: (saved?: WebItemCard) => void;
}) {
  const qc = useQueryClient();
  const defaultVault = useDefaultVault();
  const [vaultPick, setVaultId] = useState<Uuid>("");
  const [label, setLabel] = useState(item?.label ?? "");
  const [url, setUrl] = useState(item?.url ?? "");
  const [routes, setRoutes] = useState<RouteRow[]>(() => rowsOf(item));
  const [pins, setPins] = useState<string[]>(item?.cert_pins ?? []);
  const [group, setGroup] = useState<Uuid>(item?.group_id ?? groupId ?? "");
  const [notes, setNotes] = useState(item?.notes ?? "");
  const [pem, setPem] = useState("");
  const [cert, setCert] = useState<CertInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const vaultId = (vaultPick !== "" ? vaultPick : defaultVault.data?.id) ?? "";
  const vault = item?.vault_id ?? vaultId;
  const hosts = useHosts(vault || null);
  const groups = useGroups(vault || null);
  const networks = useQuery({
    queryKey: ["vpnNetworks", vault || null],
    queryFn: () => ipc.vpnNetworks(vault || null),
    enabled: !IS_WEB,
  });
  const sshHosts = useMemo(
    () =>
      (hosts.data ?? [])
        .filter((h) => h.protocol === "ssh")
        .sort((a, b) => (a.label || a.address).localeCompare(b.label || b.address)),
    [hosts.data],
  );
  // Routes saved with a network this device can't list (Labterm Web) stay choosable.
  const knownWays = new Set([
    "direct",
    ...sshHosts.map((h) => `ssh:${h.id}`),
    ...(networks.data ?? []).map((n) => `vpn:${n.id}`),
  ]);

  const setRoute = (i: number, patch: Partial<RouteRow>) =>
    setRoutes((rs) => rs.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const move = (i: number, by: number) =>
    setRoutes((rs) => {
      const next = [...rs];
      const [r] = next.splice(i, 1);
      if (r) next.splice(i + by, 0, r);
      return next;
    });

  const checkPem = () =>
    ipc
      .webCertPaste(pem)
      .then(setCert)
      .catch((e: unknown) => setError(errorMessage(e)));

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const saved = await ipc.webItemSave({
        id: item?.id ?? null,
        vault_id: item ? null : vaultId || null,
        label,
        url,
        routes: routes.map((r) => {
          const [kind = "direct", id = null] = r.way.split(":");
          return {
            kind,
            transport_id: kind === "vpn" ? id : null,
            host_id: kind === "ssh" ? id : null,
            target: kind === "ssh" && r.target.trim() ? r.target.trim() : null,
          };
        }),
        cert_pins: pins,
        group_id: group || null,
        tag_ids: item?.tag_ids ?? [],
        icon: item?.icon ?? null,
        color: item?.color ?? null,
        notes,
      });
      await qc.invalidateQueries({ queryKey: webItemsKey });
      onClose(saved);
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  };

  return (
    <>
      <Dialog open={!cert} onClose={() => onClose()} maxWidth="sm" fullWidth>
        <DialogTitle>{item ? tr("Edit web link") : tr("New web link")}</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ pt: 1 }}>
            {!item && <NewItemVaultField value={vaultId} onChange={setVaultId} />}
            <Field label={tr("Name")}>
              <TextField value={label} onChange={(e) => setLabel(e.target.value)} autoFocus />
            </Field>
            <Field label={tr("Address")}>
              <TextField
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://grafana.example.com"
                slotProps={{ htmlInput: { spellCheck: false } }}
              />
            </Field>
            <Field label={tr("Reach it")}>
              <Stack spacing={1}>
                <Typography variant="body2" color="text.secondary">
                  {tr("Tried from the top until one answers.")}
                </Typography>
                {routes.map((r, i) => (
                  <Stack key={i} direction="row" spacing={1} sx={{ alignItems: "center" }}>
                    <TextField
                      select
                      size="small"
                      value={r.way}
                      onChange={(e) => setRoute(i, { way: e.target.value })}
                      sx={{ flex: 2 }}
                    >
                      <MenuItem value="direct">{tr("Directly from this device")}</MenuItem>
                      {(networks.data ?? []).map((n) => (
                        <MenuItem key={n.id} value={`vpn:${n.id}`}>
                          {tr("VPN network {name}", { name: n.label })}
                        </MenuItem>
                      ))}
                      {sshHosts.map((h) => (
                        <MenuItem key={h.id} value={`ssh:${h.id}`}>
                          {tr("Through SSH host {host}", { host: h.label || h.address })}
                        </MenuItem>
                      ))}
                      {!knownWays.has(r.way) && (
                        <MenuItem value={r.way}>
                          {item?.routes[i]?.label ?? tr("(not available here)")}
                        </MenuItem>
                      )}
                    </TextField>
                    {r.way.startsWith("ssh:") && (
                      <Tooltip
                        title={tr("Where that host connects on to. Empty: this link's host.")}
                      >
                        <TextField
                          size="small"
                          value={r.target}
                          onChange={(e) => setRoute(i, { target: e.target.value })}
                          placeholder={tr("Link's host")}
                          sx={{ flex: 1 }}
                          slotProps={{ htmlInput: { spellCheck: false } }}
                        />
                      </Tooltip>
                    )}
                    <IconButton size="small" disabled={i === 0} onClick={() => move(i, -1)}>
                      <ArrowUpwardRoundedIcon fontSize="small" />
                    </IconButton>
                    <IconButton
                      size="small"
                      disabled={i === routes.length - 1}
                      onClick={() => move(i, 1)}
                    >
                      <ArrowDownwardRoundedIcon fontSize="small" />
                    </IconButton>
                    <IconButton
                      size="small"
                      disabled={routes.length === 1}
                      onClick={() => setRoutes((rs) => rs.filter((_, j) => j !== i))}
                    >
                      <CloseRoundedIcon fontSize="small" />
                    </IconButton>
                  </Stack>
                ))}
                <Button
                  size="small"
                  startIcon={<AddRoundedIcon />}
                  disabled={routes.length >= 8}
                  onClick={() => setRoutes((rs) => [...rs, { way: "direct", target: "" }])}
                  sx={{ alignSelf: "flex-start" }}
                >
                  {tr("Add a way")}
                </Button>
              </Stack>
            </Field>
            <Field label={tr("Group")}>
              <TextField select value={group} onChange={(e) => setGroup(e.target.value)}>
                <MenuItem value="">{tr("No group")}</MenuItem>
                {(groups.data ?? []).map((g) => (
                  <MenuItem key={g.id} value={g.id}>
                    {g.label}
                  </MenuItem>
                ))}
              </TextField>
            </Field>
            <Field label={tr("Trusted certificates")}>
              <Stack spacing={1}>
                <Typography variant="body2" color="text.secondary">
                  {tr(
                    "When the device doesn't trust the site's certificate (self-signed, a private CA), the tab still opens it if its server key is listed here. Open the link and use Read certificate over SSH, or paste the certificate.",
                  )}
                </Typography>
                {pins.map((p) => (
                  <Stack key={p} direction="row" spacing={1} sx={{ alignItems: "center" }}>
                    <Typography
                      variant="body2"
                      sx={{
                        flex: 1,
                        fontFamily: "monospace",
                        fontSize: 12,
                        wordBreak: "break-all",
                      }}
                    >
                      {p}
                    </Typography>
                    <IconButton size="small" onClick={() => setPins(pins.filter((x) => x !== p))}>
                      <CloseRoundedIcon fontSize="small" />
                    </IconButton>
                  </Stack>
                ))}
                {!IS_WEB && (
                  <Stack direction="row" spacing={1} sx={{ alignItems: "flex-start" }}>
                    <TextField
                      multiline
                      minRows={2}
                      maxRows={6}
                      size="small"
                      placeholder="-----BEGIN CERTIFICATE-----"
                      value={pem}
                      onChange={(e) => setPem(e.target.value)}
                      sx={{ flex: 1 }}
                      slotProps={{ input: { sx: { fontFamily: "monospace", fontSize: 12 } } }}
                    />
                    <Button disabled={!pem.trim()} onClick={() => void checkPem()}>
                      {tr("Check certificate")}
                    </Button>
                  </Stack>
                )}
              </Stack>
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
          <Button onClick={() => onClose()}>{tr("Cancel")}</Button>
          <Button
            variant="contained"
            disabled={busy || !label.trim() || !url.trim()}
            onClick={() => void save()}
          >
            {tr("Save")}
          </Button>
        </DialogActions>
      </Dialog>
      {cert && (
        <CertDialog
          cert={cert}
          source={tr(
            "Pasted. Only trust it if you got it from the host itself, for example with: openssl s_client -connect host:port",
          )}
          onTrust={() => {
            if (!pins.includes(cert.pin)) setPins([...pins, cert.pin]);
            setPem("");
            setCert(null);
          }}
          onClose={() => setCert(null)}
        />
      )}
    </>
  );
}
