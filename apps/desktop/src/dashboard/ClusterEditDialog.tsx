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
  ToggleButton,
  ToggleButtonGroup,
  Typography,
} from "@mui/material";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import { useDefaultVault, useGroups, useHosts } from "@/ipc/hooks";
import {
  errorMessage,
  type ClusterAuth,
  type ClusterCard,
  type ClusterForm,
  type ClusterSource,
  type Uuid,
} from "@/ipc/types";
import { Field } from "@/components/ui";
import { NewItemVaultField } from "@/hosts/NewItemVaultField";
import { webItemsKey } from "@/hosts/WebItemEditDialog";
import { tr } from "@/i18n";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

export const clustersKey = ["clusters"] as const;

/**
 * Add or edit a cluster. `cluster = null` adds one, into `groupId` when given. Mount it fresh
 * for each edit.
 */
export function ClusterEditDialog({
  open,
  cluster,
  groupId: initialGroupId,
  onClose,
}: {
  open: boolean;
  cluster: ClusterCard | null;
  groupId?: Uuid | null;
  onClose: (saved?: ClusterCard) => void;
}) {
  const qc = useQueryClient();
  const defaultVault = useDefaultVault();
  const [vaultPick, setVaultId] = useState<Uuid>("");
  const [label, setLabel] = useState(cluster?.label ?? "");
  const [source, setSource] = useState<ClusterSource>(cluster?.source ?? "kubectl");
  const [hostId, setHostId] = useState<Uuid>(cluster?.host_id ?? "");
  const [context, setContext] = useState(cluster?.context ?? "");
  const [namespaces, setNamespaces] = useState((cluster?.namespaces ?? []).join(", "));
  const [server, setServer] = useState(cluster?.server ?? "");
  const [tlsName, setTlsName] = useState(cluster?.tls_server_name ?? "");
  const [ca, setCa] = useState<string | null>(null);
  const [auth, setAuth] = useState<ClusterAuth>(cluster ? cluster.auth : "token");
  const [token, setToken] = useState("");
  const [cert, setCert] = useState("");
  const [key, setKey] = useState("");
  const [transportId, setTransportId] = useState<Uuid>(cluster?.transport_id ?? "");
  const [groupId, setGroupId] = useState<Uuid>(cluster?.group_id ?? initialGroupId ?? "");
  const [notes, setNotes] = useState(cluster?.notes ?? "");
  const [alertmanager, setAlertmanager] = useState(cluster?.alertmanager ?? "");
  const [victorialogs, setVictorialogs] = useState(cluster?.victorialogs ?? "");
  const [grafana, setGrafana] = useState(
    cluster?.grafana?.web_link_id
      ? `item ${cluster.grafana.web_link_id}`
      : cluster?.grafana?.host_id
        ? `${cluster.grafana.host_id} ${cluster.grafana.scheme} ${cluster.grafana.port}`
        : "",
  );
  const [caHost, setCaHost] = useState<Uuid>(cluster?.host_id ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const vaultId = (vaultPick !== "" ? vaultPick : defaultVault.data?.id) ?? "";
  const vault = cluster?.vault_id ?? vaultId;
  const hosts = useHosts(null);
  const groups = useGroups(vault || null);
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

  // Every web link of the vault (and any still on a host), for the Grafana picker.
  const items = useQuery({
    queryKey: [...webItemsKey, vault || null],
    queryFn: () => ipc.webItemsList(vault || null),
    enabled: open,
  });
  const webLinks = useMemo(
    () => [
      ...(items.data ?? []).map((w) => ({ value: `item ${w.id}`, label: w.label })),
      ...(hosts.data ?? []).flatMap((h) =>
        (h.webLinks ?? []).map((l) => ({
          value: `${h.id} ${l.scheme} ${l.port}`,
          label: `${h.label || h.address} · ${l.label || `${l.scheme} ${l.port}`}`,
        })),
      ),
    ],
    [items.data, hosts.data],
  );

  const readCa = async () => {
    if (!caHost) return;
    setBusy(true);
    setError(null);
    try {
      setCa(await ipc.clusterReadCa(caHost));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    const form: ClusterForm = {
      id: cluster?.id ?? null,
      vault_id: cluster ? null : vaultId || null,
      label,
      source,
      server,
      tls_server_name: tlsName || null,
      ca_pem: ca,
      auth: source === "api" ? auth : "",
      token: auth === "token" && token ? token : null,
      client_cert_pem: auth === "client_cert" && cert ? cert : null,
      client_key_pem: auth === "client_cert" && key ? key : null,
      host_id: hostId || null,
      transport_id: transportId || null,
      context: context || null,
      namespaces: namespaces
        .split(/[\s,]+/)
        .map((n) => n.trim())
        .filter(Boolean),
      group_id: groupId || null,
      tag_ids: cluster?.tag_ids ?? [],
      icon: cluster?.icon ?? null,
      color: cluster?.color ?? null,
      notes,
      alertmanager,
      victorialogs,
      grafana: (() => {
        const [host, scheme, port] = grafana.split(" ");
        if (host === "item" && scheme)
          return { web_link_id: scheme, host_id: null, scheme: "", port: 0 };
        return host && scheme && port
          ? { host_id: host, scheme, port: Number(port) }
          : { host_id: null, scheme: "", port: 0 };
      })(),
    };
    try {
      const saved = await ipc.clusterSave(form);
      await qc.invalidateQueries({ queryKey: clustersKey });
      onClose(saved);
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  };

  const hostSelect = (value: Uuid, onChange: (v: Uuid) => void, empty?: string) => (
    <TextField select value={value} onChange={(e) => onChange(e.target.value)}>
      {empty !== undefined && <MenuItem value="">{empty}</MenuItem>}
      {sshHosts.map((h) => (
        <MenuItem key={h.id} value={h.id}>
          {h.label || h.address}
        </MenuItem>
      ))}
    </TextField>
  );

  return (
    <Dialog open={open} onClose={busy ? undefined : () => onClose()} maxWidth="sm" fullWidth>
      <DialogTitle>{cluster ? tr("Edit cluster") : tr("New cluster")}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          {!cluster && <NewItemVaultField value={vaultId} onChange={setVaultId} />}
          <Field label={tr("Name")}>
            <TextField value={label} onChange={(e) => setLabel(e.target.value)} autoFocus />
          </Field>
          <Field label={tr("Read through")}>
            <ToggleButtonGroup
              exclusive
              size="small"
              value={source}
              onChange={(_e, v: ClusterSource | null) => v && setSource(v)}
            >
              <ToggleButton value="kubectl">{tr("kubectl on an SSH host")}</ToggleButton>
              <ToggleButton value="api">{tr("API server")}</ToggleButton>
            </ToggleButtonGroup>
          </Field>
          {source === "kubectl" ? (
            <>
              <Typography variant="body2" color="text.secondary">
                {tr(
                  "Labterm runs read-only kubectl get commands on this host with its own kubeconfig. No credential is stored in Labterm.",
                )}
              </Typography>
              <Field label={tr("SSH host")}>{hostSelect(hostId, setHostId)}</Field>
              <Field label={tr("Context")}>
                <TextField
                  value={context}
                  onChange={(e) => setContext(e.target.value)}
                  placeholder={tr("The host's current context")}
                />
              </Field>
            </>
          ) : (
            <>
              <Field label={tr("API server")}>
                <TextField
                  value={server}
                  onChange={(e) => setServer(e.target.value)}
                  placeholder="https://k8s.example.com:6443"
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
              <Field label={tr("Cluster CA")}>
                <Stack spacing={1}>
                  <Typography variant="body2" color="text.secondary">
                    {ca !== null
                      ? tr("A new CA will be pinned when you save.")
                      : cluster?.has_ca
                        ? tr("A CA is pinned. Paste or read a new one to replace it.")
                        : tr(
                            "Pin the CA the API server's certificate must chain to. Labterm never trusts a cluster on first use.",
                          )}
                  </Typography>
                  <TextField
                    multiline
                    minRows={3}
                    maxRows={8}
                    value={ca ?? ""}
                    onChange={(e) => setCa(e.target.value)}
                    placeholder="-----BEGIN CERTIFICATE-----"
                    sx={{ "& textarea": { fontFamily: "monospace", fontSize: 12 } }}
                  />
                  <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                    <Typography variant="body2" sx={{ flexShrink: 0 }}>
                      {tr("Read over SSH from")}
                    </Typography>
                    {hostSelect(caHost, setCaHost, tr("Pick a control-plane node"))}
                    <Button onClick={() => void readCa()} disabled={!caHost || busy}>
                      {tr("Read CA")}
                    </Button>
                  </Stack>
                </Stack>
              </Field>
              <Field label={tr("TLS server name")}>
                <TextField
                  value={tlsName}
                  onChange={(e) => setTlsName(e.target.value)}
                  placeholder={tr("Only when the certificate names another host")}
                />
              </Field>
              <Field label={tr("Sign in with")}>
                <TextField
                  select
                  value={auth}
                  onChange={(e) => setAuth(e.target.value as ClusterAuth)}
                >
                  <MenuItem value="token">{tr("Token")}</MenuItem>
                  <MenuItem value="client_cert">{tr("Client certificate")}</MenuItem>
                  <MenuItem value="">{tr("Not set yet")}</MenuItem>
                </TextField>
              </Field>
              {auth === "token" && (
                <Field label={tr("Token")}>
                  <TextField
                    type="password"
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    placeholder={cluster?.has_token ? tr("Saved; type to replace") : ""}
                  />
                </Field>
              )}
              {auth === "client_cert" && (
                <>
                  <Field label={tr("Client certificate")}>
                    <TextField
                      multiline
                      minRows={2}
                      maxRows={6}
                      value={cert}
                      onChange={(e) => setCert(e.target.value)}
                      placeholder={
                        cluster?.has_client_cert
                          ? tr("Saved; paste to replace")
                          : "-----BEGIN CERTIFICATE-----"
                      }
                      sx={{ "& textarea": { fontFamily: "monospace", fontSize: 12 } }}
                    />
                  </Field>
                  <Field label={tr("Client key")}>
                    <TextField
                      multiline
                      minRows={2}
                      maxRows={6}
                      value={key}
                      onChange={(e) => setKey(e.target.value)}
                      placeholder={
                        cluster?.has_client_cert
                          ? tr("Saved; paste to replace")
                          : "-----BEGIN PRIVATE KEY-----"
                      }
                      sx={{ "& textarea": { fontFamily: "monospace", fontSize: 12 } }}
                    />
                  </Field>
                </>
              )}
            </>
          )}
          <Field label={tr("Namespaces")}>
            <TextField
              value={namespaces}
              onChange={(e) => setNamespaces(e.target.value)}
              placeholder={tr("All namespaces")}
              helperText={tr("Comma-separated. Limit large clusters to the namespaces you need.")}
            />
          </Field>
          <Typography variant="subtitle2" sx={{ pt: 1 }}>
            {tr("Monitoring")}
          </Typography>
          <Field label={tr("Alertmanager")}>
            <TextField
              value={alertmanager}
              onChange={(e) => setAlertmanager(e.target.value)}
              placeholder={tr("Found by name")}
              helperText={tr(
                "namespace/service:port, like monitoring/alertmanager:9093; off to hide it. Read through the API server's service proxy.",
              )}
              slotProps={{ htmlInput: { spellCheck: false } }}
            />
          </Field>
          <Field label={tr("VictoriaLogs")}>
            <TextField
              value={victorialogs}
              onChange={(e) => setVictorialogs(e.target.value)}
              placeholder={tr("Found by name")}
              helperText={tr("Like logs/victoria-logs:9428; off to hide it.")}
              slotProps={{ htmlInput: { spellCheck: false } }}
            />
          </Field>
          <Field label={tr("Grafana")}>
            <TextField
              select
              value={grafana}
              onChange={(e) => setGrafana(e.target.value)}
              helperText={tr("A web link; opens in a browser tab.")}
              slotProps={{ select: { displayEmpty: true } }}
            >
              <MenuItem value="">{tr("None")}</MenuItem>
              {grafana && !webLinks.some((l) => l.value === grafana) && (
                <MenuItem value={grafana}>{tr("(a link that is gone)")}</MenuItem>
              )}
              {webLinks.map((l) => (
                <MenuItem key={l.value} value={l.value}>
                  {l.label}
                </MenuItem>
              ))}
            </TextField>
          </Field>
          <Field label={tr("Group")}>
            <TextField select value={groupId} onChange={(e) => setGroupId(e.target.value)}>
              <MenuItem value="">{tr("No group")}</MenuItem>
              {(groups.data ?? []).map((g) => (
                <MenuItem key={g.id} value={g.id}>
                  {g.label}
                </MenuItem>
              ))}
            </TextField>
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
        <Button variant="contained" onClick={() => void save()} disabled={busy}>
          {tr("Save")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
