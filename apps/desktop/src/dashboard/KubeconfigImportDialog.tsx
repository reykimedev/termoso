import { useRef, useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import { useDefaultVault } from "@/ipc/hooks";
import { errorMessage, type KubeCandidate, type Uuid } from "@/ipc/types";
import { NewItemVaultField } from "@/hosts/NewItemVaultField";
import { tr } from "@/i18n";
import { clustersKey } from "./ClusterEditDialog";

/** Paste or pick a kubeconfig, choose contexts, save them as clusters. Nothing in it runs.
 * Mount it fresh each time it opens. */
export function KubeconfigImportDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const defaultVault = useDefaultVault();
  const fileRef = useRef<HTMLInputElement>(null);
  const [vaultPick, setVaultId] = useState<Uuid>("");
  const vaultId = (vaultPick !== "" ? vaultPick : defaultVault.data?.id) ?? "";
  const [text, setText] = useState("");
  const [found, setFound] = useState<KubeCandidate[] | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const read = async (t: string) => {
    setError(null);
    try {
      const c = await ipc.clusterImportParse(t);
      setFound(c);
      setPicked(
        new Set(c.filter((x) => x.auth.kind !== "unsupported" || x.current).map((x) => x.context)),
      );
    } catch (e) {
      setFound(null);
      setError(errorMessage(e));
    }
  };

  const save = async () => {
    if (!found) return;
    setBusy(true);
    try {
      await ipc.clusterImport(
        vaultId || null,
        null,
        found.filter((c) => picked.has(c.context)),
      );
      await qc.invalidateQueries({ queryKey: clustersKey });
      onClose();
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={busy ? undefined : onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{tr("Import kubeconfig")}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <NewItemVaultField value={vaultId} onChange={setVaultId} />
          {!found ? (
            <>
              <Typography variant="body2" color="text.secondary">
                {tr(
                  "Each context becomes a cluster with its API server, pinned CA and token or client certificate. Sign-in programs (exec plugins) are listed but never run.",
                )}
              </Typography>
              <TextField
                multiline
                minRows={8}
                maxRows={16}
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder="apiVersion: v1&#10;kind: Config&#10;clusters: …"
                sx={{ "& textarea": { fontFamily: "monospace", fontSize: 12 } }}
              />
              <Stack direction="row" spacing={1}>
                <Button onClick={() => fileRef.current?.click()}>{tr("Choose file…")}</Button>
                <input
                  ref={fileRef}
                  type="file"
                  hidden
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (!f) return;
                    void f.text().then((t) => {
                      setText(t);
                      void read(t);
                    });
                    e.target.value = "";
                  }}
                />
              </Stack>
            </>
          ) : (
            <List dense>
              {found.map((c) => (
                <ListItem key={c.context} disableGutters alignItems="flex-start">
                  <ListItemIcon sx={{ minWidth: 40 }}>
                    <Checkbox
                      edge="start"
                      checked={picked.has(c.context)}
                      onChange={(e) =>
                        setPicked((p) => {
                          const n = new Set(p);
                          if (e.target.checked) n.add(c.context);
                          else n.delete(c.context);
                          return n;
                        })
                      }
                    />
                  </ListItemIcon>
                  <ListItemText
                    primary={c.current ? `${c.context} (${tr("current")})` : c.context}
                    secondary={
                      <>
                        {c.server}
                        {" · "}
                        {c.auth.kind === "token"
                          ? tr("token")
                          : c.auth.kind === "client_cert"
                            ? tr("client certificate")
                            : c.auth.reason}
                        {c.warnings.map((w, i) => (
                          <Typography
                            key={i}
                            component="span"
                            variant="caption"
                            sx={{ display: "block", color: "warning.main" }}
                          >
                            {w}
                          </Typography>
                        ))}
                      </>
                    }
                  />
                </ListItem>
              ))}
            </List>
          )}
          {error && <Alert severity="error">{error}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={busy}>
          {tr("Cancel")}
        </Button>
        {found ? (
          <Button
            variant="contained"
            onClick={() => void save()}
            disabled={busy || picked.size === 0}
          >
            {tr("Import {count}", { count: picked.size })}
          </Button>
        ) : (
          <Button variant="contained" onClick={() => void read(text)} disabled={!text.trim()}>
            {tr("Read contexts")}
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}
