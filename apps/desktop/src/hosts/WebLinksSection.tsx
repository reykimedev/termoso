import { useState } from "react";
import {
  Box,
  Button,
  Chip,
  IconButton,
  MenuItem,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import TravelExploreRoundedIcon from "@mui/icons-material/TravelExploreRounded";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import { errorMessage, type WebFound, type WebLink, type WebLinkOwner } from "@/ipc/types";
import { SectionCard } from "@/components/ui";
import { useSnackbar } from "@/components/Snackbar";
import { tr } from "@/i18n";

// The web links stored on one host, group or tag. Saved as they change, like
// a small list of its own, so the surrounding editor's Save is not involved.

// The browser has no way to the host to look for web UIs.
const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

const key = (o: WebLinkOwner) => ["web-links-own", o.kind, o.id] as const;

export function WebLinksSection({
  owner,
  readOnly = false,
}: {
  /** `null` while the host, group or tag is not saved yet. */
  owner: WebLinkOwner | null;
  readOnly?: boolean;
}) {
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const own = useQuery({
    queryKey: owner ? key(owner) : ["web-links-own", "none"],
    queryFn: () => (owner ? ipc.webLinksOwn(owner) : Promise.resolve([])),
    enabled: owner !== null,
  });
  // Local edits until blur; a fresh load from the store replaces them.
  const [links, setLinks] = useState<WebLink[]>([]);
  const [loadedFrom, setLoadedFrom] = useState<WebLink[] | undefined>(undefined);
  if (own.data !== loadedFrom) {
    setLoadedFrom(own.data);
    setLinks(own.data ?? []);
  }
  const [found, setFound] = useState<WebFound[] | null>(null);
  const [finding, setFinding] = useState(false);

  const save = (next: WebLink[]) => {
    if (!owner) return;
    setLinks(next);
    ipc
      .webLinksSave(owner, next)
      .then((saved) => {
        qc.setQueryData(key(owner), saved);
        void qc.invalidateQueries({ queryKey: ["hosts"] });
      })
      .catch((e: unknown) => snackbar.error(errorMessage(e)));
  };
  const patch = (i: number, p: Partial<WebLink>) =>
    setLinks((ls) => ls.map((l, j) => (j === i ? { ...l, ...p } : l)));
  const commit = () => save(links);

  const find = () => {
    if (owner?.kind !== "host") return;
    setFinding(true);
    setFound(null);
    ipc
      .webFind(owner.id)
      .then(setFound)
      .catch((e: unknown) => snackbar.error(errorMessage(e)))
      .finally(() => setFinding(false));
  };
  const has = (scheme: string, port: number) =>
    links.some((l) => l.scheme === scheme && l.port === port && !l.hidden);

  return (
    <SectionCard
      title={tr("Web links")}
      description={
        owner?.kind === "host"
          ? tr(
              "Web UIs on this host. They open in a Labterm tab, the same way the SSH connection goes.",
            )
          : tr("Web UIs every host here gets. A host can replace or hide them.")
      }
    >
      {owner === null ? (
        <Typography variant="body2" color="text.secondary">
          {tr("Save first to add web links.")}
        </Typography>
      ) : (
        <Stack spacing={1}>
          {links.map((l, i) => (
            <Stack key={i} direction="row" spacing={1} sx={{ alignItems: "center", minWidth: 0 }}>
              {l.hidden ? (
                <Typography variant="body2" sx={{ flex: 1 }} color="text.secondary">
                  {tr("Hides the inherited {scheme} {port} link", {
                    scheme: l.scheme,
                    port: String(l.port),
                  })}
                </Typography>
              ) : (
                <>
                  <TextField
                    id={`web-label-${i}`}
                    size="small"
                    label={tr("Label")}
                    value={l.label}
                    disabled={readOnly}
                    onChange={(e) => patch(i, { label: e.target.value })}
                    onBlur={commit}
                    sx={{ flex: 1.3, minWidth: 0 }}
                  />
                  <TextField
                    id={`web-scheme-${i}`}
                    select
                    size="small"
                    label={tr("Scheme")}
                    value={l.scheme}
                    disabled={readOnly}
                    onChange={(e) =>
                      save(links.map((x, j) => (j === i ? { ...x, scheme: e.target.value } : x)))
                    }
                    sx={{ width: 100 }}
                  >
                    <MenuItem value="https">https</MenuItem>
                    <MenuItem value="http">http</MenuItem>
                  </TextField>
                  <TextField
                    id={`web-port-${i}`}
                    size="small"
                    label={tr("Port")}
                    value={l.port || ""}
                    disabled={readOnly}
                    onChange={(e) =>
                      patch(i, { port: Number(e.target.value.replace(/\D/g, "")) || 0 })
                    }
                    onBlur={commit}
                    sx={{ width: 90 }}
                  />
                  <TextField
                    id={`web-path-${i}`}
                    size="small"
                    label={tr("Path")}
                    value={l.path ?? ""}
                    disabled={readOnly}
                    onChange={(e) => patch(i, { path: e.target.value })}
                    onBlur={commit}
                    sx={{ flex: 1, minWidth: 0 }}
                  />
                  <Tooltip title={tr("Through SSH, for UIs that only listen on the host itself")}>
                    <Stack direction="row" sx={{ alignItems: "center" }}>
                      <Switch
                        size="small"
                        checked={!!l.via_ssh}
                        disabled={readOnly}
                        onChange={(e) =>
                          save(
                            links.map((x, j) =>
                              j === i ? { ...x, via_ssh: e.target.checked } : x,
                            ),
                          )
                        }
                      />
                      <Typography variant="caption">SSH</Typography>
                    </Stack>
                  </Tooltip>
                </>
              )}
              {!readOnly && (
                <Tooltip title={tr("Remove")}>
                  <IconButton size="small" onClick={() => save(links.filter((_, j) => j !== i))}>
                    <CloseRoundedIcon fontSize="small" />
                  </IconButton>
                </Tooltip>
              )}
            </Stack>
          ))}
          {!readOnly && (
            <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: "wrap" }}>
              <Button
                size="small"
                startIcon={<AddRoundedIcon />}
                onClick={() =>
                  setLinks((ls) => [...ls, { label: "", scheme: "https", port: 443, path: "" }])
                }
              >
                {tr("Add link")}
              </Button>
              {owner.kind === "host" && !IS_WEB && (
                <Button
                  size="small"
                  startIcon={<TravelExploreRoundedIcon />}
                  disabled={finding}
                  onClick={find}
                >
                  {finding ? tr("Looking…") : tr("Find web UIs")}
                </Button>
              )}
            </Stack>
          )}
          {found && (
            <Box sx={{ border: 1, borderColor: "divider", borderRadius: 1, p: 1 }}>
              <Typography variant="caption" color="text.secondary">
                {found.length === 0
                  ? tr("No web UI answered on the usual ports.")
                  : tr("Found (connect and HEAD / only, no login):")}
              </Typography>
              {found.map((f) => (
                <Stack
                  key={f.port}
                  direction="row"
                  spacing={1}

                  sx={{ alignItems: "center", py: 0.5 }}
                >
                  <Chip size="small" label={f.scheme} variant="outlined" />
                  <Typography variant="body2" sx={{ flex: 1 }}>
                    {f.port} {f.label}
                  </Typography>
                  <Button
                    size="small"
                    disabled={has(f.scheme, f.port)}
                    onClick={() =>
                      save([...links, { label: f.label, scheme: f.scheme, port: f.port }])
                    }
                  >
                    {has(f.scheme, f.port) ? tr("Added") : tr("Add")}
                  </Button>
                </Stack>
              ))}
            </Box>
          )}
        </Stack>
      )}
    </SectionCard>
  );
}
