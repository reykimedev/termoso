import { useCallback, useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  IconButton,
  Stack,
  ToggleButton,
  ToggleButtonGroup,
  Tooltip,
  Typography,
} from "@mui/material";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import PauseRoundedIcon from "@mui/icons-material/PauseRounded";
import PlayArrowRoundedIcon from "@mui/icons-material/PlayArrowRounded";
import OpenInNewRoundedIcon from "@mui/icons-material/OpenInNewRounded";
import * as ipc from "@/ipc/commands";
import { errorMessage, type Dashboard, type ToolRef, type Uuid } from "@/ipc/types";
import { SearchField } from "@/components/ui";
import { tr } from "@/i18n";
import { openTerminal, patchClusterPane, setActivePane, useTerminal } from "@/terminal/store";
import { DashboardView } from "./DashboardView";
import { stateColor, stateLabel } from "./TableView";
import { ObjectDrawer, openOf, ResourcesView, type Open } from "./ResourcesView";
import { AlertsView, LogsView, PoliciesView } from "./ToolViews";
import { CopyErrorButton } from "@/components/CopyErrorButton";

type Mode = "overview" | "resources" | "policies" | "alerts" | "logs";
const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

/** Seconds between reads while the tab is on screen. */
const REFRESH_SECONDS = 5;

/**
 * A cluster's dashboard tab. Reads only while it is visible (the window shown and the pane
 * on screen), so a hidden tab costs nothing; the backend keeps one SSH connection per tab.
 */
export function ClusterPane({ paneId }: { paneId: Uuid }) {
  const pane = useTerminal((s) => s.panes[paneId]);
  const target = pane?.target.kind === "cluster" ? pane.target : null;
  const rootRef = useRef<HTMLDivElement>(null);
  const [dash, setDash] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [paused, setPaused] = useState(false);
  const [onScreen, setOnScreen] = useState(true);
  const [pageVisible, setPageVisible] = useState(!document.hidden);
  const [updated, setUpdated] = useState<Date | null>(null);
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<Mode>("overview");
  const [tools, setTools] = useState<ToolRef[]>([]);
  const [grafana, setGrafana] = useState<{
    itemId: Uuid | null;
    hostId: Uuid | null;
    scheme: string;
    port: number;
  } | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [yaml, setYaml] = useState<Open | null>(null);
  const busy = useRef(false);

  const read = useCallback(async () => {
    if (!target || busy.current) return;
    busy.current = true;
    setLoading(true);
    try {
      const d = await ipc.clusterRead(paneId, target.cluster_id);
      setDash(d);
      setError(null);
      setUpdated(new Date());
      patchClusterPane(paneId, {
        status: "connected",
        subtitle: d.source,
        message: null,
      });
    } catch (e) {
      setError(errorMessage(e));
      patchClusterPane(paneId, { status: "error", message: errorMessage(e) });
    } finally {
      busy.current = false;
      setLoading(false);
    }
  }, [paneId, target?.cluster_id]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    const io = new IntersectionObserver((entries) =>
      setOnScreen(entries.some((e) => e.isIntersecting)),
    );
    io.observe(el);
    const vis = () => setPageVisible(!document.hidden);
    document.addEventListener("visibilitychange", vis);
    return () => {
      io.disconnect();
      document.removeEventListener("visibilitychange", vis);
    };
  }, []);

  // Which tools the cluster has: once per tab, after the first read connected it.
  const toolsAsked = useRef(false);
  useEffect(() => {
    if (!target || !dash || toolsAsked.current) return;
    toolsAsked.current = true;
    ipc
      .clusterTools(paneId, target.cluster_id)
      .then((f) => setTools(f.tools))
      .catch(() => undefined);
    ipc
      .clustersList(target.vault_id ?? null)
      .then((cs) => {
        const g = cs.find((c) => c.id === target.cluster_id)?.grafana;
        setGrafana(
          g?.web_link_id || g?.host_id
            ? { itemId: g.web_link_id ?? null, hostId: g.host_id, scheme: g.scheme, port: g.port }
            : null,
        );
      })
      .catch(() => undefined);
  }, [paneId, target, dash]);
  const alertmanager = tools.find((t) => t.kind === "alertmanager");
  const victorialogs = tools.find((t) => t.kind === "victorialogs");

  const visible = onScreen && pageVisible;
  const live = visible && !paused && mode === "overview";
  useEffect(() => {
    if (!live) return;
    const first = window.setTimeout(() => void read(), 0);
    const t = window.setInterval(() => void read(), REFRESH_SECONDS * 1000);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(t);
    };
  }, [live, read]);

  if (!target) return null;
  return (
    <Box
      ref={rootRef}
      onMouseDown={() => setActivePane(paneId)}
      sx={{
        flex: 1,
        minWidth: 0,
        minHeight: 0,
        overflow: "auto",
        p: 2,
        bgcolor: "background.default",
      }}
    >
      <Stack direction="row" spacing={1.5} sx={{ mb: 2, flexWrap: "wrap", alignItems: "center" }}>
        <Typography variant="h6" noWrap>
          {target.label ?? tr("Cluster")}
        </Typography>
        {dash && (
          <Chip
            size="small"
            color={stateColor[dash.state]}
            label={stateLabel(dash.state)}
            variant="outlined"
          />
        )}
        <Typography variant="body2" color="text.secondary" noWrap sx={{ flex: 1, minWidth: 0 }}>
          {dash?.source}
          {updated && ` · ${tr("updated {time}", { time: updated.toLocaleTimeString() })}`}
          {!live && dash && ` · ${tr("live updates paused")}`}
        </Typography>
        <ToggleButtonGroup
          size="small"
          exclusive
          value={mode}
          onChange={(_e, v: Mode | null) => v && setMode(v)}
        >
          <ToggleButton value="overview">{tr("Overview")}</ToggleButton>
          <ToggleButton value="resources">{tr("Resources")}</ToggleButton>
          <ToggleButton value="policies">{tr("Policies")}</ToggleButton>
          {alertmanager && <ToggleButton value="alerts">{tr("Alerts")}</ToggleButton>}
          {victorialogs && <ToggleButton value="logs">{tr("Logs")}</ToggleButton>}
        </ToggleButtonGroup>
        {grafana && !IS_WEB && (
          <Button
            size="small"
            startIcon={<OpenInNewRoundedIcon />}
            onClick={() =>
              openTerminal(
                grafana.itemId
                  ? {
                      kind: "web",
                      item_id: grafana.itemId,
                      vault_id: target.vault_id ?? null,
                      label: "Grafana",
                    }
                  : {
                      kind: "web",
                      host_id: grafana.hostId,
                      vault_id: target.vault_id ?? null,
                      scheme: grafana.scheme,
                      port: grafana.port,
                      label: "Grafana",
                    },
              )
            }
          >
            {tr("Grafana")}
          </Button>
        )}
        <SearchField
          value={query}
          onChange={setQuery}
          width={300}
          placeholder={tr("Filter: web, ns:default, restarts:>5")}
        />
        {(mode === "overview" || mode === "alerts") && (
          <Tooltip title={paused ? tr("Resume live updates") : tr("Pause live updates")}>
            <IconButton size="small" onClick={() => setPaused((p) => !p)}>
              {paused ? <PlayArrowRoundedIcon /> : <PauseRoundedIcon />}
            </IconButton>
          </Tooltip>
        )}
        <Tooltip title={tr("Refresh")}>
          <span>
            <IconButton
              size="small"
              onClick={() => (mode === "overview" ? void read() : setReloadKey((k) => k + 1))}
              disabled={mode === "overview" && loading}
            >
              <RefreshRoundedIcon />
            </IconButton>
          </span>
        </Tooltip>
      </Stack>
      {mode === "resources" ? (
        <ResourcesView
          paneId={paneId}
          clusterId={target.cluster_id}
          query={query}
          reloadKey={reloadKey}
        />
      ) : mode === "policies" ? (
        <PoliciesView
          paneId={paneId}
          clusterId={target.cluster_id}
          query={query}
          reloadKey={reloadKey}
        />
      ) : mode === "alerts" && alertmanager ? (
        <AlertsView
          paneId={paneId}
          clusterId={target.cluster_id}
          tool={alertmanager}
          query={query}
          live={visible && !paused}
          reloadKey={reloadKey}
        />
      ) : mode === "logs" && victorialogs ? (
        <LogsView
          paneId={paneId}
          clusterId={target.cluster_id}
          tool={victorialogs}
          query={query}
          reloadKey={reloadKey}
        />
      ) : (
        <>
          {error && (
            <Alert
              severity="error"
              sx={{ mb: 2 }}
              action={
                <>
                  <CopyErrorButton color="inherit" text={error} />
                  <Button color="inherit" size="small" onClick={() => void read()}>
                    {tr("Try again")}
                  </Button>
                </>
              }
            >
              {error}
              {dash && updated && (
                <Typography variant="body2">
                  {tr("Below is what was read at {time}.", {
                    time: updated.toLocaleTimeString(),
                  })}
                </Typography>
              )}
            </Alert>
          )}
          {dash ? (
            <DashboardView
              dash={dash}
              query={query}
              yamlOf={(o) => {
                const open = openOf(o);
                return open && (() => setYaml(open));
              }}
            />
          ) : (
            !error && <Typography color="text.secondary">{tr("Loading the cluster…")}</Typography>
          )}
          <ObjectDrawer
            paneId={paneId}
            clusterId={target.cluster_id}
            open={yaml}
            onClose={() => setYaml(null)}
          />
        </>
      )}
    </Box>
  );
}
