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
import * as ipc from "@/ipc/commands";
import { errorMessage, type Dashboard, type Uuid } from "@/ipc/types";
import { SearchField } from "@/components/ui";
import { tr } from "@/i18n";
import { patchClusterPane, setActivePane, useTerminal } from "@/terminal/store";
import { DashboardView, stateColor, stateLabel } from "./DashboardView";
import { ResourcesView } from "./ResourcesView";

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
  const [mode, setMode] = useState<"overview" | "resources">("overview");
  const [reloadKey, setReloadKey] = useState(0);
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

  const live = onScreen && pageVisible && !paused && mode === "overview";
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
          {!live && dash && ` · ${tr("paused")}`}
        </Typography>
        <ToggleButtonGroup
          size="small"
          exclusive
          value={mode}
          onChange={(_e, v: "overview" | "resources" | null) => v && setMode(v)}
        >
          <ToggleButton value="overview">{tr("Overview")}</ToggleButton>
          <ToggleButton value="resources">{tr("Resources")}</ToggleButton>
        </ToggleButtonGroup>
        <SearchField value={query} onChange={setQuery} placeholder={tr("Filter")} />
        {mode === "overview" && (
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
      ) : (
        <>
          {error && (
            <Alert
              severity="error"
              sx={{ mb: 2 }}
              action={
                <Button color="inherit" size="small" onClick={() => void read()}>
                  {tr("Retry")}
                </Button>
              }
            >
              {error}
            </Alert>
          )}
          {dash ? (
            <DashboardView dash={dash} query={query} />
          ) : (
            !error && <Typography color="text.secondary">{tr("Reading the cluster…")}</Typography>
          )}
        </>
      )}
    </Box>
  );
}
