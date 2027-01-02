import { useCallback, useEffect, useRef, useState } from "react";
import { Alert, Box, Button, Chip, IconButton, Stack, Tooltip, Typography } from "@mui/material";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import PauseRoundedIcon from "@mui/icons-material/PauseRounded";
import PlayArrowRoundedIcon from "@mui/icons-material/PlayArrowRounded";
import * as ipc from "@/ipc/commands";
import { errorMessage, type Dashboard, type Uuid } from "@/ipc/types";
import { SearchField } from "@/components/ui";
import { tr } from "@/i18n";
import { patchClusterPane, setActivePane, useTerminal } from "@/terminal/store";
import { DashboardView } from "./DashboardView";
import { stateColor, stateLabel } from "./TableView";
import { CopyErrorButton } from "@/components/CopyErrorButton";

/** Seconds between reads while the tab is on screen (container stats take a moment). */
const REFRESH_SECONDS = 15;

/**
 * A host's Docker dashboard tab: containers and Compose stacks, read-only. Reads only while
 * visible; the backend keeps one SSH connection per tab.
 */
export function DockerPane({ paneId }: { paneId: Uuid }) {
  const pane = useTerminal((s) => s.panes[paneId]);
  const target = pane?.target.kind === "docker" ? pane.target : null;
  const rootRef = useRef<HTMLDivElement>(null);
  const [dash, setDash] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [paused, setPaused] = useState(false);
  const [onScreen, setOnScreen] = useState(true);
  const [pageVisible, setPageVisible] = useState(!document.hidden);
  const [updated, setUpdated] = useState<Date | null>(null);
  const [query, setQuery] = useState("");
  const busy = useRef(false);

  const read = useCallback(async () => {
    if (!target || busy.current) return;
    busy.current = true;
    setLoading(true);
    try {
      const d = await ipc.dockerRead(paneId, target.host_id);
      setDash(d);
      setError(null);
      setUpdated(new Date());
      patchClusterPane(paneId, { status: "connected", subtitle: d.source, message: null });
    } catch (e) {
      setError(errorMessage(e));
      patchClusterPane(paneId, { status: "error", message: errorMessage(e) });
    } finally {
      busy.current = false;
      setLoading(false);
    }
  }, [paneId, target?.host_id]); // eslint-disable-line react-hooks/exhaustive-deps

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

  const live = onScreen && pageVisible && !paused;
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
          {target.label ?? tr("Docker")}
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
        <SearchField
          value={query}
          onChange={setQuery}
          placeholder={tr("Filter rows: web, stack:shop, -exited")}
        />
        <Tooltip title={paused ? tr("Resume live updates") : tr("Pause live updates")}>
          <IconButton size="small" onClick={() => setPaused((p) => !p)}>
            {paused ? <PlayArrowRoundedIcon /> : <PauseRoundedIcon />}
          </IconButton>
        </Tooltip>
        <Tooltip title={tr("Refresh")}>
          <span>
            <IconButton size="small" onClick={() => void read()} disabled={loading}>
              <RefreshRoundedIcon />
            </IconButton>
          </span>
        </Tooltip>
      </Stack>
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
        </Alert>
      )}
      {dash ? (
        <DashboardView dash={dash} query={query} />
      ) : (
        !error && <Typography color="text.secondary">{tr("Loading Docker…")}</Typography>
      )}
    </Box>
  );
}
