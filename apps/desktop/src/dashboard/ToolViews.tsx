import { useCallback, useEffect, useRef, useState } from "react";
import {
  Alert,
  Button,
  MenuItem,
  Stack,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
  Typography,
} from "@mui/material";
import * as ipc from "@/ipc/commands";
import { errorMessage, type Dashboard, type ToolRef, type Uuid } from "@/ipc/types";
import { tr } from "@/i18n";
import { DashboardView } from "./DashboardView";
import { PolicyExplorer } from "./PolicyExplorer";
import { CopyErrorButton } from "@/components/CopyErrorButton";

/**
 * Network policies (what each pod may reach and be reached from) and Kyverno policies and
 * reports. Read once when shown and on Refresh: policies change rarely.
 */
export function PoliciesView({
  paneId,
  clusterId,
  query,
  reloadKey,
}: {
  paneId: Uuid;
  clusterId: Uuid;
  query: string;
  reloadKey: number;
}) {
  const [dash, setDash] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tries, setTries] = useState(0);
  const [mode, setMode] = useState<"overview" | "explorer">("overview");
  // Counts finished reads, so the explorer picks up the new one.
  const [reads, setReads] = useState(0);

  useEffect(() => {
    let gone = false;
    ipc
      .clusterPolicies(paneId, clusterId)
      .then((d) => {
        if (gone) return;
        setDash(d);
        setError(null);
        setReads((n) => n + 1);
      })
      .catch((e: unknown) => {
        if (!gone) setError(errorMessage(e));
      });
    return () => {
      gone = true;
    };
  }, [paneId, clusterId, reloadKey, tries]);

  return (
    <Stack spacing={1.5}>
      {error && (
        <Alert
          severity="error"
          action={
            <>
              <CopyErrorButton color="inherit" text={error} />
              <Button color="inherit" size="small" onClick={() => setTries((t) => t + 1)}>
                {tr("Try again")}
              </Button>
            </>
          }
        >
          {error}
        </Alert>
      )}
      {dash ? (
        <>
          <Stack direction="row" spacing={1.5} sx={{ alignItems: "center" }}>
            <ToggleButtonGroup
              exclusive
              size="small"
              value={mode}
              onChange={(_e, v: "overview" | "explorer" | null) => v && setMode(v)}
            >
              <ToggleButton value="overview">{tr("All policies")}</ToggleButton>
              <ToggleButton value="explorer">{tr("Explore reach")}</ToggleButton>
            </ToggleButtonGroup>
            <Typography variant="body2" color="text.secondary">
              {dash.source}
            </Typography>
          </Stack>
          {mode === "explorer" ? (
            <PolicyExplorer paneId={paneId} query={query} readKey={reads} />
          ) : (
            <DashboardView dash={dash} query={query} />
          )}
        </>
      ) : (
        !error && <Typography color="text.secondary">{tr("Loading policies…")}</Typography>
      )}
    </Stack>
  );
}

/** Seconds between alert reads while the Alerts view is on screen. */
const ALERTS_SECONDS = 30;

/** Firing alerts from the cluster's Alertmanager, read every 30 seconds while `live`. */
export function AlertsView({
  paneId,
  clusterId,
  tool,
  query,
  live,
  reloadKey,
}: {
  paneId: Uuid;
  clusterId: Uuid;
  tool: ToolRef;
  query: string;
  live: boolean;
  reloadKey: number;
}) {
  const [dash, setDash] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const busy = useRef(false);

  const read = useCallback(async () => {
    if (busy.current) return;
    busy.current = true;
    try {
      setDash(await ipc.clusterAlerts(paneId, clusterId, tool));
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      busy.current = false;
    }
  }, [paneId, clusterId, tool]);

  useEffect(() => {
    if (!live) return;
    const first = window.setTimeout(() => void read(), 0);
    const t = window.setInterval(() => void read(), ALERTS_SECONDS * 1000);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(t);
    };
  }, [live, read, reloadKey]);

  return (
    <Stack spacing={1.5}>
      {error && (
        <Alert
          severity="error"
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
        <>
          <Typography variant="body2" color="text.secondary">
            {dash.source}
          </Typography>
          <DashboardView dash={dash} query={query} />
        </>
      ) : (
        !error && <Typography color="text.secondary">{tr("Loading alerts…")}</Typography>
      )}
    </Stack>
  );
}

const RANGES = ["5m", "15m", "1h", "6h", "24h", "7d"];

/** A LogsQL query on the cluster's VictoriaLogs; runs when asked, newest lines first. */
export function LogsView({
  paneId,
  clusterId,
  tool,
  query,
  reloadKey,
}: {
  paneId: Uuid;
  clusterId: Uuid;
  tool: ToolRef;
  query: string;
  reloadKey: number;
}) {
  const [logsql, setLogsql] = useState("");
  const [range, setRange] = useState("15m");
  const [dash, setDash] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const asked = useRef({ query: "", range: "15m" });

  const run = useCallback(async () => {
    setRunning(true);
    try {
      setDash(await ipc.clusterLogs(paneId, clusterId, { tool, ...asked.current }));
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setRunning(false);
    }
  }, [paneId, clusterId, tool]);

  // The first query runs on open; the header's refresh runs the last one again.
  useEffect(() => {
    const t = window.setTimeout(() => void run(), 0);
    return () => window.clearTimeout(t);
  }, [run, reloadKey]);

  const submit = () => {
    asked.current = { query: logsql, range };
    void run();
  };

  return (
    <Stack spacing={1.5}>
      <Stack
        direction="row"
        spacing={1}
        component="form"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
        sx={{ alignItems: "center" }}
      >
        <TextField
          size="small"
          fullWidth
          value={logsql}
          onChange={(e) => setLogsql(e.target.value)}
          placeholder={tr('LogsQL, e.g. kubernetes.pod_name:"web-1" error')}
          slotProps={{ htmlInput: { spellCheck: false, style: { fontFamily: "monospace" } } }}
        />
        <TextField
          select
          size="small"
          value={range}
          onChange={(e) => setRange(e.target.value)}
          sx={{ width: 110, flexShrink: 0 }}
          aria-label={tr("Time range")}
        >
          {RANGES.map((r) => (
            <MenuItem key={r} value={r}>
              {tr("last {range}", { range: r })}
            </MenuItem>
          ))}
        </TextField>
        <Button type="submit" variant="contained" disabled={running} sx={{ flexShrink: 0 }}>
          {tr("Run")}
        </Button>
      </Stack>
      {error && <Alert severity="error">{error}</Alert>}
      {dash ? (
        <>
          <Typography variant="body2" color="text.secondary">
            {dash.source}
            {running && ` · ${tr("loading…")}`}
          </Typography>
          <DashboardView dash={dash} query={query} />
        </>
      ) : (
        !error && <Typography color="text.secondary">{tr("Loading logs…")}</Typography>
      )}
    </Stack>
  );
}
