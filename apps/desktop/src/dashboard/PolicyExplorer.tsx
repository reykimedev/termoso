import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Autocomplete,
  MenuItem,
  Stack,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
  Typography,
} from "@mui/material";
import * as ipc from "@/ipc/commands";
import {
  errorMessage,
  type Dashboard,
  type PolicyDirection,
  type PolicySource,
  type PolicySourceOptions,
  type Uuid,
} from "@/ipc/types";
import { tr } from "@/i18n";
import { DashboardView } from "./DashboardView";

type Pick = "pod" | "namespace" | "selector";

/** The source as picked, or null while it is incomplete. */
function sourceOf(pick: Pick, pod: string | null, ns: string | null, sel: string, selNs: string) {
  if (pick === "pod") {
    const slash = pod?.indexOf("/") ?? -1;
    if (!pod || slash < 0) return null;
    return { kind: "pod", namespace: pod.slice(0, slash), name: pod.slice(slash + 1) } as const;
  }
  if (pick === "namespace") return ns ? ({ kind: "namespace", namespace: ns } as const) : null;
  const s = sel.trim();
  if (!s) return null;
  return selNs
    ? ({ kind: "selector", namespace: selNs, selector: s } as const)
    : ({ kind: "selector", selector: s } as const);
}

/**
 * "What can this reach?": pick a pod, a namespace or a label selector and see which pods it
 * may connect to on which ports, which are blocked and by what, and what outside the cluster
 * it may reach. Or turn it round: who may connect to it. Works on the Policies view's last
 * read (labterm_dash::reach), so changing the source answers at once.
 */
export function PolicyExplorer({
  paneId,
  query,
  readKey,
}: {
  paneId: Uuid;
  query: string;
  /** Changes after each Policies read, so the picker reloads its options. */
  readKey: number;
}) {
  const [options, setOptions] = useState<PolicySourceOptions | null>(null);
  const [pick, setPick] = useState<Pick>("selector");
  const [pod, setPod] = useState<string | null>(null);
  const [ns, setNs] = useState<string | null>(null);
  const [sel, setSel] = useState("");
  const [selNs, setSelNs] = useState("");
  const [direction, setDirection] = useState<PolicyDirection>("outgoing");
  const [result, setResult] = useState<{ key: string; dash?: Dashboard; error?: string } | null>(
    null,
  );

  useEffect(() => {
    let gone = false;
    ipc
      .clusterPolicySources(paneId)
      .then((o) => !gone && setOptions(o))
      .catch(() => !gone && setOptions(null));
    return () => {
      gone = true;
    };
  }, [paneId, readKey]);

  const source: PolicySource | null = useMemo(
    () => sourceOf(pick, pod, ns, sel, selNs),
    [pick, pod, ns, sel, selNs],
  );
  const key = source ? `${JSON.stringify(source)} ${direction} ${readKey}` : "";

  useEffect(() => {
    if (!source) return;
    let gone = false;
    // Typing a selector asks once the typing pauses.
    const t = window.setTimeout(
      () => {
        ipc
          .clusterPolicyReach(paneId, source, direction)
          .then((dash) => !gone && setResult({ key, dash }))
          .catch((e: unknown) => !gone && setResult({ key, error: errorMessage(e) }));
      },
      source.kind === "selector" ? 300 : 0,
    );
    return () => {
      gone = true;
      window.clearTimeout(t);
    };
  }, [paneId, source, direction, key]);

  const shown = source && result?.key === key ? result : null;
  return (
    <Stack spacing={1.5}>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap", rowGap: 1 }}>
        <TextField
          select
          size="small"
          label={tr("Source")}
          value={pick}
          onChange={(e) => setPick(e.target.value as Pick)}
          sx={{ width: 150 }}
        >
          <MenuItem value="selector">{tr("Labels")}</MenuItem>
          <MenuItem value="namespace">{tr("Namespace")}</MenuItem>
          <MenuItem value="pod">{tr("Pod")}</MenuItem>
        </TextField>
        {pick === "pod" && (
          <Autocomplete
            size="small"
            options={options?.pods ?? []}
            value={pod}
            onChange={(_e, v) => setPod(v)}
            renderInput={(p) => <TextField {...p} label={tr("Pod")} />}
            sx={{ width: 360 }}
          />
        )}
        {pick === "namespace" && (
          <Autocomplete
            size="small"
            options={options?.namespaces ?? []}
            value={ns}
            onChange={(_e, v) => setNs(v)}
            renderInput={(p) => <TextField {...p} label={tr("Namespace")} />}
            sx={{ width: 280 }}
          />
        )}
        {pick === "selector" && (
          <>
            <Autocomplete
              size="small"
              freeSolo
              options={options?.labels ?? []}
              inputValue={sel}
              onInputChange={(_e, v) => setSel(v)}
              renderInput={(p) => (
                <TextField
                  {...p}
                  label={tr("Label selector")}
                  placeholder={tr("app=web, tier!=db, env in (prod,stage)")}
                />
              )}
              sx={{ width: 360 }}
            />
            <TextField
              select
              size="small"
              label={tr("In namespace")}
              value={selNs}
              onChange={(e) => setSelNs(e.target.value)}
              slotProps={{ inputLabel: { shrink: true }, select: { displayEmpty: true } }}
              sx={{ width: 200 }}
            >
              <MenuItem value="">{tr("All namespaces")}</MenuItem>
              {(options?.namespaces ?? []).map((n) => (
                <MenuItem key={n} value={n}>
                  {n}
                </MenuItem>
              ))}
            </TextField>
          </>
        )}
        <ToggleButtonGroup
          exclusive
          size="small"
          value={direction}
          onChange={(_e, v: PolicyDirection | null) => v && setDirection(v)}
        >
          <ToggleButton value="outgoing">{tr("What it can reach")}</ToggleButton>
          <ToggleButton value="incoming">{tr("Who can reach it")}</ToggleButton>
        </ToggleButtonGroup>
      </Stack>
      {!source ? (
        <Typography color="text.secondary">
          {tr(
            "Pick a pod, a namespace or a label selector to see which pods it may connect to, on which ports, and which policies allow or block it.",
          )}
        </Typography>
      ) : shown?.error ? (
        <Alert severity="warning">{shown.error}</Alert>
      ) : shown?.dash ? (
        <DashboardView dash={shown.dash} query={query} />
      ) : (
        <Typography color="text.secondary">{tr("Working it out…")}</Typography>
      )}
    </Stack>
  );
}
