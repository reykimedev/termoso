import { Fragment, useState } from "react";
import {
  Alert,
  AlertTitle,
  Box,
  Breadcrumbs,
  Button,
  Chip,
  Link,
  Stack,
  Typography,
} from "@mui/material";
import ArrowBackRoundedIcon from "@mui/icons-material/ArrowBackRounded";
import type { Dashboard } from "@/ipc/types";
import { tr } from "@/i18n";
import { objectLabel, stateColor, stateLabel, TableTabs, TableView } from "./TableView";
import { objectRow, parseObject, relatedTables } from "./tableFilter";

const MAX_SPELLED_OUT = 3;

/**
 * One object (a workload, pod, node, namespace, ...) from the dashboard's last read: its facts,
 * its problems, and the rows of every table that belong to it. It updates with the dashboard.
 */
export function ObjectPage({
  dash,
  path,
  query,
  onPath,
  onYaml,
}: {
  dash: Dashboard;
  /** The objects opened one from the other; the last one is shown. */
  path: string[];
  query: string;
  onPath: (path: string[]) => void;
  /** Shows the object's YAML, where it can be read. */
  onYaml?: () => void;
}) {
  const [tab, setTab] = useState<string | null>(null);
  const object = path[path.length - 1] ?? "";
  const { kind, namespace, name } = parseObject(object);
  const found = objectRow(dash, object);
  const related = relatedTables(dash, object);
  const problemTable = related.find((t) => t.id === "problems");
  // A few problems are spelled out above the facts; many (a busy namespace) are a table.
  const problems =
    (problemTable?.rows.length ?? 0) <= MAX_SPELLED_OUT ? (problemTable?.rows ?? []) : [];
  const titleCol = problemTable?.columns.findIndex((c) => c.id === "problem") ?? -1;
  const tables = related.filter((t) => t.id !== "problems" || problems.length === 0);
  const index = Math.max(
    0,
    tables.findIndex((t) => t.id === tab),
  );
  const table = tables[index];
  const open = (o: string) => {
    // Going back to an object that is already on the path shortens it instead of looping.
    const at = path.indexOf(o);
    onPath(at >= 0 ? path.slice(0, at + 1) : [...path, o]);
  };
  const facts = found
    ? [
        ...found.table.columns
          .map((c, i) => ({ label: c.label, value: found.row.cells[i]?.text ?? "", id: c.id }))
          .filter((f) => f.value && f.id !== "name" && f.id !== "namespace"),
        ...(found.row.details ?? []),
      ]
    : [];
  return (
    <Stack spacing={2} className="labterm-selectable" sx={{ minWidth: 0 }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
        <Button
          size="small"
          startIcon={<ArrowBackRoundedIcon />}
          onClick={() => onPath(path.slice(0, -1))}
        >
          {tr("Back")}
        </Button>
        <Breadcrumbs>
          <Link component="button" underline="hover" onClick={() => onPath([])}>
            {tr("Overview")}
          </Link>
          {path.slice(0, -1).map((o, i) => (
            <Link
              key={o}
              component="button"
              underline="hover"
              onClick={() => onPath(path.slice(0, i + 1))}
            >
              {objectLabel(o)}
            </Link>
          ))}
          <Typography color="text.primary">{objectLabel(object)}</Typography>
        </Breadcrumbs>
      </Stack>
      <Stack direction="row" spacing={1.5} sx={{ alignItems: "center", flexWrap: "wrap" }}>
        <Typography variant="h6" sx={{ wordBreak: "break-all" }}>
          {name}
        </Typography>
        <Typography color="text.secondary">
          {namespace ? tr("{kind} in {namespace}", { kind, namespace }) : kind}
        </Typography>
        {found && (
          <Chip
            size="small"
            variant="outlined"
            color={stateColor[found.row.state]}
            label={stateLabel(found.row.state)}
          />
        )}
        {(found?.row.related ?? []).map((o) => (
          <Chip key={o} size="small" label={objectLabel(o)} onClick={() => open(o)} />
        ))}
        <Box sx={{ flex: 1 }} />
        {onYaml && (
          <Button size="small" onClick={onYaml}>
            {tr("YAML")}
          </Button>
        )}
      </Stack>
      {problems.map((p) => (
        <Alert
          key={p.id}
          severity={p.state === "failing" ? "error" : "warning"}
          variant="outlined"
          action={
            p.object && p.object !== object ? (
              <Button color="inherit" size="small" onClick={() => p.object && open(p.object)}>
                {objectLabel(p.object)}
              </Button>
            ) : undefined
          }
        >
          <AlertTitle>{p.cells[titleCol]?.text}</AlertTitle>
          {(p.details ?? []).map((d, i) => (
            <Typography key={i} variant="body2" sx={{ wordBreak: "break-word" }}>
              {d.label === "Details" ? d.value : `${d.label}: ${d.value}`}
            </Typography>
          ))}
        </Alert>
      ))}
      {!found && (
        <Typography color="text.secondary">
          {tables.length > 0
            ? tr("The overview does not read this object itself. This is what mentions it.")
            : tr("The cluster no longer has this object.")}
        </Typography>
      )}
      {facts.length > 0 && (
        <Box
          component="dl"
          sx={{
            display: "grid",
            gridTemplateColumns: "max-content 1fr",
            columnGap: 2,
            rowGap: 0.5,
            m: 0,
            "& dt": { color: "text.secondary" },
            "& dd": { m: 0, wordBreak: "break-word" },
          }}
        >
          {facts.map((f, i) => (
            <Fragment key={i}>
              <dt>{f.label}</dt>
              <dd>{f.value}</dd>
            </Fragment>
          ))}
        </Box>
      )}
      {table && (
        <>
          <TableTabs
            tables={tables}
            value={index}
            onChange={(v) => setTab(tables[v]?.id ?? null)}
            query={query}
          />
          <TableView key={table.id} table={table} query={query} onOpenObject={open} />
        </>
      )}
    </Stack>
  );
}
