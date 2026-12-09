import { Fragment, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Chip,
  Collapse,
  IconButton,
  MenuItem,
  Paper,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TableSortLabel,
  Tabs,
  TextField,
  Typography,
} from "@mui/material";
import KeyboardArrowDownRoundedIcon from "@mui/icons-material/KeyboardArrowDownRounded";
import KeyboardArrowRightRoundedIcon from "@mui/icons-material/KeyboardArrowRightRounded";
import type { DashCard, DashRow, DashState, DashTable, Dashboard } from "@/ipc/types";
import { tr } from "@/i18n";

// Draws a labterm_dash::model::Dashboard. Cells arrive formatted; this only lays them out,
// sorts, filters and opens a row's details. Shared by every source (Kubernetes now, Docker
// and plugins later) and by Labterm Web.

export const stateColor: Record<DashState, "success" | "default" | "warning" | "error"> = {
  ok: "success",
  unknown: "default",
  warning: "warning",
  failing: "error",
};

export const stateLabel = (s: DashState) =>
  ({ ok: tr("OK"), unknown: tr("Unknown"), warning: tr("Warning"), failing: tr("Failing") })[s];

function StateDot({ state }: { state: DashState }) {
  return (
    <Box
      component="span"
      aria-label={stateLabel(state)}
      sx={{
        display: "inline-block",
        width: 8,
        height: 8,
        borderRadius: "50%",
        flexShrink: 0,
        bgcolor: (t) =>
          state === "ok"
            ? t.palette.success.main
            : state === "warning"
              ? t.palette.warning.main
              : state === "failing"
                ? t.palette.error.main
                : t.palette.text.disabled,
      }}
    />
  );
}

function CardTile({ card }: { card: DashCard }) {
  return (
    <Paper variant="outlined" sx={{ p: 1.5, minWidth: 150, flex: "1 1 150px" }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
        <StateDot state={card.state} />
        <Typography variant="caption" color="text.secondary" noWrap>
          {card.label}
        </Typography>
      </Stack>
      <Typography variant="h5" sx={{ mt: 0.5, fontVariantNumeric: "tabular-nums" }}>
        {card.value}
      </Typography>
      {card.detail && (
        <Typography variant="caption" color="text.secondary">
          {card.detail}
        </Typography>
      )}
    </Paper>
  );
}

type Sort = { col: number; desc: boolean } | null;

function sortRows(table: DashTable, rows: DashRow[], sort: Sort): DashRow[] {
  if (!sort) return rows;
  const numeric = table.columns[sort.col]?.numeric;
  const out = [...rows].sort((a, b) => {
    const x = a.cells[sort.col];
    const y = b.cells[sort.col];
    if (numeric) return (x?.sort ?? -Infinity) - (y?.sort ?? -Infinity);
    return (x?.text ?? "").localeCompare(y?.text ?? "", undefined, { numeric: true });
  });
  return sort.desc ? out.reverse() : out;
}

/**
 * One sortable table with an optional column filter. Rows with details expand; with
 * `onRowClick`, a click opens the row instead (the resources browser shows its YAML).
 */
export function TableView({
  table,
  query,
  onRowClick,
}: {
  table: DashTable;
  query: string;
  onRowClick?: (row: DashRow) => void;
}) {
  const [sort, setSort] = useState<Sort>(null);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const filterCol = table.filter ? table.columns.findIndex((c) => c.id === table.filter) : -1;
  const filterValues = useMemo(
    () =>
      filterCol < 0
        ? []
        : [...new Set(table.rows.map((r) => r.cells[filterCol]?.text ?? ""))].sort(),
    [table, filterCol],
  );
  const q = query.trim().toLowerCase();
  const rows = sortRows(
    table,
    table.rows.filter(
      (r) =>
        (!filter || r.cells[filterCol]?.text === filter) &&
        (!q || r.cells.some((c) => c.text.toLowerCase().includes(q))),
    ),
    sort,
  );
  const toggle = (id: string) =>
    setOpen((o) => {
      const n = new Set(o);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  return (
    <Box>
      {filterCol >= 0 && filterValues.length > 1 && (
        <TextField
          select
          size="small"
          label={table.columns[filterCol]?.label}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          // "" is the "All" choice, so the label must not sit inside the field.
          slotProps={{ inputLabel: { shrink: true }, select: { displayEmpty: true } }}
          sx={{ width: 240, mb: 1, mt: 1 }}
        >
          <MenuItem value="">{tr("All")}</MenuItem>
          {filterValues.map((v) => (
            <MenuItem key={v} value={v}>
              {v || tr("(none)")}
            </MenuItem>
          ))}
        </TextField>
      )}
      {rows.length === 0 ? (
        <Typography color="text.secondary" sx={{ py: 2 }}>
          {q || filter ? tr("Nothing matches") : tr("Nothing here")}
        </Typography>
      ) : (
        <Table size="small" stickyHeader>
          <TableHead>
            <TableRow>
              <TableCell padding="checkbox" />
              {table.columns.map((c, i) => (
                <TableCell key={c.id} align={c.numeric ? "right" : "left"}>
                  <TableSortLabel
                    active={sort?.col === i}
                    direction={sort?.col === i && sort.desc ? "desc" : "asc"}
                    onClick={() =>
                      setSort((s) =>
                        s?.col === i
                          ? s.desc
                            ? null
                            : { col: i, desc: true }
                          : { col: i, desc: false },
                      )
                    }
                  >
                    {c.label}
                  </TableSortLabel>
                </TableCell>
              ))}
            </TableRow>
          </TableHead>
          <TableBody>
            {rows.map((r) => {
              const expandable = !onRowClick && (r.details?.length ?? 0) > 0;
              const click = onRowClick
                ? () => onRowClick(r)
                : expandable
                  ? () => toggle(r.id)
                  : undefined;
              const isOpen = open.has(r.id);
              return (
                <Fragment key={r.id}>
                  <TableRow hover onClick={click} sx={{ cursor: click ? "pointer" : undefined }}>
                    <TableCell padding="checkbox">
                      {expandable ? (
                        <IconButton size="small" aria-label={tr("Details")}>
                          {isOpen ? (
                            <KeyboardArrowDownRoundedIcon fontSize="small" />
                          ) : (
                            <KeyboardArrowRightRoundedIcon fontSize="small" />
                          )}
                        </IconButton>
                      ) : (
                        <Box sx={{ display: "flex", justifyContent: "center" }}>
                          <StateDot state={r.state} />
                        </Box>
                      )}
                    </TableCell>
                    {r.cells.map((c, i) => (
                      <TableCell
                        key={i}
                        align={table.columns[i]?.numeric ? "right" : "left"}
                        sx={{
                          whiteSpace: "nowrap",
                          maxWidth: 420,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          fontVariantNumeric: "tabular-nums",
                        }}
                        title={c.text}
                      >
                        {c.state ? (
                          <Chip
                            size="small"
                            variant="outlined"
                            color={stateColor[c.state]}
                            label={c.text}
                          />
                        ) : (
                          c.text
                        )}
                      </TableCell>
                    ))}
                  </TableRow>
                  {expandable && (
                    <TableRow>
                      <TableCell colSpan={table.columns.length + 1} sx={{ py: 0, border: 0 }}>
                        <Collapse in={isOpen} unmountOnExit>
                          <Box
                            component="dl"
                            sx={{
                              display: "grid",
                              gridTemplateColumns: "max-content 1fr",
                              columnGap: 2,
                              rowGap: 0.5,
                              my: 1,
                              ml: 6,
                              "& dt": { color: "text.secondary" },
                              "& dd": { m: 0, wordBreak: "break-word" },
                            }}
                          >
                            {(r.details ?? []).map((d, i) => (
                              <Fragment key={i}>
                                <dt>{d.label}</dt>
                                <dd>{d.value}</dd>
                              </Fragment>
                            ))}
                          </Box>
                        </Collapse>
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              );
            })}
          </TableBody>
        </Table>
      )}
    </Box>
  );
}

/** Cards, notes and one table at a time. */
export function DashboardView({ dash, query }: { dash: Dashboard; query: string }) {
  const [tab, setTab] = useState(0);
  const table = dash.tables[Math.min(tab, dash.tables.length - 1)];
  return (
    <Stack spacing={2} sx={{ minWidth: 0 }}>
      <Box sx={{ display: "flex", flexWrap: "wrap", gap: 1.5 }}>
        {dash.cards.map((c) => (
          <CardTile key={c.id} card={c} />
        ))}
      </Box>
      {dash.notes.map((n, i) => (
        <Alert key={i} severity="info" variant="outlined" sx={{ py: 0 }}>
          {n}
        </Alert>
      ))}
      <Tabs value={tab} onChange={(_e, v: number) => setTab(v)} variant="scrollable">
        {dash.tables.map((t) => {
          const bad = t.rows.filter((r) => r.state === "failing" || r.state === "warning").length;
          return (
            <Tab
              key={t.id}
              label={
                <Stack direction="row" spacing={0.75} sx={{ alignItems: "center" }}>
                  <span>{t.title}</span>
                  <Typography variant="caption" color="text.secondary">
                    {t.rows.length}
                  </Typography>
                  {bad > 0 && t.id !== "events" && (
                    <Chip size="small" color="warning" label={bad} sx={{ height: 18 }} />
                  )}
                </Stack>
              }
            />
          );
        })}
      </Tabs>
      {table && <TableView key={table.id} table={table} query={query} />}
    </Stack>
  );
}
