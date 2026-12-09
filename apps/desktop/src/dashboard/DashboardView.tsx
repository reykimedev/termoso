import { Fragment, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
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
  TablePagination,
  TableRow,
  TableSortLabel,
  Tabs,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import KeyboardArrowDownRoundedIcon from "@mui/icons-material/KeyboardArrowDownRounded";
import KeyboardArrowRightRoundedIcon from "@mui/icons-material/KeyboardArrowRightRounded";
import type { DashCard, DashRow, DashState, DashTable, Dashboard } from "@/ipc/types";
import CheckRoundedIcon from "@mui/icons-material/CheckRounded";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import { tr, trn } from "@/i18n";
import { copyText } from "@/terminal/store";
import { filterRows, rowAsText, rowsAsTsv } from "./tableFilter";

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

const PAGE_SIZES = [25, 50, 100, 250];
const MIN_PAGE = 25;
const PAGE_SIZE_KEY = "labterm.dashboard.pageSize";

function savedPageSize(): number {
  try {
    const n = Number(localStorage.getItem(PAGE_SIZE_KEY));
    return PAGE_SIZES.includes(n) ? n : 50;
  } catch {
    return 50;
  }
}

/** True while the user has text selected, so the mouse-up that ends a selection is not a click. */
function selecting(): boolean {
  return (window.getSelection()?.toString() ?? "") !== "";
}

function CopyButton({ text, label }: { text: () => string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <Tooltip title={done ? tr("Copied") : label}>
      <IconButton
        size="small"
        aria-label={label}
        onClick={(e) => {
          e.stopPropagation();
          void copyText(text()).then(() => {
            setDone(true);
            window.setTimeout(() => setDone(false), 1500);
          });
        }}
      >
        {done ? <CheckRoundedIcon fontSize="small" /> : <ContentCopyRoundedIcon fontSize="small" />}
      </IconButton>
    </Tooltip>
  );
}

/**
 * One sortable, paged table. The pane's filter text applies (see `tableFilter.ts` for
 * `column:value` and `-term`), plus the table's own column filter and "Problems only".
 * Rows with details expand; with `onRowClick`, a click opens the row instead (the resources
 * browser shows its YAML). Text in the table can be selected and copied.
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
  const [values, setValues] = useState<string[]>([]);
  const [problems, setProblems] = useState(false);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(savedPageSize);
  const filterCol = table.filter ? table.columns.findIndex((c) => c.id === table.filter) : -1;
  const filterValues = useMemo(
    () =>
      filterCol < 0
        ? []
        : [...new Set(table.rows.map((r) => r.cells[filterCol]?.text ?? ""))].sort(),
    [table, filterCol],
  );
  const problemCount = table.rows.filter(
    (r) => r.state === "warning" || r.state === "failing",
  ).length;
  const filtered = sortRows(
    table,
    filterRows(table.columns, table.rows, filterCol, { query, values, problems }),
    sort,
  );
  const filtering = query.trim() !== "" || values.length > 0 || problems;
  // A filter or a smaller live update can leave the page past the end: show the last one.
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const shownPage = Math.min(page, pages - 1);
  const rows = filtered.slice(shownPage * pageSize, (shownPage + 1) * pageSize);
  const toggle = (id: string) =>
    setOpen((o) => {
      const n = new Set(o);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  const clear = () => {
    setValues([]);
    setProblems(false);
    setPage(0);
  };
  const filterLabel = table.columns[filterCol]?.label ?? "";
  return (
    <Box className="labterm-selectable">
      <Stack
        direction="row"
        spacing={1}
        sx={{ alignItems: "center", flexWrap: "wrap", rowGap: 1, my: 1 }}
      >
        {filterCol >= 0 && filterValues.length > 1 && (
          <TextField
            select
            size="small"
            label={filterLabel}
            value={values}
            onChange={(e) => {
              const v = e.target.value as unknown as string[] | string;
              setValues(typeof v === "string" ? v.split(",") : v);
              setPage(0);
            }}
            slotProps={{
              inputLabel: { shrink: true },
              select: {
                multiple: true,
                displayEmpty: true,
                renderValue: (sel) => {
                  const picked = sel as string[];
                  if (picked.length === 0) return tr("All");
                  if (picked.length === 1)
                    return (picked[0] ?? "") === "" ? tr("(none)") : picked[0];
                  return tr("{count} picked", { count: picked.length });
                },
              },
            }}
            sx={{ width: 240 }}
          >
            {filterValues.map((v) => (
              <MenuItem key={v} value={v} dense>
                <Checkbox size="small" checked={values.includes(v)} sx={{ p: 0, mr: 1 }} />
                {v || tr("(none)")}
              </MenuItem>
            ))}
          </TextField>
        )}
        {problemCount > 0 && (
          <Chip
            label={tr("Problems only ({count})", { count: problemCount })}
            color={problems ? "warning" : "default"}
            variant={problems ? "filled" : "outlined"}
            onClick={() => {
              setProblems((p) => !p);
              setPage(0);
            }}
          />
        )}
        {(values.length > 0 || problems) && (
          <Button size="small" onClick={clear}>
            {tr("Clear filters")}
          </Button>
        )}
        <Box sx={{ flex: 1 }} />
        <Typography variant="body2" color="text.secondary">
          {filtering
            ? tr("{shown} of {total} rows", { shown: filtered.length, total: table.rows.length })
            : trn(table.rows.length, "{count} row", "{count} rows")}
        </Typography>
        <CopyButton
          label={tr("Copy rows as text (tab separated)")}
          text={() => rowsAsTsv(table.columns, filtered)}
        />
      </Stack>
      {filtered.length === 0 ? (
        <Typography color="text.secondary" sx={{ py: 2 }}>
          {filtering ? tr("No rows match the filter.") : tr("No rows.")}
        </Typography>
      ) : (
        <>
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
                const action = onRowClick
                  ? () => onRowClick(r)
                  : expandable
                    ? () => toggle(r.id)
                    : undefined;
                const click = action
                  ? () => {
                      if (!selecting()) action();
                    }
                  : undefined;
                const isOpen = open.has(r.id);
                return (
                  <Fragment key={r.id}>
                    <TableRow hover onClick={click} sx={{ cursor: click ? "pointer" : undefined }}>
                      <TableCell padding="checkbox">
                        {expandable ? (
                          <IconButton
                            size="small"
                            aria-label={isOpen ? tr("Hide details") : tr("Show details")}
                            onClick={(e) => {
                              e.stopPropagation();
                              toggle(r.id);
                            }}
                          >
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
                            <Stack direction="row" sx={{ alignItems: "flex-start", ml: 6, my: 1 }}>
                              <Box
                                component="dl"
                                sx={{
                                  flex: 1,
                                  display: "grid",
                                  gridTemplateColumns: "max-content 1fr",
                                  columnGap: 2,
                                  rowGap: 0.5,
                                  m: 0,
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
                              <CopyButton
                                label={tr("Copy row and details")}
                                text={() => rowAsText(table.columns, r)}
                              />
                            </Stack>
                          </Collapse>
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                );
              })}
            </TableBody>
          </Table>
          {filtered.length > MIN_PAGE && (
            <TablePagination
              component="div"
              count={filtered.length}
              page={shownPage}
              onPageChange={(_e, p) => setPage(p)}
              rowsPerPage={pageSize}
              rowsPerPageOptions={PAGE_SIZES}
              labelRowsPerPage={tr("Rows per page")}
              onRowsPerPageChange={(e) => {
                const n = Number(e.target.value);
                setPageSize(n);
                setPage(0);
                try {
                  localStorage.setItem(PAGE_SIZE_KEY, String(n));
                } catch {
                  // private mode: the size lasts until the tab closes
                }
              }}
            />
          )}
        </>
      )}
    </Box>
  );
}

/** Cards, notes and one table at a time. */
export function DashboardView({ dash, query }: { dash: Dashboard; query: string }) {
  const [tab, setTab] = useState(0);
  const table = dash.tables[Math.min(tab, dash.tables.length - 1)];
  return (
    <Stack spacing={2} className="labterm-selectable" sx={{ minWidth: 0 }}>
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
