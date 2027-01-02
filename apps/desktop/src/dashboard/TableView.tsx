import { Fragment, useMemo, useState } from "react";
import {
  Box,
  Button,
  Checkbox,
  Chip,
  Collapse,
  IconButton,
  Link,
  MenuItem,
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
import CheckRoundedIcon from "@mui/icons-material/CheckRounded";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import KeyboardArrowDownRoundedIcon from "@mui/icons-material/KeyboardArrowDownRounded";
import KeyboardArrowRightRoundedIcon from "@mui/icons-material/KeyboardArrowRightRounded";
import type { DashRow, DashState, DashTable } from "@/ipc/types";
import { tr, trn } from "@/i18n";
import { copyText } from "@/terminal/store";
import {
  filterRows,
  groupedPage,
  groupRows,
  isAbout,
  parseObject,
  rowAsText,
  rowsAsTsv,
  type Entry,
  type RowGroup,
} from "./tableFilter";

export const stateColor: Record<DashState, "success" | "default" | "warning" | "error"> = {
  ok: "success",
  unknown: "default",
  warning: "warning",
  failing: "error",
};

export const stateLabel = (s: DashState) =>
  ({ ok: tr("OK"), unknown: tr("Unknown"), warning: tr("Warning"), failing: tr("Failing") })[s];

export function StateDot({ state }: { state: DashState }) {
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

const groupKey = (tableId: string) => `labterm.dashboard.group.${tableId}`;

/** The column the user last grouped this table by. */
function savedGroup(tableId: string): string {
  try {
    return localStorage.getItem(groupKey(tableId)) ?? "";
  } catch {
    return "";
  }
}

/** `Deployment web` */
export const objectLabel = (object: string) => {
  const o = parseObject(object);
  return `${o.kind} ${o.name}`;
};

/** True while the user has text selected, so the mouse-up that ends a selection is not a click. */
function selecting(): boolean {
  return (window.getSelection()?.toString() ?? "") !== "";
}

export function CopyButton({ text, label }: { text: () => string; label: string }) {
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

/** A group's name, worst state and counts; a click folds its rows away. */
function GroupHeader({
  group,
  span,
  closed,
  onToggle,
}: {
  group: RowGroup;
  span: number;
  closed: boolean;
  onToggle: () => void;
}) {
  const bad = group.rows.filter((r) => r.state === "warning" || r.state === "failing").length;
  return (
    <TableRow hover onClick={onToggle} sx={{ cursor: "pointer", bgcolor: "action.hover" }}>
      <TableCell colSpan={span} sx={{ py: 0.5 }}>
        <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
          <IconButton
            size="small"
            aria-expanded={!closed}
            aria-label={closed ? tr("Expand group") : tr("Collapse group")}
            onClick={(e) => {
              e.stopPropagation();
              onToggle();
            }}
          >
            {closed ? (
              <KeyboardArrowRightRoundedIcon fontSize="small" />
            ) : (
              <KeyboardArrowDownRoundedIcon fontSize="small" />
            )}
          </IconButton>
          <StateDot state={group.state} />
          <Typography variant="subtitle2" noWrap>
            {group.value || tr("(none)")}
          </Typography>
          <Typography variant="caption" color="text.secondary">
            {trn(group.rows.length, "{count} row", "{count} rows")}
            {bad > 0 &&
              bad < group.rows.length &&
              ` · ${trn(bad, "{count} problem", "{count} problems")}`}
          </Typography>
        </Stack>
      </TableCell>
    </TableRow>
  );
}

/**
 * One sortable, paged table. The pane's filter text applies (see `tableFilter.ts` for
 * `column:value` and `-term`), plus the table's own column filter and "Problems only".
 * "Group by" puts the rows under collapsible headers. Rows with details expand; with
 * `onRowClick`, a click opens the row instead (the resources browser shows its YAML), and with
 * `onOpenObject` a row that is an object opens that object's page. Text in the table can be
 * selected and copied.
 */
export function TableView({
  table,
  query,
  onRowClick,
  onOpenObject,
  startWithProblems = false,
}: {
  table: DashTable;
  query: string;
  onRowClick?: (row: DashRow) => void;
  onOpenObject?: (object: string) => void;
  /** Start with "Problems only" on. */
  startWithProblems?: boolean;
}) {
  const [sort, setSort] = useState<Sort>(null);
  const [values, setValues] = useState<string[]>([]);
  const [problems, setProblems] = useState(startWithProblems);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(savedPageSize);
  const [groupBy, setGroupBy] = useState(() => savedGroup(table.id));
  const [closed, setClosed] = useState<Set<string>>(new Set());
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
  const groupIds = table.groups?.length ? table.groups : table.filter ? [table.filter] : [];
  const groupCols = groupIds.flatMap((id) => table.columns.filter((c) => c.id === id));
  const groupCol = groupCols.some((c) => c.id === groupBy)
    ? table.columns.findIndex((c) => c.id === groupBy)
    : -1;
  const groups = groupCol >= 0 ? groupRows(filtered, groupCol) : [];
  const total = groupCol >= 0 ? groupedPage(groups, closed, 0, pageSize).total : filtered.length;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const shownPage = Math.min(page, pages - 1);
  const entries: Entry[] =
    groupCol >= 0
      ? groupedPage(groups, closed, shownPage, pageSize).entries
      : filtered.slice(shownPage * pageSize, (shownPage + 1) * pageSize).map((row) => ({ row }));
  const allClosed = groups.length > 0 && groups.every((g) => closed.has(g.value));
  const toggleGroup = (value: string) =>
    setClosed((c) => {
      const n = new Set(c);
      if (!n.delete(value)) n.add(value);
      return n;
    });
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
        {groupCols.length > 0 && table.rows.length > 1 && (
          <TextField
            select
            size="small"
            label={tr("Group by")}
            value={groupCol >= 0 ? groupBy : ""}
            onChange={(e) => {
              setGroupBy(e.target.value);
              setClosed(new Set());
              setPage(0);
              try {
                localStorage.setItem(groupKey(table.id), e.target.value);
              } catch {
                // private mode: the choice lasts until the tab closes
              }
            }}
            slotProps={{ inputLabel: { shrink: true }, select: { displayEmpty: true } }}
            sx={{ width: 160 }}
          >
            <MenuItem value="" dense>
              {tr("Nothing")}
            </MenuItem>
            {groupCols.map((c) => (
              <MenuItem key={c.id} value={c.id} dense>
                {c.label}
              </MenuItem>
            ))}
          </TextField>
        )}
        {groups.length > 1 && (
          <Button
            size="small"
            onClick={() => {
              setClosed(allClosed ? new Set() : new Set(groups.map((g) => g.value)));
              setPage(0);
            }}
          >
            {allClosed ? tr("Expand all") : tr("Collapse all")}
          </Button>
        )}
        {problemCount > 0 && table.id !== "problems" && (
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
          {filtering
            ? tr("No rows match the filter.")
            : table.id === "problems"
              ? tr("No problems found.")
              : tr("No rows.")}
        </Typography>
      ) : (
        <>
          <Table size="small" stickyHeader>
            <TableHead>
              <TableRow>
                <TableCell padding="checkbox" />
                {table.columns.map((c, i) => (
                  <TableCell
                    key={c.id}
                    align={c.numeric ? "right" : "left"}
                    sx={{ whiteSpace: "nowrap" }}
                  >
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
              {entries.map((entry) => {
                if ("group" in entry)
                  return (
                    <GroupHeader
                      key={`group:${entry.group.value}`}
                      group={entry.group}
                      span={table.columns.length + 1}
                      closed={closed.has(entry.group.value)}
                      onToggle={() => toggleGroup(entry.group.value)}
                    />
                  );
                const r = entry.row;
                const object = onOpenObject ? r.object : undefined;
                // A problem or an event opens its details first; the object is one more click.
                const openObject = object && onOpenObject ? () => onOpenObject(object) : undefined;
                const expandable = !onRowClick && (r.details?.length ?? 0) > 0;
                const action = onRowClick
                  ? () => onRowClick(r)
                  : openObject && !isAbout(r)
                    ? openObject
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
                            <StateDot state={r.state} />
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
                          ) : openObject &&
                            (table.columns[i]?.id === "name" ||
                              table.columns[i]?.id === "object") ? (
                            <Link
                              component="button"
                              type="button"
                              variant="inherit"
                              underline="hover"
                              onClick={(e) => {
                                e.stopPropagation();
                                if (!selecting()) openObject();
                              }}
                              sx={{ userSelect: "text" }}
                            >
                              {c.text}
                            </Link>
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
                              {openObject && object && (
                                <Button size="small" onClick={openObject}>
                                  {tr("Open {object}", { object: objectLabel(object) })}
                                </Button>
                              )}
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
          {total > MIN_PAGE && (
            <TablePagination
              component="div"
              count={total}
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

/** One tab per table: how many rows (match the filter), and how many of them are problems. */
export function TableTabs({
  tables,
  value,
  onChange,
  query,
}: {
  tables: DashTable[];
  value: number;
  onChange: (v: number) => void;
  query: string;
}) {
  return (
    <Tabs value={value} onChange={(_e, v: number) => onChange(v)} variant="scrollable">
      {tables.map((t) => {
        const rows = filterRows(t.columns, t.rows, -1, { query, values: [], problems: false });
        const failing = rows.some((r) => r.state === "failing");
        const bad = rows.filter((r) => r.state === "failing" || r.state === "warning").length;
        return (
          <Tab
            key={t.id}
            label={
              <Stack direction="row" spacing={0.75} sx={{ alignItems: "center" }}>
                <span>{t.title}</span>
                {/* Every problem is one: the badge alone says it. */}
                {(t.id !== "problems" || bad === 0) && (
                  <Typography variant="caption" color="text.secondary">
                    {rows.length === t.rows.length
                      ? rows.length
                      : `${rows.length}/${t.rows.length}`}
                  </Typography>
                )}
                {bad > 0 && t.id !== "events" && (
                  <Chip
                    size="small"
                    color={failing ? "error" : "warning"}
                    label={bad}
                    sx={{ height: 18 }}
                  />
                )}
              </Stack>
            }
          />
        );
      })}
    </Tabs>
  );
}
