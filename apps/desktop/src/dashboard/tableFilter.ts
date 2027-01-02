import type { Dashboard, DashColumn, DashRow, DashState, DashTable } from "@/ipc/types";

// Row filtering for dashboard tables, kept apart from the view so it can be tested.
//
// The filter text is split on spaces; every term must match (AND):
//   nginx            any cell contains "nginx"
//   ns:kube-system   the column whose id or label starts with "ns" contains "kube-system"
//   -completed       no cell contains "completed"
//   -status:running  the status column does not contain "running"
//   "two words"      quotes keep spaces inside one term
//   ns:app|web       one of several values
//   restarts:>5      a number column compared: > >= < <=, with units (age:>2h, memory:>500Mi)
//   state:failing    rows in that state (ok, unknown, warning, failing)
// A plain word also finds rows by their details (an image, an exit code, an IP).

export interface Term {
  column: string | null;
  value: string;
  negate: boolean;
}

export function parseQuery(query: string): Term[] {
  const out: Term[] = [];
  const re = /(-?)(?:([\w.-]+):)?(?:"([^"]*)"|(\S+))/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(query)) !== null) {
    const value = (m[3] ?? m[4] ?? "").toLowerCase();
    const column = m[2] ? m[2].toLowerCase() : null;
    if (!value && !column) continue;
    out.push({ column, value, negate: m[1] === "-" });
  }
  return out;
}

/** Index of the column a `col:` prefix names: exact id or label first, then a prefix. */
export function columnIndex(columns: DashColumn[], name: string): number {
  const n = name.toLowerCase();
  const alias = n === "ns" ? "namespace" : n;
  const exact = columns.findIndex(
    (c) => c.id.toLowerCase() === alias || c.label.toLowerCase() === alias,
  );
  if (exact >= 0) return exact;
  return columns.findIndex(
    (c) => c.id.toLowerCase().startsWith(alias) || c.label.toLowerCase().startsWith(alias),
  );
}

const UNITS: Record<string, number> = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86400,
  w: 604800,
  k: 1e3,
  ki: 1024,
  mi: 1024 ** 2,
  gi: 1024 ** 3,
  ti: 1024 ** 4,
  "%": 1,
};

/** `5`, `2h`, `500Mi` as the number cells sort by (seconds, bytes, cores), else null. */
export function parseAmount(text: string, column: string): number | null {
  const m = /^(\d+(?:\.\d+)?)([a-z%]*)$/.exec(text.toLowerCase());
  if (!m) return null;
  const unit = m[2] ?? "";
  // Kubernetes writes CPU in millicores: 250m.
  const factor = !unit ? 1 : unit === "m" && column === "cpu" ? 0.001 : UNITS[unit];
  return factor === undefined ? null : Number(m[1]) * factor;
}

function matchesCell(column: DashColumn, row: DashRow, i: number, value: string): boolean {
  const cmp = /^(>=|<=|>|<)(.+)$/.exec(value);
  if (cmp && column.numeric) {
    const want = parseAmount(cmp[2] ?? "", column.id);
    const have = row.cells[i]?.sort;
    if (want === null || have === undefined) return false;
    if (cmp[1] === ">") return have > want;
    if (cmp[1] === ">=") return have >= want;
    return cmp[1] === "<" ? have < want : have <= want;
  }
  return (row.cells[i]?.text ?? "").toLowerCase().includes(value);
}

export function matchesTerms(columns: DashColumn[], row: DashRow, terms: Term[]): boolean {
  return terms.every((t) => {
    const values = t.value.split("|").filter((v) => v !== "");
    if (values.length === 0) values.push("");
    const hit = values.some((value) => {
      if (t.column !== null) {
        const i = columnIndex(columns, t.column);
        const column = columns[i];
        if (column) return matchesCell(column, row, i, value);
        // An unknown column matches nothing, so a typo shows "No rows match" instead of everything.
        return t.column === "state" && row.state.startsWith(value);
      }
      return (
        row.cells.some((c) => c.text.toLowerCase().includes(value)) ||
        row.id.toLowerCase().includes(value) ||
        // Not for `-word`: leaving rows out because of text nobody sees would be a surprise.
        (!t.negate && (row.details ?? []).some((d) => d.value.toLowerCase().includes(value)))
      );
    });
    return t.negate ? !hit : hit;
  });
}

export interface RowFilter {
  query: string;
  /** Values of the table's filter column to keep; empty keeps all. */
  values: string[];
  /** Only rows in warning or failing state. */
  problems: boolean;
}

export function filterRows(
  columns: DashColumn[],
  rows: DashRow[],
  filterCol: number,
  f: RowFilter,
): DashRow[] {
  const terms = parseQuery(f.query);
  const keep = new Set(f.values);
  return rows.filter(
    (r) =>
      (keep.size === 0 || filterCol < 0 || keep.has(r.cells[filterCol]?.text ?? "")) &&
      (!f.problems || r.state === "warning" || r.state === "failing") &&
      matchesTerms(columns, r, terms),
  );
}

/** Rows as tab-separated text with a header line, for pasting into a sheet or an editor. */
export function rowsAsTsv(columns: DashColumn[], rows: DashRow[]): string {
  const clean = (s: string) => s.replace(/[\t\r\n]+/g, " ");
  const lines = [columns.map((c) => clean(c.label)).join("\t")];
  for (const r of rows) lines.push(columns.map((_, i) => clean(r.cells[i]?.text ?? "")).join("\t"));
  return lines.join("\n") + "\n";
}

/** One row's cells and details as "Label: value" lines. */
export function rowAsText(columns: DashColumn[], row: DashRow): string {
  const lines = columns.map((c, i) => `${c.label}: ${row.cells[i]?.text ?? ""}`);
  for (const d of row.details ?? []) lines.push(`${d.label}: ${d.value}`);
  return lines.join("\n") + "\n";
}

export interface RowGroup {
  value: string;
  /** The worst state of its rows. */
  state: DashState;
  rows: DashRow[];
}

const SEVERITY: Record<DashState, number> = { ok: 0, unknown: 1, warning: 2, failing: 3 };

/** Rows by the value of one column: groups with the worst rows first, then by name. */
export function groupRows(rows: DashRow[], col: number): RowGroup[] {
  const groups = new Map<string, RowGroup>();
  for (const r of rows) {
    const value = r.cells[col]?.text ?? "";
    const g = groups.get(value);
    if (!g) groups.set(value, { value, state: r.state, rows: [r] });
    else {
      g.rows.push(r);
      if (SEVERITY[r.state] > SEVERITY[g.state]) g.state = r.state;
    }
  }
  return [...groups.values()].sort(
    (a, b) =>
      SEVERITY[b.state] - SEVERITY[a.state] ||
      a.value.localeCompare(b.value, undefined, { numeric: true }),
  );
}

/** What a page of a table draws: rows, and a header above each group's rows. */
export type Entry = { group: RowGroup } | { row: DashRow };

/** One page of a grouped table. A page that starts inside a group repeats its header. */
export function groupedPage(
  groups: RowGroup[],
  closed: ReadonlySet<string>,
  page: number,
  size: number,
): { entries: Entry[]; total: number } {
  const all: { entry: Entry; group: RowGroup }[] = [];
  for (const group of groups) {
    all.push({ entry: { group }, group });
    if (!closed.has(group.value)) for (const row of group.rows) all.push({ entry: { row }, group });
  }
  const part = all.slice(page * size, (page + 1) * size);
  const entries = part.map((p) => p.entry);
  const first = part[0];
  if (first && "row" in first.entry) entries.unshift({ group: first.group });
  return { entries, total: all.length };
}

// Objects and the rows that belong to them (labterm_dash::relations).

/** `Deployment/app/web` as kind, namespace (null when cluster-wide) and name. */
export function parseObject(object: string): {
  kind: string;
  namespace: string | null;
  name: string;
} {
  const [kind = "", second = "", ...rest] = object.split("/");
  return rest.length > 0
    ? { kind, namespace: second, name: rest.join("/") }
    : { kind, namespace: null, name: second };
}

/** Whether the row is a problem or an event about its object, not the object itself. */
export function isAbout(row: DashRow): boolean {
  return !!row.object && (row.related ?? []).includes(row.object);
}

/** The row that is the object, if the dashboard has it. */
export function objectRow(
  dash: Dashboard,
  object: string,
): { table: DashTable; row: DashRow } | null {
  for (const table of dash.tables) {
    const row = table.rows.find((r) => r.object === object && !isAbout(r));
    if (row) return { table, row };
  }
  return null;
}

/** The tables with only the rows that belong to the object; empty ones are left out. */
export function relatedTables(dash: Dashboard, object: string): DashTable[] {
  return dash.tables
    .map((t) => ({ ...t, rows: t.rows.filter((r) => (r.related ?? []).includes(object)) }))
    .filter((t) => t.rows.length > 0);
}
