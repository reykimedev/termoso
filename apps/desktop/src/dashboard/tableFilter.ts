import type { DashColumn, DashRow } from "@/ipc/types";

// Row filtering for dashboard tables, kept apart from the view so it can be tested.
//
// The filter text is split on spaces; every term must match (AND):
//   nginx            any cell contains "nginx"
//   ns:kube-system   the column whose id or label starts with "ns" contains "kube-system"
//   -completed       no cell contains "completed"
//   -status:running  the status column does not contain "running"
//   "two words"      quotes keep spaces inside one term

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

export function matchesTerms(columns: DashColumn[], row: DashRow, terms: Term[]): boolean {
  return terms.every((t) => {
    let hit: boolean;
    if (t.column !== null) {
      const i = columnIndex(columns, t.column);
      // An unknown column matches nothing, so a typo shows "No rows match" instead of everything.
      hit = i >= 0 && (row.cells[i]?.text ?? "").toLowerCase().includes(t.value);
    } else {
      hit =
        row.cells.some((c) => c.text.toLowerCase().includes(t.value)) ||
        row.id.toLowerCase().includes(t.value);
    }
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
