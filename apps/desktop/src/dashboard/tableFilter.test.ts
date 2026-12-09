import { describe, expect, it } from "vitest";
import type { DashColumn, DashRow } from "@/ipc/types";
import { filterRows, parseQuery, rowAsText, rowsAsTsv } from "./tableFilter";

const columns: DashColumn[] = [
  { id: "namespace", label: "Namespace" },
  { id: "name", label: "Name" },
  { id: "status", label: "Status" },
];
const row = (
  id: string,
  ns: string,
  name: string,
  status: string,
  state: DashRow["state"] = "ok",
): DashRow => ({
  id,
  state,
  cells: [{ text: ns }, { text: name }, { text: status }],
});
const rows = [
  row("a", "kube-system", "coredns-1", "Running"),
  row("b", "default", "web-1", "CrashLoopBackOff", "failing"),
  row("c", "default", "job-1", "Completed"),
];
const ids = (r: DashRow[]) => r.map((x) => x.id);

describe("parseQuery", () => {
  it("reads column terms, negation and quotes", () => {
    expect(parseQuery('ns:default -status:"crash loop" web')).toEqual([
      { column: "ns", value: "default", negate: false },
      { column: "status", value: "crash loop", negate: true },
      { column: null, value: "web", negate: false },
    ]);
  });
});

describe("filterRows", () => {
  const f = (query: string, values: string[] = [], problems = false) =>
    ids(filterRows(columns, rows, 0, { query, values, problems }));

  it("matches any cell, all terms", () => {
    expect(f("1")).toEqual(["a", "b", "c"]);
    expect(f("default 1")).toEqual(["b", "c"]);
  });
  it("matches a named column, with ns as namespace", () => {
    expect(f("ns:kube")).toEqual(["a"]);
    expect(f("stat:run")).toEqual(["a"]);
  });
  it("excludes with a minus", () => {
    expect(f("-completed")).toEqual(["a", "b"]);
    expect(f("-ns:default")).toEqual(["a"]);
  });
  it("matches nothing for an unknown column", () => {
    expect(f("nope:x")).toEqual([]);
  });
  it("keeps picked filter values and problems", () => {
    expect(f("", ["default"])).toEqual(["b", "c"]);
    expect(f("", [], true)).toEqual(["b"]);
  });
});

describe("copy text", () => {
  it("writes tab-separated rows with a header", () => {
    expect(rowsAsTsv(columns, rows.slice(0, 1))).toBe(
      "Namespace\tName\tStatus\nkube-system\tcoredns-1\tRunning\n",
    );
  });
  it("writes one row with its details", () => {
    const r: DashRow = {
      ...row("a", "kube-system", "coredns-1", "Running"),
      details: [{ label: "Node", value: "n1" }],
    };
    expect(rowAsText(columns, r)).toBe(
      "Namespace: kube-system\nName: coredns-1\nStatus: Running\nNode: n1\n",
    );
  });
});
