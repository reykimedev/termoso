import { describe, expect, it } from "vitest";
import type { Dashboard, DashColumn, DashRow } from "@/ipc/types";
import {
  filterRows,
  groupedPage,
  groupRows,
  objectRow,
  parseAmount,
  parseObject,
  parseQuery,
  relatedTables,
  rowAsText,
  rowsAsTsv,
} from "./tableFilter";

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

describe("numbers, states and details", () => {
  const cols: DashColumn[] = [
    { id: "name", label: "Name" },
    { id: "restarts", label: "Restarts", numeric: true },
    { id: "age", label: "Age", numeric: true },
  ];
  const r = (id: string, restarts: number, age: number, state: DashRow["state"]): DashRow => ({
    id,
    state,
    cells: [{ text: id }, { text: `${restarts}`, sort: restarts }, { text: "", sort: age }],
    details: [{ label: "Image", value: `${id}-image:1` }],
  });
  const all = [r("a", 0, 60, "ok"), r("b", 7, 7200, "failing"), r("c", 12, 90000, "warning")];
  const f = (query: string) =>
    ids(filterRows(cols, all, -1, { query, values: [], problems: false }));

  it("compares number columns, with units", () => {
    expect(f("restarts:>7")).toEqual(["c"]);
    expect(f("restarts:>=7")).toEqual(["b", "c"]);
    expect(f("age:<2h")).toEqual(["a"]);
    expect(f("age:>1d")).toEqual(["c"]);
    expect(f("restarts:>x")).toEqual([]);
  });
  it("reads units by column", () => {
    expect(parseAmount("500Mi", "memory")).toBe(500 * 1024 * 1024);
    expect(parseAmount("250m", "cpu")).toBe(0.25);
    expect(parseAmount("5m", "age")).toBe(300);
    expect(parseAmount("5x", "age")).toBeNull();
  });
  it("takes one of several values, a state, and details", () => {
    expect(f("name:a|c")).toEqual(["a", "c"]);
    expect(f("state:failing|warning")).toEqual(["b", "c"]);
    expect(f("-state:ok")).toEqual(["b", "c"]);
    expect(f("b-image")).toEqual(["b"]);
    expect(f("-b-image")).toEqual(["a", "b", "c"]);
  });
});

describe("groups", () => {
  const groups = groupRows(rows, 0);
  it("puts the worst group first", () => {
    expect(groups.map((g) => [g.value, g.state, g.rows.length])).toEqual([
      ["default", "failing", 2],
      ["kube-system", "ok", 1],
    ]);
  });
  it("pages over headers and rows, repeating the header of a split group", () => {
    const show = (closed: string[], page: number, size: number) => {
      const p = groupedPage(groups, new Set(closed), page, size);
      return [p.total, ...p.entries.map((e) => ("group" in e ? `[${e.group.value}]` : e.row.id))];
    };
    expect(show([], 0, 10)).toEqual([5, "[default]", "b", "c", "[kube-system]", "a"]);
    expect(show([], 1, 2)).toEqual([5, "[default]", "c", "[kube-system]"]);
    expect(show(["default"], 0, 10)).toEqual([3, "[default]", "[kube-system]", "a"]);
  });
});

describe("objects", () => {
  const pod: DashRow = {
    ...row("app/web-1", "app", "web-1", "Running"),
    object: "Pod/app/web-1",
    related: ["Deployment/app/web"],
  };
  const event: DashRow = {
    ...row("e", "app", "e", "BackOff"),
    object: "Pod/app/web-1",
    related: ["Pod/app/web-1", "Deployment/app/web"],
  };
  const dash: Dashboard = {
    source: "",
    state: "ok",
    cards: [],
    notes: [],
    tables: [
      { id: "events", title: "Events", columns, rows: [event] },
      { id: "pods", title: "Pods", columns, rows: [pod] },
    ],
  };
  it("finds the object's own row, not rows about it", () => {
    expect(objectRow(dash, "Pod/app/web-1")?.table.id).toBe("pods");
    expect(objectRow(dash, "Deployment/app/web")).toBeNull();
  });
  it("collects what belongs to it", () => {
    expect(relatedTables(dash, "Pod/app/web-1").map((t) => t.id)).toEqual(["events"]);
    expect(relatedTables(dash, "Deployment/app/web").map((t) => t.id)).toEqual(["events", "pods"]);
  });
  it("splits references", () => {
    expect(parseObject("Node/w-1")).toEqual({ kind: "Node", namespace: null, name: "w-1" });
    expect(parseObject("Pod/app/web-1").namespace).toBe("app");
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
