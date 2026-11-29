import { describe, expect, it } from "vitest";
import { gridLayout, gridShape, leaves, type SplitNode } from "./layout";

let n = 0;
const id = () => `s${n++}`;

function grid(ids: string[]): SplitNode {
  const g = gridLayout(ids, id);
  if (!g) throw new Error("no grid");
  return g;
}

/** Share of the whole area each pane gets, by walking the ratios. */
function areas(node: SplitNode, share = 1, out: Record<string, number> = {}) {
  if (node.kind === "leaf") {
    out[node.paneId] = share;
    return out;
  }
  areas(node.first, share * node.ratio, out);
  areas(node.second, share * (1 - node.ratio), out);
  return out;
}

describe("gridShape", () => {
  it("prefers columns", () => {
    expect(gridShape(1)).toEqual({ cols: 1, rows: 1 });
    expect(gridShape(2)).toEqual({ cols: 2, rows: 1 });
    expect(gridShape(4)).toEqual({ cols: 2, rows: 2 });
    expect(gridShape(5)).toEqual({ cols: 3, rows: 2 });
    expect(gridShape(6)).toEqual({ cols: 3, rows: 2 });
    expect(gridShape(9)).toEqual({ cols: 3, rows: 3 });
    expect(gridShape(16)).toEqual({ cols: 4, rows: 4 });
  });
});

describe("gridLayout", () => {
  it("is null for nothing and a leaf for one pane", () => {
    expect(gridLayout([], id)).toBeNull();
    expect(gridLayout(["a"], id)).toEqual({ kind: "leaf", paneId: "a" });
  });
  it("keeps the order, row by row", () => {
    const ids = ["a", "b", "c", "d", "e", "f"];
    expect(leaves(grid(ids))).toEqual(ids);
  });
  it("puts two side by side", () => {
    expect(gridLayout(["a", "b"], id)).toMatchObject({ direction: "row", ratio: 0.5 });
  });
  it("gives every cell of a full grid the same size", () => {
    for (const count of [4, 6, 9, 16]) {
      const ids = Array.from({ length: count }, (_, i) => `p${i}`);
      const a = areas(grid(ids));
      for (const v of Object.values(a)) expect(v).toBeCloseTo(1 / count);
    }
  });
  it("spreads a short last row over the full width", () => {
    const a = areas(grid(["a", "b", "c"]));
    expect(a.a).toBeCloseTo(0.25);
    expect(a.b).toBeCloseTo(0.25);
    expect(a.c).toBeCloseTo(0.5);
  });
  it("gives every split its own id", () => {
    const ids: string[] = [];
    const walk = (x: SplitNode) => {
      if (x.kind === "split") {
        ids.push(x.id);
        walk(x.first);
        walk(x.second);
      }
    };
    walk(grid(["a", "b", "c", "d", "e"]));
    expect(new Set(ids).size).toBe(ids.length);
  });
});
