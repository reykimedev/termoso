import { describe, expect, it } from "vitest";
import type { LayoutTemplate } from "@/ipc/types";
import { hostTabGroupNames, layoutHostGroupNames } from "./restoreGroups";

const host = (id: string): LayoutTemplate => ({
  kind: "leaf",
  target: { kind: "host", host_id: id },
});

describe("hostTabGroupNames", () => {
  it("takes the innermost host group and every tag, each once", () => {
    expect(hostTabGroupNames({ groupPath: ["kube", "oak"], tags: ["prod", "oak"] })).toEqual([
      "oak",
      "prod",
    ]);
    expect(hostTabGroupNames({ groupPath: [], tags: [] })).toEqual([]);
  });
});

describe("layoutHostGroupNames", () => {
  it("collects the groups of every host in a split, skipping unknown hosts and local panes", () => {
    const layout: LayoutTemplate = {
      kind: "split",
      direction: "row",
      ratio: 0.5,
      first: host("a"),
      second: {
        kind: "split",
        direction: "column",
        ratio: 0.5,
        first: host("b"),
        second: { kind: "leaf", target: { kind: "local" } },
      },
    };
    const hosts = new Map([
      ["a", { groupPath: ["Production"], tags: ["web"] }],
      ["b", { groupPath: ["Production"], tags: ["db"] }],
    ]);
    expect(layoutHostGroupNames(layout, hosts)).toEqual(["Production", "web", "db"]);
    expect(layoutHostGroupNames(host("gone"), hosts)).toEqual([]);
  });
});
