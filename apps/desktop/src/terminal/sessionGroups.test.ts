import { describe, expect, it } from "vitest";
import { sessionGroups } from "./sessionGroups";

const tab = (id: string, paneIds: string[], groupIds: string[] = []) => ({
  id,
  paneIds,
  activePaneId: paneIds[0] ?? "",
  groupIds,
});

describe("sessionGroups", () => {
  const hosts: Record<string, { tags: string[]; groupPath: string[] }> = {
    a: { tags: ["kube.oak"], groupPath: ["Lab", "Kube"] },
    b: { tags: ["kube"], groupPath: ["Lab"] },
    c: { tags: [], groupPath: [] },
  };
  const info = (id: string) => hosts[id] ?? { tags: [], groupPath: [] };

  it("lists tab groups, then host groups and tags as trees, with their sessions", () => {
    const groups = sessionGroups(
      [tab("t1", ["a", "c"], ["g1"]), tab("t2", ["b"])],
      {
        g1: { id: "g1", name: "Prod", color: "#4f8ff7" },
        gone: { id: "gone", name: "Old", color: "#000" },
      },
      info,
    );
    expect(groups.map((g) => [g.key, g.depth, g.paneIds])).toEqual([
      ["group:g1", 0, ["a", "c"]],
      ['hostGroup:["Lab"]', 0, ["a", "b"]],
      ['hostGroup:["Lab","Kube"]', 1, ["a"]],
      ["tag:kube", 0, ["a", "b"]],
      ["tag:kube.oak", 1, ["a"]],
    ]);
    expect(groups[0]?.color).toBe("#4f8ff7");
  });

  it("has nothing for sessions without groups or tags", () => {
    expect(sessionGroups([tab("t1", ["c"])], {}, info)).toEqual([]);
  });
});
