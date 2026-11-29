import type { Uuid } from "@/ipc/types";
import {
  hostGroupPaths,
  liveGroups,
  resolveTargets,
  tagGroupNames,
  type CommandTarget,
  type PaneHostInfo,
  type TabGroup,
} from "./commandTargets";

/** One group of open sessions: a hand-made tab group, or an automatic host group or tag. */
export interface SessionGroup {
  key: string;
  kind: "group" | "hostGroup" | "tag";
  label: string;
  /** Nesting below a parent host group or tag (`kube.oak` is 1 below `kube`). */
  depth: number;
  /** Tab groups only. */
  color: string | null;
  target: CommandTarget;
  /** Sessions in it, connected or not, each once. */
  paneIds: Uuid[];
}

interface TabLike {
  id: string;
  paneIds: Uuid[];
  activePaneId: Uuid;
  groupIds: string[];
}

/**
 * Every group the open sessions fall into, in the order the Sessions page and
 * the tab bar list them: tab groups by name, then host groups as a tree, then
 * tags as a tree. Groups without sessions are left out.
 */
export function sessionGroups(
  tabs: readonly TabLike[],
  tabGroups: Readonly<Record<string, TabGroup>>,
  paneHost: (paneId: Uuid) => PaneHostInfo,
): SessionGroup[] {
  const reach = (target: CommandTarget) => resolveTargets(tabs, "", () => true, target, paneHost);
  const infos = tabs.flatMap((t) => t.paneIds).map(paneHost);
  const out: SessionGroup[] = [];
  const named = Object.values(liveGroups(tabGroups, tabs)).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  for (const g of named) {
    const target: CommandTarget = { kind: "group", id: g.id };
    out.push({
      key: `group:${g.id}`,
      kind: "group",
      label: g.name,
      depth: 0,
      color: g.color,
      target,
      paneIds: reach(target),
    });
  }
  for (const path of hostGroupPaths(infos.map((i) => i.groupPath))) {
    const target: CommandTarget = { kind: "hostGroup", path };
    out.push({
      key: `hostGroup:${JSON.stringify(path)}`,
      kind: "hostGroup",
      label: path.join(" / "),
      depth: path.length - 1,
      color: null,
      target,
      paneIds: reach(target),
    });
  }
  for (const tag of tagGroupNames(infos.flatMap((i) => [...i.tags]))) {
    const target: CommandTarget = { kind: "tag", tag };
    out.push({
      key: `tag:${tag}`,
      kind: "tag",
      label: tag,
      depth: tag.split(".").length - 1,
      color: null,
      target,
      paneIds: reach(target),
    });
  }
  return out.filter((g) => g.paneIds.length > 0);
}
