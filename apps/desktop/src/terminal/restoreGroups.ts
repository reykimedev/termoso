import type { LayoutTemplate, Uuid } from "@/ipc/types";

interface HostGroupInfo {
  groupPath: readonly string[];
  tags: readonly string[];
}

/**
 * Tab groups a connect to this host joins: its host group (the innermost
 * folder) and each tag. Same rule as a connect from the Hosts page.
 */
export function hostTabGroupNames(host: HostGroupInfo): string[] {
  const group = host.groupPath[host.groupPath.length - 1];
  return [...new Set([...(group ? [group] : []), ...host.tags])];
}

function hostIds(node: LayoutTemplate): Uuid[] {
  if (node.kind === "split") return [...hostIds(node.first), ...hostIds(node.second)];
  return node.target.kind === "host" ? [node.target.host_id] : [];
}

/** Group names of every host in a layout, each once, for tabs saved without groups. */
export function layoutHostGroupNames(
  layout: LayoutTemplate,
  hosts: ReadonlyMap<Uuid, HostGroupInfo>,
): string[] {
  return [
    ...new Set(
      hostIds(layout).flatMap((id) => {
        const h = hosts.get(id);
        return h ? hostTabGroupNames(h) : [];
      }),
    ),
  ];
}
