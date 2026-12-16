import type { ClusterCard } from "@/ipc/types";
import { openTerminal } from "@/terminal/store";

/** Open a cluster's dashboard in a tab. Clusters are listed on the Items page. */
export function openCluster(c: Pick<ClusterCard, "id" | "vault_id" | "label">) {
  openTerminal({ kind: "cluster", cluster_id: c.id, vault_id: c.vault_id, label: c.label });
}
