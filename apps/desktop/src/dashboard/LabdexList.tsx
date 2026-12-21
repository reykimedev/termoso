import type { LabdexCard } from "@/ipc/types";
import { openTerminal } from "@/terminal/store";
import { tr } from "@/i18n";

/** Open a Labdex source in a Lab tab. Labdex sources are listed on the Items page (Lab). */
export function openLabdex(c: Pick<LabdexCard, "id" | "vault_id" | "label">) {
  openTerminal({ kind: "labdex", source_id: c.id, vault_id: c.vault_id, label: c.label });
}

/** "https://labdex.example.com · through jump". */
export function labdexWay(c: LabdexCard): string {
  const parts = [c.url];
  if (c.host_label) parts.push(tr("through {host}", { host: c.host_label }));
  if (!c.has_token) parts.push(tr("No token yet"));
  return parts.join(" · ");
}
