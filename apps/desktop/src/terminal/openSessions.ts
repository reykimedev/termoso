// Open terminal sessions as the hosts page and the Sessions page see them.

import { useMemo } from "react";
import type { Uuid } from "@/ipc/types";
import {
  setActivePane,
  setActiveTab,
  terminalStore,
  type Pane,
  type TerminalState,
  type TerminalTab,
  useTerminal,
} from "./store";

export interface OpenSession {
  pane: Pane;
  tab: TerminalTab;
}

/** A pane that still holds a session (or is about to). Closed panes linger
 *  on screen until their tab is closed; they no longer count as open. */
export const isOpen = (p: Pane) => p.status !== "closed";

/** Every pane in tab-strip order, then split order inside a tab. */
export function openSessions(s: Pick<TerminalState, "tabs" | "panes">): OpenSession[] {
  const out: OpenSession[] = [];
  for (const tab of s.tabs) {
    for (const id of tab.paneIds) {
      const pane = s.panes[id];
      if (pane && isOpen(pane)) out.push({ pane, tab });
    }
  }
  return out;
}

/** Open panes per saved host, for the "Active" badge on host rows. */
export function openPanesByHost(s: Pick<TerminalState, "tabs" | "panes">): Map<Uuid, Uuid[]> {
  const out = new Map<Uuid, Uuid[]>();
  for (const { pane } of openSessions(s)) {
    if (!pane.hostId) continue;
    const list = out.get(pane.hostId);
    if (list) list.push(pane.id);
    else out.set(pane.hostId, [pane.id]);
  }
  return out;
}

/** `openPanesByHost`, re-rendering only when the set of open sessions changes
 *  (not on every title or cwd update). */
export function useOpenPanesByHost(): ReadonlyMap<Uuid, Uuid[]> {
  const key = useTerminal((s) =>
    [...openPanesByHost(s)].map(([host, ids]) => `${host}:${ids.join(",")}`).join(";"),
  );
  return useMemo(() => {
    const out = new Map<Uuid, Uuid[]>();
    for (const part of key ? key.split(";") : []) {
      const [host, ids] = part.split(":");
      if (host && ids) out.set(host, ids.split(","));
    }
    return out;
  }, [key]);
}

/** Brings a pane's tab to the front and focuses the pane. */
export function goToPane(paneId: Uuid) {
  const tab = terminalStore.get().tabs.find((t) => t.paneIds.includes(paneId));
  if (!tab) return;
  setActiveTab(tab.id);
  setActivePane(paneId);
}
