// "Open in new window": terminal tabs in extra windows. Sessions live in Rust, so a
// tab moves without reconnecting: this window serialises its screens, Rust holds
// the output until the other window attaches, and the other window picks the tab
// up from a mailbox. Labterm Web has one wasm instance per browser tab, so there
// a new window opens the same host again instead (see `duplicateInNewWindow`).

import { invoke } from "@tauri-apps/api/core";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import { toast } from "@/components/Snackbar";
import { errorMessage } from "@/ipc/types";
import { tr } from "@/i18n";
import { gridLayout } from "./layout";
import { dragStore, type SessionDrag } from "./dragState";
import {
  adoptTab,
  exportTab,
  movePaneToNewTab,
  releaseTab,
  terminalStore,
  type Pane,
  type TabHandoff,
  type TerminalTab,
} from "./store";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";
export const MAIN_WINDOW = "main";

function currentLabel(): string {
  try {
    return getCurrentWebviewWindow().label;
  } catch {
    return MAIN_WINDOW;
  }
}

/** This is an extra window holding moved tabs (not the main app window). */
export const IS_TAB_WINDOW = !IS_WEB && currentLabel() !== MAIN_WINDOW;

/** What travels through the Rust mailbox. */
type Mail = { tabs: TabHandoff[] } | { orphans: { id: string; pane: Pane }[] };

/** A tab can move while none of its sessions is still connecting (that call belongs to this window). */
export function canMoveTab(tab: TerminalTab): boolean {
  const panes = terminalStore.get().panes;
  return tab.paneIds.every((id) => panes[id]?.status !== "connecting");
}

const paneIds = (h: TabHandoff) => h.panes.map((p) => p.pane.id);

/** Move a tab into a new window of its own (under the mouse when it was dragged out). */
export async function openTabInNewWindow(tabId: string, opts: { atCursor?: boolean } = {}) {
  const tab = terminalStore.get().tabs.find((t) => t.id === tabId);
  if (!tab) return;
  if (IS_WEB) {
    duplicateInNewWindow(tab);
    return;
  }
  if (!canMoveTab(tab)) {
    toast(tr("Wait until the session has connected, then move it"), "info");
    return;
  }
  const h = exportTab(tabId);
  if (!h) return;
  try {
    await invoke<string>("window_open", {
      panes: paneIds(h),
      handoff: { tabs: [h] },
      atCursor: opts.atCursor ?? false,
    });
    releaseTab(tabId);
  } catch (e) {
    toast(errorMessage(e), "error");
  }
}

/** Move tabs to another open window (`main` by default). */
export async function sendTabsToWindow(tabIds: string[], to = MAIN_WINDOW) {
  const tabs = terminalStore.get().tabs.filter((t) => tabIds.includes(t.id));
  const movable = tabs.filter(canMoveTab);
  const handoffs = movable.flatMap((t) => {
    const h = exportTab(t.id);
    return h ? [h] : [];
  });
  if (handoffs.length === 0) {
    if (tabs.length > 0) toast(tr("Wait until the session has connected, then move it"), "info");
    return false;
  }
  try {
    await invoke("window_send", {
      to,
      panes: handoffs.flatMap(paneIds),
      handoff: { tabs: handoffs },
    });
    handoffs.forEach((h) => releaseTab(h.tab.id));
    return true;
  } catch (e) {
    toast(errorMessage(e), "error");
    return false;
  }
}

type DropSpot =
  | { kind: "inside" }
  | { kind: "window"; label: string }
  | { kind: "outside" }
  | { kind: "unknown" };

/**
 * A tab or tile was dragged and let go where this window took no drop. Over
 * another Labterm window it moves there; past every window it opens in a new
 * window under the mouse, like a browser tab torn off. `client` is where the
 * drag ended, for when the cursor position is unknown (some Wayland sessions).
 */
export async function dropSessionOutside(drag: SessionDrag, client: { x: number; y: number }) {
  if (IS_WEB) return;
  const spot = await invoke<DropSpot>("window_drop_spot").catch((): DropSpot => ({
    kind: "unknown",
  }));
  let where: DropSpot = spot;
  if (spot.kind === "unknown") {
    const inside =
      client.x >= 0 &&
      client.y >= 0 &&
      client.x < window.innerWidth &&
      client.y < window.innerHeight;
    where = inside ? { kind: "inside" } : { kind: "outside" };
  }
  if (where.kind === "inside") return;
  const s = terminalStore.get();
  const tab =
    drag.kind === "tab"
      ? s.tabs.find((t) => t.id === drag.id)
      : s.tabs.find((t) => t.paneIds.includes(drag.id));
  if (!tab) return;
  // The only tab of a tab window torn off into another new window: that's just moving the window.
  if (where.kind === "outside" && IS_TAB_WINDOW && s.tabs.length < 2 && tab.paneIds.length < 2) {
    return;
  }
  if (!canMoveTab(tab)) {
    toast(tr("Wait until the session has connected, then move it"), "info");
    return;
  }
  // A tile leaves its tab first: windows hold whole tabs.
  const tabId = drag.kind === "pane" && tab.paneIds.length > 1 ? movePaneToNewTab(drag.id) : tab.id;
  if (!tabId) return;
  if (where.kind === "window") await sendTabsToWindow([tabId], where.label);
  else await openTabInNewWindow(tabId, { atCursor: true });
}

/** Panes of a window that went away without handing them back: one tab of tiles. */
function orphanTab(orphans: { id: string; pane: Pane }[]): TabHandoff | null {
  const ids = orphans.map((o) => o.id);
  const layout = gridLayout(ids, () => crypto.randomUUID());
  if (!layout) return null;
  const tab: TerminalTab = {
    id: crypto.randomUUID(),
    name: null,
    viewMode: "split",
    templateId: null,
    layout,
    paneIds: ids,
    activePaneId: ids[0] ?? "",
    focused: false,
    broadcast: false,
    zoom: 1,
    themeOverride: null,
    groupIds: [],
  };
  return { tab, panes: orphans.map((o) => ({ pane: o.pane, screen: "" })), groups: [] };
}

async function takeMail() {
  const mail = (await invoke<Mail[] | null>("window_take").catch(() => null)) ?? [];
  for (const m of mail) {
    if ("tabs" in m) m.tabs.forEach((h) => adoptTab(h));
    else {
      const h = orphanTab(m.orphans);
      if (h) adoptTab(h);
    }
  }
  return mail.length > 0;
}

let started = false;

/**
 * Every window: pick up tabs sent here. A tab window also reports its panes
 * (so `main` can take them over if it crashes), sends its tabs back to `main`
 * when closed, and closes itself once its last tab is gone.
 */
export function startTabWindows(): () => void {
  if (IS_WEB || started) return () => undefined;
  started = true;
  const win = getCurrentWebviewWindow();
  let stopped = false;
  const stops: (() => void)[] = [];
  // Listeners attach asynchronously; one that arrives after the stop is dropped at once.
  const keep = (un: () => void) => (stopped ? un() : stops.push(un));
  const stop = () => {
    stopped = true;
    started = false;
    stops.splice(0).forEach((s) => s());
  };
  void win
    .listen("window-handoff", () => void takeMail())
    .then(keep)
    .catch(() => undefined);
  void takeMail();
  // Capture phase: runs before dragState clears the drag. A drop taken in this window
  // already cleared it, so what is left here was let go somewhere else.
  const onDragEnd = (e: DragEvent) => {
    const drag = dragStore.get().drag;
    if (!drag || e.dataTransfer?.dropEffect !== "none") return;
    void dropSessionOutside(drag, { x: e.clientX, y: e.clientY });
  };
  window.addEventListener("dragend", onDragEnd, true);
  keep(() => window.removeEventListener("dragend", onDragEnd, true));
  if (!IS_TAB_WINDOW) return stop;

  let hadTabs = terminalStore.get().tabs.length > 0;
  let closing = false;
  let trackTimer: ReturnType<typeof setTimeout> | null = null;
  const track = () => {
    const s = terminalStore.get();
    const panes = s.tabs
      .flatMap((t) => t.paneIds)
      .flatMap((id) => {
        const pane = s.panes[id];
        return pane ? [{ id, pane }] : [];
      });
    void invoke("window_track", { panes }).catch(() => undefined);
  };
  let seen = terminalStore.get();
  keep(() => {
    if (trackTimer) clearTimeout(trackTimer);
  });
  keep(
    terminalStore.subscribe(() => {
      const s = terminalStore.get();
      if (s.tabs === seen.tabs && s.panes === seen.panes) return;
      seen = s;
      if (s.tabs.length > 0) hadTabs = true;
      else if (hadTabs && !closing) {
        closing = true;
        void win.destroy();
        return;
      }
      if (trackTimer) clearTimeout(trackTimer);
      trackTimer = setTimeout(track, 300);
    }),
  );
  void win
    .onCloseRequested(async (ev) => {
      if (closing) return;
      ev.preventDefault();
      closing = true;
      const ids = terminalStore.get().tabs.map((t) => t.id);
      if (ids.length > 0) await sendTabsToWindow(ids, MAIN_WINDOW);
      await win.destroy();
    })
    .then(keep)
    .catch(() => undefined);
  return stop;
}

/**
 * Labterm Web: the session can't move between browser windows, so open the
 * tab's saved host in a new window, which connects on its own.
 */
function duplicateInNewWindow(tab: TerminalTab) {
  const pane = terminalStore.get().panes[tab.activePaneId];
  const target = pane?.target;
  if (target?.kind !== "host") {
    toast(tr("Only saved hosts can open in a new window here"), "info");
    return;
  }
  const url = new URL(window.location.href);
  url.hash = `open=${encodeURIComponent(`labterm://host/${target.host_id}`)}`;
  window.open(url.toString(), "_blank", "noopener");
}

/** Label of the "Open in new window" action: on the web it reconnects. */
export function newWindowLabel(): string {
  return IS_WEB ? tr("Duplicate in new window") : tr("Open in new window");
}
