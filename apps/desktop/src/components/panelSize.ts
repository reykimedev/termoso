// Width and full-page mode of the right-hand edit panels (SidePanel). One
// preference for all panels, kept on this device only.

import { createStore, useStore } from "@/lib/store";
import { sizes } from "@/theme/theme";

const WIDTH_KEY = "labterm.sidePanel.width";
const EXPANDED_KEY = "labterm.sidePanel.expanded";

export const PANEL_MIN = 320;
export const PANEL_MAX = 1000;
/** The page beside a docked panel keeps at least this much room. */
export const PAGE_MIN = 360;
/** Arrow keys on the resize handle move it by this much. */
export const PANEL_STEP = 24;

/** `width` kept between the panel limits and the room `available` leaves beside the page. */
export function clampPanelWidth(width: number, available = Infinity): number {
  const max = Math.max(PANEL_MIN, Math.min(PANEL_MAX, available - PAGE_MIN));
  return Math.round(Math.min(max, Math.max(PANEL_MIN, width)));
}

/** A stored width, or null when it is missing or not a number. */
export function parseStoredWidth(raw: string | null): number | null {
  if (raw === null || raw.trim() === "") return null;
  const n = Number(raw);
  return Number.isFinite(n) ? clampPanelWidth(n) : null;
}

interface PanelSize {
  /** Null: the panel's own default width. */
  width: number | null;
  /** Full page: the panel covers the page instead of sitting beside it. */
  expanded: boolean;
}

// Storage can throw (private mode, blocked site data in Labterm Web); the panel then just
// forgets its size.
function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string | null) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    /* not persisted */
  }
}

const store = createStore<PanelSize>({
  width: parseStoredWidth(read(WIDTH_KEY)),
  expanded: read(EXPANDED_KEY) === "1",
});

export const usePanelSize = () => useStore(store, (s) => s);

/** The width a docked panel shows at, for code that has to leave room for it. */
export const usePanelWidth = (fallback: number = sizes.panel) =>
  useStore(store, (s) => s.width ?? fallback);

export function setPanelWidth(width: number | null) {
  store.set((s) => ({ ...s, width }));
  write(WIDTH_KEY, width === null ? null : String(width));
}

export function setPanelExpanded(expanded: boolean) {
  store.set((s) => ({ ...s, expanded }));
  write(EXPANDED_KEY, expanded ? "1" : null);
}
