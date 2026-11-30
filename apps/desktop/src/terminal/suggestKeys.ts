// Which keys the suggestions take from the terminal, per style. Pure so the
// key map can be tested without xterm.

import type { SuggestStyle } from "@/ipc/types";

export type SuggestAction =
  | { type: "move"; step: 1 | -1 }
  | { type: "accept"; index?: number }
  | { type: "open" }
  | { type: "dismiss" }
  /** Hide the suggestions but let the key reach the shell (Enter). */
  | { type: "hide" };

export interface KeyLike {
  code: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
}

/**
 * What a key does while suggestions exist for the pane; `null` sends it to
 * the shell. Only the popup styles take ↑ ↓, so shell history keeps working
 * with the bar and the strip.
 */
export function suggestKeyAction(
  style: SuggestStyle,
  open: boolean,
  count: number,
  ev: KeyLike,
): SuggestAction | null {
  if (count === 0 || ev.ctrlKey || ev.metaKey) return null;
  const plain = !ev.altKey && !ev.shiftKey;
  if ((ev.code === "Enter" || ev.code === "NumpadEnter") && !ev.altKey) return { type: "hide" };

  if (style === "popup" || (style === "tab" && open)) {
    if (ev.altKey) return null;
    switch (ev.code) {
      case "ArrowDown":
        return { type: "move", step: 1 };
      case "ArrowUp":
        return { type: "move", step: -1 };
      case "Tab":
        return { type: "accept" };
      case "Escape":
        return { type: "dismiss" };
      default:
        return null;
    }
  }

  if (style === "tab") {
    if (ev.code !== "Tab" || !plain) return null;
    return count === 1 ? { type: "accept", index: 0 } : { type: "open" };
  }

  // bar / strip
  if (plain && ev.code === "Tab") return { type: "accept" };
  if (plain && ev.code === "Escape") return { type: "dismiss" };
  if (ev.altKey && !ev.shiftKey) {
    // Alt+← → already switch tabs, so the highlight moves with Alt+↑ ↓.
    if (ev.code === "ArrowDown") return { type: "move", step: 1 };
    if (ev.code === "ArrowUp") return { type: "move", step: -1 };
    const digit = /^Digit([1-9])$/.exec(ev.code);
    if (style === "bar" && digit) {
      const index = Number(digit[1]) - 1;
      return index < count ? { type: "accept", index } : null;
    }
  }
  return null;
}
