import { describe, expect, it } from "vitest";
import { complete } from "./autocomplete";
import { suggestKeyAction, tabGoesToShell, type KeyLike } from "./suggestKeys";

const key = (code: string, mods: Partial<KeyLike> = {}): KeyLike => ({
  code,
  ctrlKey: false,
  metaKey: false,
  altKey: false,
  shiftKey: false,
  ...mods,
});

describe("suggestKeyAction", () => {
  it("lets arrows reach the shell with the bar", () => {
    for (const style of ["bar"] as const) {
      // Alt+← → switch tabs and must keep working.
      expect(suggestKeyAction(style, true, 3, key("ArrowRight", { altKey: true }))).toBeNull();
      expect(suggestKeyAction(style, true, 3, key("ArrowUp"))).toBeNull();
      expect(suggestKeyAction(style, true, 3, key("ArrowDown"))).toBeNull();
      expect(suggestKeyAction(style, true, 3, key("Tab"))).toEqual({ type: "accept" });
      expect(suggestKeyAction(style, true, 3, key("Escape"))).toEqual({ type: "dismiss" });
      expect(suggestKeyAction(style, true, 3, key("ArrowDown", { altKey: true }))).toEqual({
        type: "move",
        step: 1,
      });
      expect(suggestKeyAction(style, true, 3, key("ArrowUp", { altKey: true }))).toEqual({
        type: "move",
        step: -1,
      });
    }
  });

  it("picks by number only in the bar, and only existing items", () => {
    expect(suggestKeyAction("bar", true, 3, key("Digit2", { altKey: true }))).toEqual({
      type: "accept",
      index: 1,
    });
    expect(suggestKeyAction("bar", true, 3, key("Digit5", { altKey: true }))).toBeNull();
    expect(suggestKeyAction("popup", true, 3, key("Digit2", { altKey: true }))).toBeNull();
  });

  it("keeps today's popup keys", () => {
    expect(suggestKeyAction("popup", true, 3, key("ArrowDown"))).toEqual({ type: "move", step: 1 });
    expect(suggestKeyAction("popup", true, 3, key("Tab"))).toEqual({ type: "accept" });
    expect(suggestKeyAction("popup", true, 3, key("ArrowRight", { altKey: true }))).toBeNull();
  });

  it("opens the popup on Tab, or completes a single match", () => {
    expect(suggestKeyAction("tab", false, 3, key("ArrowDown"))).toBeNull();
    expect(suggestKeyAction("tab", false, 3, key("Escape"))).toBeNull();
    expect(suggestKeyAction("tab", false, 3, key("Tab"))).toEqual({ type: "open" });
    expect(suggestKeyAction("tab", false, 1, key("Tab"))).toEqual({ type: "accept", index: 0 });
    expect(suggestKeyAction("tab", true, 3, key("ArrowDown"))).toEqual({ type: "move", step: 1 });
  });

  it("hides on Enter and leaves shortcuts alone", () => {
    expect(suggestKeyAction("bar", true, 3, key("Enter"))).toEqual({ type: "hide" });
    expect(suggestKeyAction("bar", true, 3, key("Tab", { ctrlKey: true }))).toBeNull();
    expect(suggestKeyAction("bar", true, 0, key("Tab"))).toBeNull();
  });

  it("leaves Tab to the shell while an unpicked history line is highlighted", () => {
    // `cd /et` + Tab must be bash's `/etc/`, not an old command from history.
    const { items } = complete({
      line: "cd /et",
      history: ["cd /etc/nginx/sites-enabled"],
      snippets: [],
    });
    expect(items[0]?.kind).toBe("history");
    const toShell = tabGoesToShell(items[0]?.kind, false);
    expect(toShell).toBe(true);
    for (const style of ["bar", "popup"] as const) {
      expect(suggestKeyAction(style, true, items.length, key("Tab"), toShell)).toBeNull();
    }
    // The tab style opens the list instead of typing a lone history line.
    expect(suggestKeyAction("tab", false, 1, key("Tab"), toShell)).toEqual({ type: "open" });
    // Picking it by number still works.
    expect(suggestKeyAction("bar", true, 1, key("Digit1", { altKey: true }), toShell)).toEqual({
      type: "accept",
      index: 0,
    });
  });

  it("lets Tab insert a history line once the user moved onto it", () => {
    expect(tabGoesToShell("history", true)).toBe(false);
    expect(tabGoesToShell("command", false)).toBe(false);
    expect(tabGoesToShell("path", false)).toBe(false);
    expect(suggestKeyAction("bar", true, 3, key("Tab"), tabGoesToShell("history", true))).toEqual({
      type: "accept",
    });
  });
});
