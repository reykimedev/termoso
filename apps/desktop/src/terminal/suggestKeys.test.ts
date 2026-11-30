import { describe, expect, it } from "vitest";
import { suggestKeyAction, type KeyLike } from "./suggestKeys";

const key = (code: string, mods: Partial<KeyLike> = {}): KeyLike => ({
  code,
  ctrlKey: false,
  metaKey: false,
  altKey: false,
  shiftKey: false,
  ...mods,
});

describe("suggestKeyAction", () => {
  it("lets arrows reach the shell with the bar and the strip", () => {
    for (const style of ["bar", "strip"] as const) {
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
    expect(suggestKeyAction("strip", true, 3, key("Digit2", { altKey: true }))).toBeNull();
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
});
