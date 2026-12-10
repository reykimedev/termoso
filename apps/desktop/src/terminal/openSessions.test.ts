import { describe, expect, it } from "vitest";
import { liveSessionFor, openPanesByHost, openSessions } from "./openSessions";
import type { Pane, TerminalTab } from "./store";

const pane = (id: string, hostId: string | null, status: Pane["status"] = "connected") =>
  ({ id, hostId, status }) as Pane;
const tab = (id: string, paneIds: string[]) => ({ id, paneIds }) as TerminalTab;

describe("open sessions", () => {
  const panes = {
    a: pane("a", "h1"),
    b: pane("b", "h1", "connecting"),
    c: pane("c", "h2", "closed"),
    d: pane("d", null),
  };
  const tabs = [tab("t2", ["b", "c"]), tab("t1", ["a", "d"])];

  it("lists open panes in tab order and skips closed ones", () => {
    expect(openSessions({ tabs, panes }).map((s) => s.pane.id)).toEqual(["b", "a", "d"]);
  });

  it("counts open panes per saved host", () => {
    const by = openPanesByHost({ tabs, panes });
    expect(by.get("h1")).toEqual(["b", "a"]);
    expect(by.has("h2")).toBe(false);
    expect(by.size).toBe(1);
  });

  it("attaches to the live session in front, else the newest", () => {
    const live = {
      a: pane("a", "h1"),
      b: pane("b", "h1", "connecting"),
      e: pane("e", "h1", "error"),
      x: pane("x", "h3", "exited"),
    };
    const order = [tab("t1", ["a"]), tab("t2", ["b"]), tab("t3", ["e", "x"])];
    expect(liveSessionFor({ tabs: order, panes: live, activeTabId: "t1" }, "h1")).toBe("a");
    expect(liveSessionFor({ tabs: order, panes: live, activeTabId: "t3" }, "h1")).toBe("b");
    expect(liveSessionFor({ tabs: order, panes: live, activeTabId: "t3" }, "h3")).toBeNull();
    expect(liveSessionFor({ tabs: order, panes: live, activeTabId: "home" }, "h9")).toBeNull();
  });

  it("attaches to a dropped session that waits for its automatic reconnect", () => {
    const panes = { x: pane("x", "h3", "exited"), y: pane("y", "h3", "error") };
    const order = [tab("t1", ["x"]), tab("t2", ["y"])];
    const reconnect = { paneIds: ["x"], dueAt: 0, delayMs: 2_000, attempt: 1 };
    expect(liveSessionFor({ tabs: order, panes, activeTabId: "t2", reconnect }, "h3")).toBe("x");
    expect(
      liveSessionFor({ tabs: order, panes, activeTabId: "t2", reconnect: null }, "h3"),
    ).toBeNull();
  });
});
