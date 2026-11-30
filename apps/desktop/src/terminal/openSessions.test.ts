import { describe, expect, it } from "vitest";
import { openPanesByHost, openSessions } from "./openSessions";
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
});
