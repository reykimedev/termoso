import { describe, expect, it } from "vitest";
import { PAGE_MIN, PANEL_MAX, PANEL_MIN, clampPanelWidth, parseStoredWidth } from "./panelSize";

describe("clampPanelWidth", () => {
  it("keeps the width between the limits", () => {
    expect(clampPanelWidth(100)).toBe(PANEL_MIN);
    expect(clampPanelWidth(5000)).toBe(PANEL_MAX);
    expect(clampPanelWidth(500.4)).toBe(500);
  });

  it("leaves room for the page", () => {
    expect(clampPanelWidth(900, 1000)).toBe(1000 - PAGE_MIN);
  });

  it("never goes below the minimum, even in a tiny window", () => {
    expect(clampPanelWidth(900, 400)).toBe(PANEL_MIN);
  });
});

describe("parseStoredWidth", () => {
  it("reads a stored number", () => {
    expect(parseStoredWidth("480")).toBe(480);
    expect(parseStoredWidth("99999")).toBe(PANEL_MAX);
  });

  it("ignores missing or broken values", () => {
    expect(parseStoredWidth(null)).toBeNull();
    expect(parseStoredWidth("")).toBeNull();
    expect(parseStoredWidth("wide")).toBeNull();
  });
});
