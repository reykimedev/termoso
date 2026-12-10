import { describe, expect, it } from "vitest";
import { CTRL_ALT_DEL, scancode, toDesktop, wheelUnits } from "./rdpKeys";

describe("rdp keys", () => {
  it("maps physical keys to set-1 scancodes", () => {
    expect(scancode("KeyA")).toBe(0x1e);
    expect(scancode("Enter")).toBe(0x1c);
    expect(scancode("NumpadEnter")).toBe(0xe01c);
    expect(scancode("Delete")).toBe(0xe053);
    expect(scancode("MetaLeft")).toBe(0xe05b);
    expect(scancode("Fn")).toBeNull();
  });

  it("presses and lets go of Ctrl+Alt+Del in order", () => {
    expect(CTRL_ALT_DEL.filter((k) => k.down).map((k) => k.code)).toEqual([0x1d, 0x38, 0xe053]);
    expect(CTRL_ALT_DEL.filter((k) => !k.down).map((k) => k.code)).toEqual([0xe053, 0x38, 0x1d]);
  });

  it("maps a point of the scaled picture to the desktop", () => {
    // 1600x900 box, 1280x1024 desktop: scaled to fit the height, centred.
    const box = { width: 1600, height: 900 };
    const desk = { width: 1280, height: 1024 };
    expect(toDesktop(800, 450, box, desk)).toEqual({ x: 640, y: 512 });
    expect(toDesktop(0, 0, box, desk)).toEqual({ x: 0, y: 0 });
    expect(toDesktop(1599, 899, box, desk)).toEqual({ x: 1279, y: 1023 });
  });

  it("turns wheel deltas into RDP wheel steps", () => {
    expect(wheelUnits(100, 0)).toBe(-120);
    expect(wheelUnits(-3, 1)).toBe(120);
    expect(wheelUnits(2, 0)).toBe(-24);
    expect(wheelUnits(0, 0)).toBe(0);
    expect(wheelUnits(10000, 0)).toBe(-255);
  });
});
