// Browser key codes (`KeyboardEvent.code`, the physical key) to PC set-1
// scancodes, as RDP sends them. The server applies its own keyboard layout,
// so a Swiss or German layout on the remote side types what the keycap says.
// Extended keys carry 0xE0 in the high byte.

const CODES: Record<string, number> = {
  Escape: 0x01,
  Digit1: 0x02,
  Digit2: 0x03,
  Digit3: 0x04,
  Digit4: 0x05,
  Digit5: 0x06,
  Digit6: 0x07,
  Digit7: 0x08,
  Digit8: 0x09,
  Digit9: 0x0a,
  Digit0: 0x0b,
  Minus: 0x0c,
  Equal: 0x0d,
  Backspace: 0x0e,
  Tab: 0x0f,
  KeyQ: 0x10,
  KeyW: 0x11,
  KeyE: 0x12,
  KeyR: 0x13,
  KeyT: 0x14,
  KeyY: 0x15,
  KeyU: 0x16,
  KeyI: 0x17,
  KeyO: 0x18,
  KeyP: 0x19,
  BracketLeft: 0x1a,
  BracketRight: 0x1b,
  Enter: 0x1c,
  ControlLeft: 0x1d,
  KeyA: 0x1e,
  KeyS: 0x1f,
  KeyD: 0x20,
  KeyF: 0x21,
  KeyG: 0x22,
  KeyH: 0x23,
  KeyJ: 0x24,
  KeyK: 0x25,
  KeyL: 0x26,
  Semicolon: 0x27,
  Quote: 0x28,
  Backquote: 0x29,
  ShiftLeft: 0x2a,
  Backslash: 0x2b,
  KeyZ: 0x2c,
  KeyX: 0x2d,
  KeyC: 0x2e,
  KeyV: 0x2f,
  KeyB: 0x30,
  KeyN: 0x31,
  KeyM: 0x32,
  Comma: 0x33,
  Period: 0x34,
  Slash: 0x35,
  ShiftRight: 0x36,
  NumpadMultiply: 0x37,
  AltLeft: 0x38,
  Space: 0x39,
  CapsLock: 0x3a,
  F1: 0x3b,
  F2: 0x3c,
  F3: 0x3d,
  F4: 0x3e,
  F5: 0x3f,
  F6: 0x40,
  F7: 0x41,
  F8: 0x42,
  F9: 0x43,
  F10: 0x44,
  NumLock: 0x45,
  ScrollLock: 0x46,
  Numpad7: 0x47,
  Numpad8: 0x48,
  Numpad9: 0x49,
  NumpadSubtract: 0x4a,
  Numpad4: 0x4b,
  Numpad5: 0x4c,
  Numpad6: 0x4d,
  NumpadAdd: 0x4e,
  Numpad1: 0x4f,
  Numpad2: 0x50,
  Numpad3: 0x51,
  Numpad0: 0x52,
  NumpadDecimal: 0x53,
  IntlBackslash: 0x56,
  F11: 0x57,
  F12: 0x58,
  IntlRo: 0x73,
  IntlYen: 0x7d,
  NumpadEnter: 0xe01c,
  ControlRight: 0xe01d,
  NumpadDivide: 0xe035,
  PrintScreen: 0xe037,
  AltRight: 0xe038,
  Home: 0xe047,
  ArrowUp: 0xe048,
  PageUp: 0xe049,
  ArrowLeft: 0xe04b,
  ArrowRight: 0xe04d,
  End: 0xe04f,
  ArrowDown: 0xe050,
  PageDown: 0xe051,
  Insert: 0xe052,
  Delete: 0xe053,
  MetaLeft: 0xe05b,
  MetaRight: 0xe05c,
  ContextMenu: 0xe05d,
};

/** The scancode of a physical key, or null for keys RDP has none for. */
export function scancode(code: string): number | null {
  return CODES[code] ?? null;
}

/** Ctrl+Alt+Del, pressed and released, for the toolbar button. */
export const CTRL_ALT_DEL: { code: number; down: boolean }[] = [
  { code: 0x1d, down: true },
  { code: 0x38, down: true },
  { code: 0xe053, down: true },
  { code: 0xe053, down: false },
  { code: 0x38, down: false },
  { code: 0x1d, down: false },
];

/** Web mouse button numbers RDP knows (left, middle, right, back, forward). */
export const isRdpButton = (b: number) => b >= 0 && b <= 4;

/**
 * Where a point of the canvas element lands on the remote desktop, when the
 * picture is drawn scaled to fit (`object-fit: contain`) inside `box`.
 */
export function toDesktop(
  px: number,
  py: number,
  box: { width: number; height: number },
  desk: { width: number; height: number },
): { x: number; y: number } {
  const scale = Math.min(box.width / desk.width, box.height / desk.height) || 1;
  const offX = (box.width - desk.width * scale) / 2;
  const offY = (box.height - desk.height * scale) / 2;
  const clamp = (v: number, max: number) => Math.max(0, Math.min(max - 1, Math.round(v)));
  return {
    x: clamp((px - offX) / scale, desk.width),
    y: clamp((py - offY) / scale, desk.height),
  };
}

/** Wheel steps from a wheel event: 120 per notch, positive = up / right. */
export function wheelUnits(delta: number, deltaMode: number): number {
  if (delta === 0) return 0;
  // Pixels (about 100 per notch), lines (3 per notch) or pages.
  const units = deltaMode === 1 ? -delta * 40 : deltaMode === 2 ? -delta * 360 : -delta * 1.2;
  const r = Math.round(units);
  const min = 24 * Math.sign(units);
  return Math.max(-255, Math.min(255, Math.abs(r) < Math.abs(min) ? min : r));
}
