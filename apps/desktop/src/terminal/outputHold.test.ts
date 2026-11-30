import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { endsAtLineStart, HOLD_MAX_BYTES, HOLD_MAX_MS, OutputHold } from "./outputHold";

const enc = new TextEncoder();
const dec = new TextDecoder();

function setup() {
  const writes: string[] = [];
  const hold = new OutputHold(
    (b) => writes.push(dec.decode(b)),
    () => Date.now(),
  );
  return { writes, push: (s: string) => hold.push(enc.encode(s)), hold };
}

describe("endsAtLineStart", () => {
  it("spots a carriage return with nothing printed after it", () => {
    expect(endsAtLineStart("ls\r\n\x1b[?2004l\r")).toBe(true);
    expect(endsAtLineStart("% \r \r")).toBe(true);
    expect(endsAtLineStart("\r\x1b[K")).toBe(true);
    expect(endsAtLineStart("\r\x1b]133;A\x07\x1b[0m")).toBe(true);
  });

  it("leaves finished lines and echo alone", () => {
    expect(endsAtLineStart("user@example:~$ ")).toBe(false);
    expect(endsAtLineStart("line one\r\n")).toBe(false);
    expect(endsAtLineStart("\rprogress 40%")).toBe(false);
    expect(endsAtLineStart("l")).toBe(false);
  });
});

describe("OutputHold", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("writes ordinary output straight away", () => {
    const { writes, push } = setup();
    push("l");
    push("s");
    expect(writes).toEqual(["l", "s"]);
  });

  // The reported flicker: bash ends the accepted line with `\r` and sends the
  // next prompt in a later packet; drawn apart, the cursor jumps to column 0.
  it("draws the end of a line and the next prompt in one write", () => {
    const { writes, push } = setup();
    push("ls\r\n\x1b[?2004l\r");
    expect(writes).toEqual([]);
    vi.advanceTimersByTime(2);
    push("\x1b]133;A\x07\x1b[?2004huser@example:~$ ");
    expect(writes).toEqual(["ls\r\n\x1b[?2004l\r\x1b]133;A\x07\x1b[?2004huser@example:~$ "]);
  });

  it("holds a redraw that hid the cursor until it is shown again", () => {
    const { writes, push } = setup();
    push("\x1b[?25l\x1b[1;1Huser@example:~$ ");
    expect(writes).toEqual([]);
    push("git st\x1b[?25h");
    expect(writes).toEqual(["\x1b[?25l\x1b[1;1Huser@example:~$ git st\x1b[?25h"]);
  });

  it("does not hold a cursor hidden by an earlier write", () => {
    const { writes, push } = setup();
    push("\x1b[?25l");
    vi.advanceTimersByTime(HOLD_MAX_MS);
    push("frame");
    expect(writes).toEqual(["\x1b[?25l", "frame"]);
  });

  it("gives up waiting after a frame", () => {
    const { writes, push } = setup();
    push("sleep 5\r\n\x1b[?2004l\r");
    vi.advanceTimersByTime(HOLD_MAX_MS - 1);
    expect(writes).toEqual([]);
    vi.advanceTimersByTime(1);
    expect(writes).toEqual(["sleep 5\r\n\x1b[?2004l\r"]);
  });

  it("stops holding once the burst is old enough", () => {
    const { writes, push } = setup();
    push("a\r");
    vi.setSystemTime(Date.now() + HOLD_MAX_MS);
    push("b\r");
    expect(writes).toEqual(["a\rb\r"]);
  });

  it("never holds bulk output", () => {
    const { writes, push } = setup();
    push(`${"x".repeat(HOLD_MAX_BYTES)}\r`);
    expect(writes).toHaveLength(1);
  });

  it("flushes on demand and drops held output on dispose", () => {
    const { writes, push, hold } = setup();
    push("one\r");
    hold.flush();
    expect(writes).toEqual(["one\r"]);
    push("two\r");
    hold.dispose();
    vi.advanceTimersByTime(HOLD_MAX_MS);
    expect(writes).toEqual(["one\r"]);
  });
});
