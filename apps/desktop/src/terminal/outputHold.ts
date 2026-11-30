/**
 * Output that stops halfway through a redraw is held back for a moment.
 *
 * Shells write a new prompt in pieces: bash sends `\r\n…\r` when Enter is
 * accepted and the prompt itself a write later (after PROMPT_COMMAND, our
 * OSC 133 hooks, a git status…); zsh and fish end their `\r \r` line reset
 * the same way, and redraws that hide the cursor show it again only at the
 * end. Over SSH each piece is its own packet and its own IPC message, and
 * when a frame is drawn between two of them the cursor visibly jumps to the
 * start of the line before the prompt appears. Holding a chunk that ends in
 * such a state until the rest arrives (or `HOLD_MAX_MS` passes) draws the
 * redraw in one frame; everything else is written straight away, so typing
 * echo gets no extra latency.
 */

/** Longest a chunk waits for the rest of its redraw. Just over one frame at 60 Hz. */
export const HOLD_MAX_MS = 20;
/** Bulk output is never held: past this, a held burst is written at once. */
export const HOLD_MAX_BYTES = 64 * 1024;

const HIDE_CURSOR = "\x1b[?25l";
const SHOW_CURSOR = "\x1b[?25h";
/** How much of the end of the stream `endsAtLineStart` looks at. */
const TAIL = 256;

// A carriage return followed only by sequences that print nothing (erase,
// mode switches like bracketed paste, OSC marks): the cursor is parked at the
// start of a line that is about to be (re)written.
const LINE_START_TAIL =
  // eslint-disable-next-line no-control-regex
  /\r(?:\x1b\[[0-9;?<=>]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\))*$/;

export function endsAtLineStart(tail: string): boolean {
  return LINE_START_TAIL.test(tail);
}

/** Latin-1 view of the bytes: escape sequences and CR are ASCII, which is all we look for. */
function ascii(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return s;
}

export class OutputHold {
  private parts: Uint8Array[] = [];
  private size = 0;
  private since = 0;
  /** The held burst hid the cursor and has not shown it again yet. */
  private hidden = false;
  private tail = "";
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly write: (bytes: Uint8Array) => void,
    private readonly now: () => number = () => performance.now(),
  ) {}

  push(bytes: Uint8Array) {
    if (bytes.length === 0) return;
    if (this.parts.length === 0) this.since = this.now();
    this.parts.push(bytes);
    this.size += bytes.length;
    const text = ascii(bytes);
    const hide = text.lastIndexOf(HIDE_CURSOR);
    const show = text.lastIndexOf(SHOW_CURSOR);
    if (hide > show) this.hidden = true;
    else if (show > hide) this.hidden = false;
    this.tail = (this.tail + text.slice(-TAIL)).slice(-TAIL);

    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    const waited = this.now() - this.since;
    const unfinished = this.hidden || endsAtLineStart(this.tail);
    if (!unfinished || waited >= HOLD_MAX_MS || this.size >= HOLD_MAX_BYTES) {
      this.flush();
      return;
    }
    this.timer = setTimeout(() => this.flush(), HOLD_MAX_MS - waited);
  }

  /** Write whatever is held now (before writing anything else into the terminal). */
  flush() {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    let out = this.parts[0];
    if (!out) return;
    if (this.parts.length > 1) {
      out = new Uint8Array(this.size);
      let at = 0;
      for (const p of this.parts) {
        out.set(p, at);
        at += p.length;
      }
    }
    this.parts = [];
    this.size = 0;
    this.hidden = false;
    this.tail = "";
    this.write(out);
  }

  dispose() {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.parts = [];
    this.size = 0;
  }
}
