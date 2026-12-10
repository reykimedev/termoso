import { describe, expect, it } from "vitest";
import {
  dequeueReconnect,
  disconnectedLabel,
  enqueueReconnect,
  reconnectDelayMs,
} from "./reconnect";

const A = "00000000-0000-0000-0000-00000000000a";
const B = "00000000-0000-0000-0000-00000000000b";

describe("reconnectDelayMs", () => {
  // Same numbers as labterm_client::reconnect::delay_ms.
  it("starts fast and settles at a minute for good", () => {
    expect(reconnectDelayMs(0)).toBe(2_000);
    expect(reconnectDelayMs(1)).toBe(2_000);
    expect(reconnectDelayMs(2)).toBe(5_000);
    expect(reconnectDelayMs(3)).toBe(15_000);
    expect(reconnectDelayMs(4)).toBe(30_000);
    expect(reconnectDelayMs(5)).toBe(60_000);
    expect(reconnectDelayMs(500)).toBe(60_000);
  });
});

describe("enqueueReconnect", () => {
  it("opens a countdown for the first dropped pane", () => {
    expect(enqueueReconnect(null, A, 0, 1_000)).toEqual({
      paneIds: [A],
      dueAt: 3_000,
      delayMs: 2_000,
      attempt: 1,
    });
  });

  it("waits longer after each failed attempt", () => {
    expect(enqueueReconnect(null, A, 1, 0).delayMs).toBe(5_000);
    expect(enqueueReconnect(null, A, 3, 0).delayMs).toBe(30_000);
  });

  it("never gives up", () => {
    const q = enqueueReconnect(null, A, 10_000, 0);
    expect(q.delayMs).toBe(60_000);
    expect(q.attempt).toBe(10_001);
  });

  it("lets a pane join a countdown that ends sooner without resetting it", () => {
    const first = enqueueReconnect(null, A, 0, 1_000);
    const both = enqueueReconnect(first, B, 3, 2_000);
    expect(both).toEqual({ paneIds: [A, B], dueAt: 3_000, delayMs: 2_000, attempt: 1 });
  });

  it("pulls a long countdown in for a fresh drop", () => {
    const waiting = enqueueReconnect(null, A, 8, 0);
    const both = enqueueReconnect(waiting, B, 0, 10_000);
    expect(both).toEqual({ paneIds: [A, B], dueAt: 12_000, delayMs: 2_000, attempt: 1 });
  });

  it("is idempotent for a pane already queued", () => {
    const q = enqueueReconnect(null, A, 0, 0);
    expect(enqueueReconnect(q, A, 0, 5_000)).toBe(q);
  });
});

describe("dequeueReconnect", () => {
  it("removes one pane and clears the queue when empty", () => {
    const q = enqueueReconnect(enqueueReconnect(null, A, 0, 0), B, 0, 0);
    const one = dequeueReconnect(q, A);
    expect(one?.paneIds).toEqual([B]);
    expect(dequeueReconnect(one, B)).toBeNull();
  });

  it("leaves unrelated queues untouched", () => {
    const q = enqueueReconnect(null, A, 0, 0);
    expect(dequeueReconnect(q, B)).toBe(q);
    expect(dequeueReconnect(null, A)).toBeNull();
  });
});

describe("disconnectedLabel", () => {
  it("matches the Termius singular / plural wording", () => {
    expect(disconnectedLabel(1)).toBe("1 session is disconnected.");
    expect(disconnectedLabel(2)).toBe("2 sessions are disconnected.");
  });
});
