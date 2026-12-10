import type { Uuid } from "@/ipc/types";
import { trn } from "@/i18n";

/**
 * Waits before automatic attempt 1, 2, 3, … in seconds; the last one repeats
 * until the host is back. The same schedule as `labterm_client::reconnect`
 * (Android and iOS use that one).
 */
const RECONNECT_DELAYS_S = [2, 5, 15, 30, 60] as const;

/** Panes waiting for the next automatic attempt; one countdown is shared. */
export interface ReconnectQueue {
  paneIds: Uuid[];
  dueAt: number;
  delayMs: number;
  /** Attempt number the countdown leads to (1-based). */
  attempt: number;
}

/** Wait before attempt number `attempt` (1-based): 2, 5, 15, 30 s, then 60 s for good. */
export function reconnectDelayMs(attempt: number): number {
  const i = Math.min(Math.max(1, Math.floor(attempt)), RECONNECT_DELAYS_S.length) - 1;
  return (RECONNECT_DELAYS_S[i] ?? 60) * 1000;
}

/**
 * Put a pane that has already made `attempts` retries on the queue. Returns
 * the unchanged queue when it is already listed; otherwise the pane shares
 * the running countdown, pulled in when the pane's own wait is shorter (a
 * fresh drop does not wait out another pane's minute). There is no last
 * attempt: retries go on until the host is back or the user stops them.
 */
export function enqueueReconnect(
  queue: ReconnectQueue | null,
  paneId: Uuid,
  attempts: number,
  now: number,
): ReconnectQueue {
  const attempt = attempts + 1;
  const delayMs = reconnectDelayMs(attempt);
  if (queue) {
    if (queue.paneIds.includes(paneId)) return queue;
    const paneIds = [...queue.paneIds, paneId];
    if (now + delayMs < queue.dueAt) {
      return { paneIds, dueAt: now + delayMs, delayMs, attempt: Math.min(queue.attempt, attempt) };
    }
    return { ...queue, paneIds, attempt: Math.min(queue.attempt, attempt) };
  }
  return { paneIds: [paneId], dueAt: now + delayMs, delayMs, attempt };
}

/** Drop a pane from the queue; an emptied queue becomes `null`. */
export function dequeueReconnect(
  queue: ReconnectQueue | null,
  paneId: Uuid,
): ReconnectQueue | null {
  if (!queue?.paneIds.includes(paneId)) return queue;
  const paneIds = queue.paneIds.filter((id) => id !== paneId);
  return paneIds.length ? { ...queue, paneIds } : null;
}

/** Snackbar headline, singular/plural like Termius. */
export function disconnectedLabel(count: number): string {
  return trn(count, "{count} session is disconnected.", "{count} sessions are disconnected.");
}
