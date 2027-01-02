// Wake-on-LAN in Labterm Web. A browser can't send UDP, so the packet goes out from the host's
// "wake through" host over SSH (the wasm module checks the values and builds the same command as
// the desktop, labterm-core `wol::remote_command`).

import { fail } from "./errors";
import { type Host } from "./model";
import { type Uuid, get } from "./state";
import { prepare } from "./terminal";
import { w } from "./wasm";

/** How long "wake before connecting" keeps trying, like labterm-client `wol::WAKE_WAIT`. */
export const WAKE_WAIT_MS = 120_000;
/** Pause between attempts while the host wakes. */
export const RETRY_EVERY_MS = 5_000;

/** The host's wake settings when it should be woken before connecting from the browser. */
export function beforeConnect(hostId: Uuid | null): boolean {
  if (!hostId) return false;
  const h = get<Host>(hostId, "host");
  return !!(h?.data.mac_address && h.data.wol?.before_connect && h.data.wol.via_host_id);
}

/** Whether a failed attempt to a waking host is worth another try (it doesn't answer yet). */
export function retryable(kind: string, message: string): boolean {
  if (["host_key", "auth", "cancelled", "invalid", "not_found", "key"].includes(kind)) return false;
  const m = message.toLowerCase();
  return [
    "timed out",
    "timeout",
    "refused",
    "unreachable",
    "no route",
    "host is down",
    "network is down",
  ].some((n) => m.includes(n));
}

/** Send the magic packet for `hostId` from its "wake through" host; returns a line for the user. */
export async function wake(hostId: Uuid, paneId: Uuid = crypto.randomUUID()): Promise<string> {
  const h = get<Host>(hostId, "host");
  if (!h) fail("not_found", "Not found: {kind}", { kind: "host" });
  const mac = h.data.mac_address?.trim();
  if (!mac) fail("invalid", "This host has no MAC address for Wake-on-LAN");
  const via = h.data.wol?.via_host_id;
  if (!via)
    fail(
      "unsupported",
      "A browser can't send Wake-on-LAN packets. In the host's settings, pick a host to wake it through.",
    );
  const viaHost = get<Host>(via, "host");
  const { options, prompt } = await prepare(paneId, { kind: "host", host_id: via });
  const conn = await w.connectSftp(options, () => undefined, prompt);
  try {
    await conn.wakeOnLan(mac, h.data.wol?.broadcast ?? undefined, h.data.wol?.port ?? undefined);
  } finally {
    await (conn.close() as Promise<unknown>).catch(() => undefined);
    conn.free();
  }
  return `Sent the Wake-on-LAN packet from ${viaHost?.data.label ?? "the host"}`;
}
