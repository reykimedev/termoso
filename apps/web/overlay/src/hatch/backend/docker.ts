// A host's Docker dashboard in Labterm Web: the same reader as the desktop (labterm-dash),
// over this tab's own SSH connection to the host. Read-only.

import { fail } from "./errors";
import { type Host } from "./model";
import { type Uuid, get } from "./state";
import { prepare } from "./terminal";
import { w } from "./wasm";

type WasmSftp = Awaited<ReturnType<typeof w.connectSftp>>;

/** One SSH connection per open Docker tab, kept between reads. */
const tabs = new Map<Uuid, { hostId: Uuid; conn: WasmSftp }>();

async function drop(paneId: Uuid) {
  const t = tabs.get(paneId);
  tabs.delete(paneId);
  if (!t) return;
  await (t.conn.close() as Promise<unknown>).catch(() => undefined);
  t.conn.free();
}

export async function read(paneId: Uuid, hostId: Uuid): Promise<unknown> {
  const h = get<Host>(hostId, "host");
  if (!h) fail("not_found", "Not found: {kind}", { kind: "host" });
  const d = h.data.docker;
  if (!d) fail("invalid", "This host has no Docker section.");
  let t = tabs.get(paneId);
  if (t && t.hostId !== hostId) {
    await drop(paneId);
    t = undefined;
  }
  if (!t) {
    const { options, prompt } = await prepare(paneId, { kind: "host", host_id: hostId });
    const conn = await w.connectSftp(options, () => undefined, prompt);
    t = { hostId, conn };
    tabs.set(paneId, t);
  }
  try {
    return (await t.conn.dockerRead(
      d.source ?? "",
      d.socket ?? undefined,
      !!d.sudo,
      d.project ?? undefined,
      h.data.label || h.data.address,
      Date.now(),
    )) as unknown;
  } catch (e) {
    // A broken connection is opened again on the next read.
    await drop(paneId);
    throw e;
  }
}

export async function close(paneId: Uuid) {
  await drop(paneId);
  return null;
}

export async function closeAll() {
  for (const id of [...tabs.keys()]) await drop(id);
}
