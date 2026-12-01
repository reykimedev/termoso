// Opening a saved host's serial console. The console's cable is stored by
// USB ids, never by device path (paths differ per machine), so this device
// looks for the cable among its ports and asks when it can't tell.

import { goToSerial } from "@/app/navigation";
import { toast } from "@/components/Snackbar";
import * as ipc from "@/ipc/commands";
import {
  consolePorts,
  type HostCard,
  type HostSerial,
  type SerialLine,
  type SerialPortInfo,
  type Uuid,
} from "@/ipc/types";
import { createStore, useStore } from "@/lib/store";
import { openTerminal } from "@/terminal/store";
import { tr } from "@/i18n";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

/** What the Serial page starts from when a host's console needs a port picked. */
export interface SerialPrefill {
  hostId: Uuid;
  label: string;
  line: SerialLine;
  /** Ports that carry the saved cable (several of the same model). */
  candidates: string[];
  /** Name of the saved cable when none of this device's ports carries it. */
  missingCable: string | null;
}

const prefill = createStore<SerialPrefill | null>(null);

export const useSerialPrefill = () => useStore(prefill, (p) => p);
export const clearSerialPrefill = () => prefill.set(null);

/** Open a host's console: straight away when exactly one port carries its cable. */
export async function openConsole(h: Pick<HostCard, "id" | "label">, c: HostSerial) {
  if (IS_WEB) {
    toast(tr("Serial consoles open in Labterm on your computer or Android phone."), "info");
    return;
  }
  let ports: SerialPortInfo[] = [];
  try {
    ports = await ipc.serialPorts();
  } catch {
    // Enumeration failed: the Serial page still lets the user type a path.
  }
  const found = consolePorts(ports, c);
  const only = found.length === 1 ? found[0] : undefined;
  if (only) {
    openTerminal({ kind: "serial", path: only.path, line: c.line, host_id: h.id });
    return;
  }
  const cable = c.usbVendorId !== null && found.length === 0;
  prefill.set({
    hostId: h.id,
    label: h.label,
    line: c.line,
    candidates: found.map((p) => p.path),
    missingCable: cable ? (c.portLabel ?? tr("the saved cable")) : null,
  });
  goToSerial();
}
