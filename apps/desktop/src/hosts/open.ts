import { goToSftp } from "@/app/navigation";
import { hostProtocols, type HostCard, type Uuid, type WebLinkView } from "@/ipc/types";
import { openWebDavForHost } from "@/sftp/store";
import { openTerminal } from "@/terminal/store";
import { toast } from "@/components/Snackbar";
import { tr } from "@/i18n";
import { openConsole } from "./console";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

/** Connect a saved host the way its sections allow: a terminal, or Files for WebDAV-only hosts. */
export function openHost(
  h: Pick<HostCard, "id" | "vaultId" | "label" | "protocol" | "telnetPort" | "webLinks"> &
    Partial<Pick<HostCard, "console">>,
) {
  if (h.protocol === "serial") {
    if (h.console) void openConsole(h, h.console);
    return;
  }
  if (h.protocol === "web") {
    // A web-only host: its first web UI (the host menu lists the others).
    const first = h.webLinks?.[0];
    if (first) openWebLink(h, first);
    return;
  }
  if (h.protocol === "rdp") {
    openRdp(h);
    return;
  }
  if (h.protocol === "none") {
    toast(
      tr("This host has no connection yet. Add SSH, Telnet or another one in its settings."),
      "info",
    );
    return;
  }
  if (hostProtocols(h).length === 0) {
    openWebDavForHost(h.id, h.label, h.vaultId);
    goToSftp();
    return;
  }
  openTerminal({ kind: "host", host_id: h.id, vault_id: h.vaultId });
}

/**
 * Log in with the host's admin credential (yours first, else the team's).
 * Plain Connect never uses it; the tab gets a red accent and an Admin chip.
 */
export function openHostAsAdmin(h: Pick<HostCard, "id" | "vaultId">) {
  openTerminal({ kind: "host", host_id: h.id, vault_id: h.vaultId, admin: true });
}

/** Open a host's remote desktop (its RDP section) in a tab. */
export function openRdp(h: Pick<HostCard, "id" | "vaultId" | "label">) {
  // The browser has no way to the host (VPN networks, SSH) and the relay
  // never sees plaintext, so remote desktops open in the desktop app.
  if (IS_WEB) {
    toast(tr("Open remote desktops in Labterm on your computer."), "info");
    return;
  }
  openTerminal({ kind: "rdp", host_id: h.id, vault_id: h.vaultId, label: h.label || null });
}

/** Open a web link item in a browser tab; its routes are tried in order. */
export function openWebItem(item: { id: Uuid; vault_id: Uuid; label: string }) {
  if (IS_WEB) {
    toast(tr("Open web links in Labterm on your computer or phone."), "info");
    return;
  }
  openTerminal({ kind: "web", item_id: item.id, vault_id: item.vault_id, label: item.label });
}

/** Open one of a host's web links in a browser tab. */
export function openWebLink(h: Pick<HostCard, "id" | "vaultId">, link: WebLinkView) {
  // The browser can't reach the host the way Labterm does (VPN networks,
  // SSH), so web links open from the desktop or phone app.
  if (IS_WEB) {
    toast(tr("Open web links in Labterm on your computer or phone."), "info");
    return;
  }
  openTerminal({
    kind: "web",
    host_id: h.id,
    vault_id: h.vaultId,
    scheme: link.scheme,
    port: link.port,
    label: link.label,
  });
}
