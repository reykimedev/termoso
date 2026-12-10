import PlayArrowRoundedIcon from "@mui/icons-material/PlayArrowRounded";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import FolderCopyRoundedIcon from "@mui/icons-material/FolderCopyRounded";
import CloudRoundedIcon from "@mui/icons-material/CloudRounded";
import SwapHorizRoundedIcon from "@mui/icons-material/SwapHorizRounded";
import UsbRoundedIcon from "@mui/icons-material/UsbRounded";
import { Button } from "@mui/material";
import type { MenuAction } from "@/components/ui";
import { goToSftp, requestForwardingRule } from "@/app/navigation";
import { openS3ForHost, openSftpForHost, openWebDavForHost } from "@/sftp/store";
import { openTerminal } from "@/terminal/store";
import type { ConnectProtocol, HostCard, HostSerial, Uuid } from "@/ipc/types";
import { tr } from "@/i18n";
import { openConsole } from "./console";
import { openRdp } from "./open";

/** The bits of a saved host an open needs: its id, the vault it came from, a title. */
export type HostRef = Pick<HostCard, "id" | "vaultId" | "label">;

export const PROTOCOL_NAME: Record<ConnectProtocol, string> = {
  ssh: "SSH",
  mosh: "Mosh",
  telnet: "Telnet",
};

/** What the primary Connect opens: a terminal protocol, the share in Files, or the console. */
export type ConnectTarget = ConnectProtocol | "webdav" | "s3" | "serial" | "rdp";

/** Opens the host's S3 bucket in the files view. */
export function openS3(h: HostRef) {
  openS3ForHost(h.id, h.label, h.vaultId);
  goToSftp();
}

/** Opens the host's WebDAV share in the files view. */
export function openWebDav(h: HostRef) {
  openWebDavForHost(h.id, h.label, h.vaultId);
  goToSftp();
}

/** Opens a saved host the way its primary section dictates. */
export function connectTo(h: HostRef, target: ConnectTarget | null, serial?: HostSerial | null) {
  if (target === "serial") {
    if (serial) void openConsole(h, serial);
  } else if (target === "rdp") openRdp(h);
  else if (target === "webdav") openWebDav(h);
  else if (target === "s3") openS3(h);
  else openTerminal({ kind: "host", host_id: h.id, vault_id: h.vaultId, protocol: target });
}

/**
 * Termius' `Connect ▸` submenu for a saved host: one entry per protocol
 * section, then SFTP and port forwarding, which need the SSH one, and the
 * WebDAV share when the host has one.
 */
export function connectActions(
  h: HostRef,
  protocols: ConnectProtocol[],
  webdav = false,
  s3 = false,
  serial: HostSerial | null = null,
): MenuAction[] {
  const ssh = protocols.includes("ssh");
  return [
    ...protocols.map((p) => ({
      label: tr("with {value}", { value: PROTOCOL_NAME[p] }),
      icon: <TerminalRoundedIcon fontSize="small" />,
      onClick: () =>
        openTerminal({ kind: "host", host_id: h.id, vault_id: h.vaultId, protocol: p }),
    })),
    ...(serial
      ? [
          {
            label: tr("Serial console"),
            icon: <UsbRoundedIcon fontSize="small" />,
            onClick: () => void openConsole(h, serial),
          },
        ]
      : []),
    {
      label: ssh ? tr("with SFTP") : tr("with SFTP (needs an SSH section)"),
      icon: <FolderCopyRoundedIcon fontSize="small" />,
      disabled: !ssh,
      divider: protocols.length > 0,
      onClick: () => {
        openSftpForHost(h.id, h.label, h.vaultId);
        goToSftp();
      },
    },
    ...(webdav
      ? [
          {
            label: tr("with WebDAV"),
            icon: <CloudRoundedIcon fontSize="small" />,
            onClick: () => openWebDav(h),
          },
        ]
      : []),
    ...(s3
      ? [
          {
            label: tr("with S3"),
            icon: <CloudRoundedIcon fontSize="small" />,
            onClick: () => openS3(h),
          },
        ]
      : []),
    {
      label: ssh ? tr("Port forwarding") : tr("Port forwarding (needs an SSH section)"),
      icon: <SwapHorizRoundedIcon fontSize="small" />,
      disabled: !ssh,
      onClick: () => requestForwardingRule(h.id),
    },
  ];
}

/** Full-width primary Connect at the bottom of Host Details, as in Termius. */
export function ConnectButton({
  hostId,
  vaultId,
  label = "",
  target,
  disabled,
  onClick,
}: {
  hostId: Uuid | null;
  vaultId: Uuid;
  label?: string;
  /** Section to open; `null` lets the host pick (SSH, or Mosh when enabled). */
  target?: ConnectTarget | null;
  disabled?: boolean;
  /** Runs instead of opening the saved host (e.g. save first, then connect). */
  onClick?: () => void;
}) {
  const webdav = target === "webdav" || target === "s3";
  return (
    <Button
      fullWidth
      variant="contained"
      size="large"
      disabled={disabled}
      startIcon={webdav ? <FolderCopyRoundedIcon /> : <PlayArrowRoundedIcon />}
      onClick={
        onClick ??
        (() => {
          if (hostId) connectTo({ id: hostId, vaultId, label }, target ?? null);
        })
      }
      sx={{ height: 40, borderRadius: 2.5, fontWeight: 600 }}
    >
      {webdav ? tr("Open Files") : tr("Connect")}
    </Button>
  );
}
