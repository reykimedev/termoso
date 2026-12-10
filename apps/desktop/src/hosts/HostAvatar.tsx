import { Box, type SxProps, type Theme } from "@mui/material";
import CloudRoundedIcon from "@mui/icons-material/CloudRounded";
import LanguageRoundedIcon from "@mui/icons-material/LanguageRounded";
import DesktopWindowsRoundedIcon from "@mui/icons-material/DesktopWindowsRounded";
import DnsRoundedIcon from "@mui/icons-material/DnsRounded";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import UsbRoundedIcon from "@mui/icons-material/UsbRounded";
import SvgIcon, { type SvgIconProps } from "@mui/material/SvgIcon";
import type { HostCard, SessionInfo } from "@/ipc/types";
import { IconTile } from "@/components/ui";
import { sizes } from "@/theme/theme";
import { distroIcon, type DistroIcon } from "./distroIcons";
import { customIconSource } from "./customIcon";
import { pickedIcon } from "./icons";

/** Renders an image-backed custom icon without treating its contents as markup. */
export function CustomIconGlyph({ value, sx }: { value: string; sx?: SvgIconProps["sx"] }) {
  const src = customIconSource(value);
  if (!src) return null;
  return (
    <Box
      component="img"
      src={src}
      alt=""
      draggable={false}
      style={{ width: "1em", height: "1em", objectFit: "contain", display: "block" }}
      sx={sx}
    />
  );
}

/** Renders a distro glyph as a regular MUI icon (inherits `fontSize` / `color`). */
export function DistroGlyph({ icon, ...props }: { icon: DistroIcon } & SvgIconProps) {
  return (
    <SvgIcon viewBox="0 0 24 24" titleAccess={icon.title} {...props}>
      <path d={icon.path} />
    </SvgIcon>
  );
}

/** The icon a host shows: the user's pick first, otherwise whatever OS detection found. */
export function hostIcon(
  host: Pick<HostCard, "icon" | "osName"> | null | undefined,
): DistroIcon | null {
  if (!host) return null;
  return pickedIcon(host.icon) ?? distroIcon(host.osName);
}

/** Protocols a glyph can stand for: saved-host sections plus the session-only ones. */
export type GlyphProtocol = SessionInfo["protocol"] | "webdav" | "s3" | "web" | "rdp" | "none";

/** Glyph for a host's icon (chosen or detected), or the protocol fallback while unknown. */
export function HostGlyph({
  osName,
  icon: iconId,
  protocol,
  ...props
}: {
  osName: string | null | undefined;
  icon?: string | null | undefined;
  protocol: GlyphProtocol;
} & SvgIconProps) {
  const picked = pickedIcon(iconId);
  if (picked) return <DistroGlyph icon={picked} {...props} />;
  const customValue = customIconSource(iconId) ? iconId : null;
  if (customValue) return <CustomIconGlyph value={customValue} sx={props.sx} />;
  const detected = distroIcon(osName);
  if (detected) return <DistroGlyph icon={detected} {...props} />;
  return <ProtocolGlyph protocol={protocol} {...props} />;
}

/** Neutral glyph for a protocol: server, telnet/local terminal or serial plug. */
export function ProtocolGlyph({ protocol, ...props }: { protocol: GlyphProtocol } & SvgIconProps) {
  if (protocol === "telnet" || protocol === "local") return <TerminalRoundedIcon {...props} />;
  if (protocol === "serial") return <UsbRoundedIcon {...props} />;
  if (protocol === "webdav" || protocol === "s3") return <CloudRoundedIcon {...props} />;
  if (protocol === "web") return <LanguageRoundedIcon {...props} />;
  if (protocol === "rdp") return <DesktopWindowsRoundedIcon {...props} />;
  return <DnsRoundedIcon {...props} />;
}

/** Whether the host has a look of its own: a colour, a picked or custom icon, or a known OS. */
export function hasHostLook(
  host: Pick<HostCard, "icon" | "osName" | "color"> | null | undefined,
): boolean {
  if (!host) return false;
  return !!host.color || !!hostIcon(host) || !!customIconSource(host.icon);
}

/**
 * Host tile: the user's colour if set, else brand-coloured with the distro
 * logo once the OS is known, neutral before. Sessions use it too, so a session
 * looks like its host.
 */
export function HostAvatar({
  host,
  size = sizes.tile,
  sx,
}: {
  host: HostCard;
  size?: number;
  sx?: SxProps<Theme>;
}) {
  const icon = hostIcon(host);
  return (
    <IconTile size={size} color={host.color ?? icon?.color} sx={sx}>
      <HostGlyph osName={host.osName} icon={host.icon} protocol={host.protocol} />
    </IconTile>
  );
}
