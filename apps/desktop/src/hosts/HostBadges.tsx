import type { ComponentType } from "react";
import { Box, Chip, Tooltip } from "@mui/material";
import type { SvgIconProps } from "@mui/material";
import BadgeOutlinedIcon from "@mui/icons-material/BadgeOutlined";
import FingerprintIcon from "@mui/icons-material/Fingerprint";
import VerifiedUserOutlinedIcon from "@mui/icons-material/VerifiedUserOutlined";
import KeyRoundedIcon from "@mui/icons-material/KeyRounded";
import PasswordRoundedIcon from "@mui/icons-material/PasswordRounded";
import PersonOutlinedIcon from "@mui/icons-material/PersonOutlined";
import PersonOffOutlinedIcon from "@mui/icons-material/PersonOffOutlined";
import LinkOffRoundedIcon from "@mui/icons-material/LinkOffRounded";
import GppMaybeOutlinedIcon from "@mui/icons-material/GppMaybeOutlined";
import HubOutlinedIcon from "@mui/icons-material/HubOutlined";
import RouterOutlinedIcon from "@mui/icons-material/RouterOutlined";
import ShieldOutlinedIcon from "@mui/icons-material/ShieldOutlined";
import BoltRoundedIcon from "@mui/icons-material/BoltRounded";
import VpnLockRoundedIcon from "@mui/icons-material/VpnLockRounded";
import type { HostCard, HostCredential, HostReach, HostVpn, VpnState } from "@/ipc/types";
import { vpnStateLook } from "@/vpn/VpnStateChip";
import { openVpnNetwork } from "@/vpn/openVpnNetwork";
import { ReachBadge } from "@/vpn/ReachBadge";
import { goToPane } from "@/terminal/openSessions";
import { tr } from "@/i18n";

export interface HostFact {
  key: string;
  icon: ComponentType<SvgIconProps>;
  label: string;
  /** Needs attention (amber). */
  warn?: boolean;
}

const AUTH: Record<string, { icon: ComponentType<SvgIconProps>; label: () => string }> = {
  opkssh: { icon: BadgeOutlinedIcon, label: () => tr("OpenID (opkssh)") },
  ssh_id: { icon: FingerprintIcon, label: () => tr("SSH ID") },
  certificate: { icon: VerifiedUserOutlinedIcon, label: () => tr("Certificate") },
  key: { icon: KeyRoundedIcon, label: () => tr("SSH key") },
  password: { icon: PasswordRoundedIcon, label: () => tr("Password") },
};

/** Where a host's login comes from, as one line: "YubiKey (Personal) via Ops login". */
export function credentialSource(c: HostCredential): string {
  const vault =
    c.vaultKind === "personal"
      ? tr("Personal")
      : c.vaultKind === "local"
        ? tr("This device")
        : c.vaultName;
  const from = c.label
    ? tr("{label} ({vault})", { label: c.label, vault })
    : tr("Set on the host ({vault})", { vault });
  return c.memberLabel ? tr("{from} via {login}", { from, login: c.memberLabel }) : from;
}

/** The same facts, icons and order as the Android host rows. */
export function hostFacts(h: HostCard): HostFact[] {
  const b = h.badges;
  const out: HostFact[] = [];
  const auth = b?.auth ? AUTH[b.auth] : undefined;
  if (auth) {
    const source = b?.credential && !b.credentialUnlinked ? credentialSource(b.credential) : null;
    out.push({
      key: "auth",
      icon: auth.icon,
      label: source ? `${auth.label()} · ${source}` : auth.label(),
    });
  }
  if (b?.credentialUnlinked) {
    out.push({
      key: "link",
      icon: LinkOffRoundedIcon,
      label: tr("Link your credential for {login}", {
        login: b.credential?.memberLabel ?? tr("this login"),
      }),
      warn: true,
    });
  }
  if (b?.overlayPaused) {
    out.push({
      key: "overlay",
      icon: PersonOffOutlinedIcon,
      label: tr("My credentials paused"),
      warn: true,
    });
  } else if (b?.overlay) {
    out.push({ key: "overlay", icon: PersonOutlinedIcon, label: tr("My credentials") });
  }
  if (b?.hostKeyTrusted === false) {
    out.push({
      key: "hostKey",
      icon: GppMaybeOutlinedIcon,
      label: tr("Server key not yet trusted"),
      warn: true,
    });
  }
  if (b?.jump) out.push({ key: "jump", icon: HubOutlinedIcon, label: tr("Jump host") });
  if (b?.gateway) out.push({ key: "gateway", icon: RouterOutlinedIcon, label: tr("Gateway") });
  if (b?.proxy) out.push({ key: "proxy", icon: ShieldOutlinedIcon, label: tr("Proxy") });
  if (h.useMosh) out.push({ key: "mosh", icon: BoltRoundedIcon, label: tr("Mosh") });
  return out;
}

/** Product name of a VPN provider id; never hard-code one in labels. */
export function vpnProviderName(provider: string): string {
  if (provider === "netbird") return "NetBird";
  if (provider === "tailscale") return "Tailscale";
  return provider;
}

/**
 * The VPN network chip: coloured by tunnel state, outlined when the host
 * inherits the network from a group or tag. Click opens the network.
 */
export function VpnBadge({ vpn, state }: { vpn: HostVpn; state: VpnState | undefined }) {
  const look = vpnStateLook(state?.state ?? "off");
  const lines = [
    `${vpnProviderName(vpn.provider)} · ${look.label}`,
    vpn.inherited ? tr("From its group") : null,
    state?.error ?? null,
  ].filter(Boolean);
  return (
    <Tooltip title={lines.join(" · ")}>
      <Chip
        size="small"
        icon={<VpnLockRoundedIcon />}
        label={vpn.label}
        color={look.color}
        variant={vpn.inherited ? "outlined" : "filled"}
        aria-label={tr("VPN network {label}", { label: vpn.label })}
        onClick={(e) => {
          e.stopPropagation();
          openVpnNetwork(vpn.id);
        }}
        onDoubleClick={(e) => e.stopPropagation()}
        sx={{
          height: 20,
          maxWidth: 160,
          "& .MuiChip-label": { px: 0.75 },
          "& .MuiChip-icon": { fontSize: 14 },
        }}
      />
    </Tooltip>
  );
}

/** "Active" pill while the host has open sessions, like Android's; a click
 *  jumps to the most recent one. */
export function ActiveBadge({ panes }: { panes: readonly string[] }) {
  const label = panes.length === 1 ? tr("Active") : tr("{count} active", { count: panes.length });
  return (
    <Tooltip title={tr("Go to the session")}>
      <Chip
        size="small"
        color="success"
        icon={
          <Box
            component="span"
            sx={{
              width: 6,
              height: 6,
              borderRadius: "50%",
              bgcolor: "currentColor",
              ml: "6px !important",
            }}
          />
        }
        label={label}
        aria-label={tr("Open sessions: {count}", { count: panes.length })}
        onClick={(e) => {
          e.stopPropagation();
          const last = panes[panes.length - 1];
          if (last) goToPane(last);
        }}
        onDoubleClick={(e) => e.stopPropagation()}
        sx={{ height: 20, "& .MuiChip-label": { px: 0.75 } }}
      />
    </Tooltip>
  );
}

/** VPN chip, reachability (for networks that connect directly on the
 *  host's LAN) and the small fact icons, for host rows and cards. */
export function HostBadges({
  host,
  vpnState,
  reach,
  openPanes,
  size = 16,
}: {
  host: HostCard;
  vpnState?: VpnState;
  reach?: HostReach;
  /** Open sessions of this host. */
  openPanes?: readonly string[];
  size?: number;
}) {
  const facts = hostFacts(host);
  const active = openPanes && openPanes.length > 0;
  if (!host.vpn && facts.length === 0 && !active) return null;
  return (
    // Wraps onto a second line instead of running under the card's buttons; a long
    // network name is cut with an ellipsis rather than widening the card.
    <Box
      sx={{
        display: "flex",
        alignItems: "center",
        flexWrap: "wrap",
        gap: 0.5,
        minWidth: 0,
        maxWidth: "100%",
        "& .MuiChip-root": { maxWidth: "100%", minWidth: 0 },
      }}
    >
      {active && <ActiveBadge panes={openPanes} />}
      {host.vpn && <VpnBadge vpn={host.vpn} state={vpnState} />}
      {host.vpn && reach && <ReachBadge reach={reach} />}
      {facts.map((f) => (
        <Tooltip key={f.key} title={f.label}>
          <Box
            component="span"
            role="img"
            aria-label={f.label}
            sx={{
              display: "inline-flex",
              color: f.warn ? "warning.main" : "text.secondary",
            }}
          >
            <f.icon sx={{ fontSize: size }} />
          </Box>
        </Tooltip>
      ))}
    </Box>
  );
}
