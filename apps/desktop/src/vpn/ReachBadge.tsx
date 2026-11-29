import { Box, Button, Chip, Tooltip, Typography } from "@mui/material";
import { useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import HomeRoundedIcon from "@mui/icons-material/HomeRounded";
import VpnLockRoundedIcon from "@mui/icons-material/VpnLockRounded";
import CloudOffRoundedIcon from "@mui/icons-material/CloudOffRounded";
import HourglassEmptyRoundedIcon from "@mui/icons-material/HourglassEmptyRounded";
import type { HostReach } from "@/ipc/types";
import { tr } from "@/i18n";

type Color = "default" | "success" | "error";

/** Short label, colour and the sentence that explains a reachability state. */
export function reachLook(r: HostReach): {
  label: string;
  color: Color;
  outlined: boolean;
  icon: typeof HomeRoundedIcon;
  detail: string;
} {
  const untrusted = r.lanUntrusted
    ? " " + tr("A LAN address answered with a different server key, so it isn't used.")
    : "";
  const why = untrusted + resolvedNote(r);
  switch (r.state) {
    case "lan":
      return {
        label: tr("LAN"),
        color: "success",
        outlined: false,
        icon: HomeRoundedIcon,
        detail: tr("Reachable on this LAN at {address}: connects directly, without the VPN.", {
          address: r.lanAddress ?? "",
        }),
      };
    case "vpn":
      return {
        label: tr("Via VPN"),
        color: "success",
        outlined: false,
        icon: VpnLockRoundedIcon,
        detail:
          tr("Not on this LAN. Reachable through the VPN network ({ms} ms).", {
            ms: String(r.vpnMs ?? 0),
          }) + why,
      };
    case "vpn_off":
      return {
        label: tr("Via VPN"),
        color: "default",
        outlined: true,
        icon: VpnLockRoundedIcon,
        detail:
          tr("Not on this LAN. Connecting starts the VPN network; it isn't checked before.") +
          why,
      };
    case "unreachable":
      return {
        label: tr("Unreachable"),
        color: "error",
        outlined: false,
        icon: CloudOffRoundedIcon,
        detail:
          tr("Not on this LAN, and no answer through the VPN network.") +
          (r.error ? ` ${r.error}` : "") +
          why,
      };
    default:
      return {
        label: tr("Checking…"),
        color: "default",
        outlined: true,
        icon: HourglassEmptyRoundedIcon,
        detail: tr("Checking whether the host is on this LAN…"),
      };
  }
}

/** Why the host isn't on this LAN: what its name resolves to here. The
 *  lookup runs fresh on every check, so split DNS shows this segment's answer. */
export function resolvedNote(r: HostReach): string {
  const list = r.lanResolved;
  if (list.length === 0) return " " + tr("Its name doesn't resolve on this network.");
  return " " + tr("Resolves to {addresses} here.", { addresses: list.join(", ") });
}

/** The chip on host rows and cards, next to the VPN network chip. */
export function ReachBadge({ reach }: { reach: HostReach }) {
  const look = reachLook(reach);
  const Icon = look.icon;
  return (
    <Tooltip title={look.detail}>
      <Chip
        size="small"
        icon={<Icon />}
        label={look.label}
        color={look.color}
        variant={look.outlined ? "outlined" : "filled"}
        aria-label={`${look.label}. ${look.detail}`}
        sx={{
          height: 20,
          "& .MuiChip-label": { px: 0.75 },
          "& .MuiChip-icon": { fontSize: 14 },
        }}
      />
    </Tooltip>
  );
}

/** Badge plus its sentence and "Check again", for the host editor. */
export function ReachLine({ reach }: { reach: HostReach }) {
  const qc = useQueryClient();
  const look = reachLook(reach);
  const recheck = async () => {
    await ipc.hostReachRecheck(reach.hostId);
    await qc.invalidateQueries({ queryKey: ["hostReach"] });
  };
  return (
    <Box sx={{ display: "flex", alignItems: "center", gap: 1, minWidth: 0 }}>
      <ReachBadge reach={reach} />
      <Typography variant="caption" color="text.secondary" sx={{ minWidth: 0, flex: 1 }}>
        {look.detail}
      </Typography>
      {reach.state !== "checking" && (
        <Button size="small" onClick={() => void recheck()}>
          {tr("Check again")}
        </Button>
      )}
    </Box>
  );
}
