import { IconButton, MenuItem, TextField, Tooltip, Typography } from "@mui/material";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import { Field, SectionCard } from "@/components/ui";
import { useHosts } from "@/ipc/hooks";
import type { Uuid, WebForm } from "@/ipc/types";
import { VpnNetworkField } from "@/vpn/VpnNetworkField";
import { tr } from "@/i18n";

/**
 * A host's Web section: how its web links are reached when that is not the
 * SSH section's way. Alone it makes a web-only host (a router, a NAS UI).
 */
export function WebSectionCard({
  vaultId,
  hostId,
  value,
  webOnly,
  inheritedTransportId,
  onChange,
  onRemove,
}: {
  vaultId: Uuid;
  hostId: Uuid | null;
  value: WebForm;
  /** No other section: the VPN network is picked here. */
  webOnly: boolean;
  inheritedTransportId?: Uuid | null;
  onChange: (v: WebForm) => void;
  onRemove: () => void;
}) {
  const hosts = useHosts(vaultId);
  const through = (hosts.data ?? []).filter((h) => h.id !== hostId && h.protocol === "ssh");
  return (
    <SectionCard
      title={tr("Web")}
      action={
        <Tooltip title={tr("Remove Web")}>
          <IconButton size="small" aria-label={tr("Remove Web")} onClick={onRemove}>
            <CloseRoundedIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      }
    >
      <Typography variant="caption" color="text.secondary">
        {webOnly
          ? tr("A web-only host: clicking it opens its web UI. Add the UIs under Web links.")
          : tr("How this host's web links are reached, when not the SSH way.")}
      </Typography>
      <Field label={tr("Through SSH host")}>
        <TextField
          select
          value={value.viaHostId ?? ""}
          onChange={(e) => onChange({ ...value, viaHostId: e.target.value || null })}
          helperText={tr("For a UI only that machine can reach. It connects on to this address.")}
        >
          <MenuItem value="">{tr("None")}</MenuItem>
          {through.map((h) => (
            <MenuItem key={h.id} value={h.id}>
              {h.label || h.address}
            </MenuItem>
          ))}
        </TextField>
      </Field>
      {webOnly && !value.viaHostId && (
        <VpnNetworkField
          vaultId={vaultId}
          value={value.transportId}
          inheritedId={inheritedTransportId}
          onChange={(id) => onChange({ ...value, transportId: id })}
        />
      )}
    </SectionCard>
  );
}
