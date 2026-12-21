import { Box, IconButton, Tooltip } from "@mui/material";
import FolderRoundedIcon from "@mui/icons-material/FolderRounded";
import MoreHorizRoundedIcon from "@mui/icons-material/MoreHorizRounded";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import PlayArrowRoundedIcon from "@mui/icons-material/PlayArrowRounded";
import FolderCopyRoundedIcon from "@mui/icons-material/FolderCopyRounded";
import KeyRoundedIcon from "@mui/icons-material/KeyRounded";
import CloudSyncOutlinedIcon from "@mui/icons-material/CloudSyncOutlined";
import type { MouseEvent, ReactNode } from "react";
import {
  hasWebDav,
  hostProtocols,
  type GroupNode,
  type HostCard,
  type VpnState,
  type HostReach,
} from "@/ipc/types";
import { CardGrid, CheckTile, EntityCard, IconTile, SectionTitle } from "@/components/ui";
import { DistroGlyph, CustomIconGlyph, HostAvatar } from "./HostAvatar";
import { customIconSource } from "./customIcon";
import { pickedIcon } from "./icons";
import type { HostDnd } from "./dnd";
import type { HostViewer } from "./presence";
import { HOST_ITEM_ATTR, hostItemKeyDown } from "./keyboardNav";
import { PresenceStack } from "./PresenceViews";
import { HostBadges, hostFacts } from "./HostBadges";
import { tr, trn } from "@/i18n";
import type { OtherItem } from "./otherItems";

export interface HostCollectionProps {
  groups: GroupNode[];
  hosts: HostCard[];
  /** Host open in the editor. */
  selectedId: string | null;
  /** Multi-selection (checkboxes / ⌘-click). */
  checked: ReadonlySet<string>;
  showPath: boolean;
  onOpenGroup: (id: string) => void;
  onEditGroup: (g: GroupNode) => void;
  onGroupContext: (g: GroupNode, e: MouseEvent<HTMLElement>) => void;
  /** Plain click connects; modifier keys turn it into a selection toggle / range. */
  onOpenHost: (h: HostCard, e: MouseEvent<HTMLElement>) => void;
  onEditHost: (h: HostCard) => void;
  onToggleHost: (h: HostCard) => void;
  onConnectHost: (h: HostCard) => void;
  onHostContext: (h: HostCard, e: MouseEvent<HTMLElement>) => void;
  /** Drag hosts onto group cards. */
  dnd?: HostDnd;
  /** Teammates connected right now, by host id (team vaults only). */
  presence?: ReadonlyMap<string, HostViewer[]>;
  /** Groups mirrored from a cloud account, by group id. */
  cloudSynced?: ReadonlySet<string>;
  /** Tunnel state of each VPN network the hosts use, by network id. */
  vpnStates?: Readonly<Record<string, VpnState>>;
  /** Reachability of hosts whose network connects directly on the LAN, by host id. */
  reach?: Readonly<Record<string, HostReach>>;
  /** Open terminal sessions by host id, for the "Active" badge. */
  openPanes?: ReadonlyMap<string, string[]>;
  /** Web links and clusters, listed with the hosts. */
  others?: OtherItem[];
  /** Web links and clusters in a group and its subgroups, for the group's line. */
  otherCountIn?: (groupId: string) => number;
}

const CLOUD_SHORT: Record<string, string> = {
  "Amazon AWS": "AWS",
  DigitalOcean: "DigitalOcean",
  azure: "Azure",
};

/** Termius' card line: protocols, then username, then tags, then the cloud it came from. */
export function hostSubtitle(h: HostCard) {
  const parts: string[] = [...hostProtocols(h)];
  if (h.protocol === "web") parts.push("web");
  if (h.rdpPort != null) parts.push("rdp");
  if (hasWebDav(h)) parts.push("webdav");
  if (h.console) parts.push(h.consoleSummary ? `serial ${h.consoleSummary}` : "serial");
  if (h.username) parts.push(h.username);
  const extra = h.extraAddresses?.length ?? 0;
  if (extra > 0) parts.push(trn(extra, "+{count} address", "+{count} addresses"));
  parts.push(...h.tags);
  if (h.cloudProvider) parts.push(CLOUD_SHORT[h.cloudProvider] ?? h.cloudProvider);
  return parts.join(", ");
}

/** `user@address:port` of the given protocol (primary by default), as typed in a terminal. */
export function hostTarget(h: HostCard, protocol: string = h.protocol) {
  if (protocol === "telnet" && h.protocol !== "telnet") {
    return `${h.address}:${h.telnetPort ?? 23}`;
  }
  return `${h.username ? `${h.username}@` : ""}${h.address}:${h.port}`;
}

export function groupSubtitle(g: GroupNode, others = 0) {
  const parts = [];
  if (g.groupCount > 0) parts.push(trn(g.groupCount, "{count} group", "{count} groups"));
  if (g.hostCount > 0 || others === 0)
    parts.push(trn(g.hostCount, "{count} host", "{count} hosts"));
  if (others > 0) parts.push(trn(others, "{count} other item", "{count} other items"));
  return parts.join(", ");
}

/** Card tile that doubles as the selection toggle (see `CheckTile`). */
export function SelectableTile({
  tile,
  checked,
  onToggle,
  size,
}: {
  tile: ReactNode;
  checked: boolean;
  onToggle: () => void;
  size: number;
}) {
  return (
    <Box
      role="checkbox"
      aria-checked={checked}
      aria-label={tr("Select")}
      tabIndex={-1}
      onClick={(e) => {
        e.stopPropagation();
        onToggle();
      }}
      onDoubleClick={(e) => e.stopPropagation()}
      sx={{ display: "flex", flexShrink: 0, cursor: "pointer" }}
    >
      <CheckTile tile={tile} checked={checked} hoverHint size={size} />
    </Box>
  );
}

export function GroupTile({ g, size, cloud }: { g: GroupNode; size?: number; cloud?: boolean }) {
  const picked = pickedIcon(g.icon);
  const custom = !picked && customIconSource(g.icon) ? g.icon : null;
  return (
    <IconTile size={size} color={g.color ?? picked?.color} sx={{ position: "relative" }}>
      {picked ? (
        <DistroGlyph icon={picked} />
      ) : custom ? (
        <CustomIconGlyph value={custom} />
      ) : (
        <FolderRoundedIcon />
      )}
      {cloud ? (
        <Tooltip title={tr("Synced with a cloud account")}>
          <CloudSyncOutlinedIcon
            sx={{
              position: "absolute",
              right: -3,
              bottom: -3,
              fontSize: "12px !important",
              color: "primary.main",
              bgcolor: "surface.high",
              borderRadius: "50%",
              p: "2px",
            }}
          />
        </Tooltip>
      ) : (
        g.hasConfig && (
          <Tooltip title={tr("Hosts inherit credentials from this group")}>
            <KeyRoundedIcon
              sx={{
                position: "absolute",
                right: -3,
                bottom: -3,
                fontSize: "12px !important",
                color: "primary.main",
                bgcolor: "surface.high",
                borderRadius: "50%",
                p: "2px",
              }}
            />
          </Tooltip>
        )
      )}
    </IconTile>
  );
}

export function HostGrid(p: HostCollectionProps) {
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 3 }}>
      {p.groups.length > 0 && (
        <Box>
          <SectionTitle>{tr("Groups")}</SectionTitle>
          <CardGrid min={240}>
            {p.groups.map((g) => (
              <EntityCard
                key={g.id}
                dense
                tile={<GroupTile g={g} cloud={p.cloudSynced?.has(g.id)} />}
                title={g.label}
                subtitle={groupSubtitle(g, p.otherCountIn?.(g.id))}
                onClick={() => p.onOpenGroup(g.id)}
                onContextMenu={(e) => p.onGroupContext(g, e)}
                extra={{
                  [HOST_ITEM_ATTR]: "",
                  onKeyDown: (e) => hostItemKeyDown(e, () => p.onOpenGroup(g.id)),
                }}
                drag={p.dnd?.dropGroup(g)}
                dropping={p.dnd?.dropping === g.id}
                actions={
                  <IconButton
                    aria-label={tr("Group options")}
                    onClick={(e) => {
                      e.stopPropagation();
                      p.onGroupContext(g, e);
                    }}
                  >
                    <MoreHorizRoundedIcon fontSize="small" />
                  </IconButton>
                }
              />
            ))}
          </CardGrid>
        </Box>
      )}
      {p.hosts.length + (p.others?.length ?? 0) > 0 && (
        <Box>
          {p.groups.length > 0 && <SectionTitle>{tr("Items")}</SectionTitle>}
          <CardGrid min={360}>
            {p.hosts.map((h) => {
              const isChecked = p.checked.has(h.id);
              return (
                <EntityCard
                  key={h.id}
                  className="entity-card"
                  tile={
                    <SelectableTile
                      tile={<HostAvatar host={h} />}
                      checked={isChecked}
                      onToggle={() => p.onToggleHost(h)}
                      size={40}
                    />
                  }
                  title={h.label || h.address}
                  subtitle={
                    p.showPath && h.groupPath.length > 0
                      ? `${hostSubtitle(h)} · ${h.groupPath.join(" / ")}`
                      : hostSubtitle(h)
                  }
                  meta={
                    (h.vpn != null || hostFacts(h).length > 0 || p.openPanes?.has(h.id)) && (
                      <HostBadges
                        host={h}
                        vpnState={h.vpn ? p.vpnStates?.[h.vpn.id] : undefined}
                        reach={p.reach?.[h.id]}
                        openPanes={p.openPanes?.get(h.id)}
                      />
                    )
                  }
                  selected={isChecked || h.id === p.selectedId}
                  onClick={(e) => p.onOpenHost(h, e)}
                  onContextMenu={(e) => p.onHostContext(h, e)}
                  extra={{
                    [HOST_ITEM_ATTR]: "",
                    onKeyDown: (e) => hostItemKeyDown(e, () => p.onConnectHost(h)),
                  }}
                  drag={p.dnd?.dragHost(h)}
                  sx={p.dnd?.dragging.has(h.id) ? { opacity: 0.45 } : undefined}
                  trailing={
                    <>
                      {p.presence?.has(h.id) && (
                        <PresenceStack viewers={p.presence.get(h.id) ?? []} />
                      )}
                      <ConnectHostButton host={h} onConnect={p.onConnectHost} />
                    </>
                  }
                  actions={
                    <>
                      <Tooltip title={tr("Edit")}>
                        <IconButton
                          aria-label={tr("Edit {label}", { label: h.label })}
                          onClick={(e) => {
                            e.stopPropagation();
                            p.onEditHost(h);
                          }}
                        >
                          <EditOutlinedIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                      <IconButton
                        aria-label={tr("Host options")}
                        onClick={(e) => {
                          e.stopPropagation();
                          p.onHostContext(h, e);
                        }}
                      >
                        <MoreHorizRoundedIcon fontSize="small" />
                      </IconButton>
                    </>
                  }
                />
              );
            })}
            {p.others?.map((o) => (
              <OtherItemCard key={o.id} item={o} />
            ))}
          </CardGrid>
        </Box>
      )}
    </Box>
  );
}

/** A web link or cluster card: a click opens it, the buttons edit or delete it. */
function OtherItemCard({ item: o }: { item: OtherItem }) {
  return (
    <EntityCard
      tile={<IconTile tone="info">{o.icon}</IconTile>}
      title={o.label}
      subtitle={o.subtitle}
      onClick={() => o.onOpen()}
      extra={{
        [HOST_ITEM_ATTR]: "",
        onKeyDown: (e) => hostItemKeyDown(e, o.onOpen),
      }}
      actions={<OtherItemActions item={o} />}
    />
  );
}

export function OtherItemActions({ item: o }: { item: OtherItem }) {
  return (
    <>
      {o.onEdit && (
        <Tooltip title={tr("Edit")}>
          <IconButton
            aria-label={tr("Edit {label}", { label: o.label })}
            onClick={(e) => {
              e.stopPropagation();
              o.onEdit?.();
            }}
          >
            <EditOutlinedIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      )}
      {o.onDelete && (
        <Tooltip title={tr("Delete")}>
          <IconButton
            aria-label={tr("Delete {label}", { label: o.label })}
            onClick={(e) => {
              e.stopPropagation();
              o.onDelete?.();
            }}
          >
            <DeleteOutlineRoundedIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      )}
    </>
  );
}

/** Always-visible Connect on host rows and cards (Files for WebDAV/S3-only hosts). */
export function ConnectHostButton({
  host,
  onConnect,
}: {
  host: HostCard;
  onConnect: (h: HostCard) => void;
}) {
  const none = host.protocol === "none";
  const files = hostProtocols(host).length === 0 && !none;
  const label = none
    ? tr("Add a connection")
    : host.protocol === "web"
      ? tr("Open web UI")
      : host.protocol === "rdp"
        ? tr("Open remote desktop")
        : files
          ? tr("Open Files")
          : tr("Connect");
  return (
    <Tooltip title={label}>
      <IconButton
        size="small"
        color="primary"
        aria-label={`${label} ${host.label || host.address}`}
        onClick={(e) => {
          e.stopPropagation();
          onConnect(host);
        }}
        onDoubleClick={(e) => e.stopPropagation()}
      >
        {none ? (
          <EditOutlinedIcon fontSize="small" />
        ) : files ? (
          <FolderCopyRoundedIcon fontSize="small" />
        ) : (
          <PlayArrowRoundedIcon fontSize="small" />
        )}
      </IconButton>
    </Tooltip>
  );
}
