import { useMemo } from "react";
import { useQueries } from "@tanstack/react-query";
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  IconButton,
  Stack,
  Tooltip,
  Typography,
} from "@mui/material";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import OpenInNewRoundedIcon from "@mui/icons-material/OpenInNewRounded";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import FolderRoundedIcon from "@mui/icons-material/FolderRounded";
import GridViewRoundedIcon from "@mui/icons-material/GridViewRounded";
import LocalOfferOutlinedIcon from "@mui/icons-material/LocalOfferOutlined";
import ViewListRoundedIcon from "@mui/icons-material/ViewListRounded";
import WorkspacesRoundedIcon from "@mui/icons-material/WorkspacesRounded";
import { EmptyState } from "@/components/EmptyState";
import { Page } from "@/components/PageHeader";
import {
  CardGrid,
  EntityCard,
  IconTile,
  SectionTitle,
  Toolbar,
  type TileTone,
} from "@/components/ui";
import { goToSection } from "@/app/navigation";
import * as ipc from "@/ipc/commands";
import { keys } from "@/ipc/hooks";
import type { HostCard, Uuid } from "@/ipc/types";
import { HostAvatar } from "@/hosts/HostAvatar";
import { relativeTime } from "@/hosts/HostList";
import {
  openGroupView,
  requestClosePanes,
  sessionGroupLabel,
  useTerminal,
  type PaneStatus,
} from "@/terminal/store";
import type { SessionGroup } from "@/terminal/sessionGroups";
import { useSessionGroups } from "@/terminal/useSessionGroups";
import { goToPane, openSessions } from "@/terminal/openSessions";
import { tr } from "@/i18n";
import { useScrollMemory } from "@/lib/scrollMemory";
import { AdminChip, isAdminTarget } from "@/components/AdminChip";

const STATUS: Record<PaneStatus, { tone: TileTone; label: () => string }> = {
  connecting: { tone: "warning", label: () => tr("Connecting…") },
  connected: { tone: "accent", label: () => tr("Connected") },
  exited: { tone: "neutral", label: () => tr("Ended") },
  error: { tone: "danger", label: () => tr("Failed") },
  closed: { tone: "neutral", label: () => tr("Closed") },
};

const CHIP: Record<TileTone, "success" | "warning" | "error" | "default"> = {
  accent: "success",
  warning: "warning",
  danger: "error",
  neutral: "default",
  info: "default",
  purple: "default",
};

/** Every open terminal session in one place, like the Connections tab on
 *  Android: jump to one, or close one or all of them. */
export function SessionsPage() {
  const tabs = useTerminal((s) => s.tabs);
  const panes = useTerminal((s) => s.panes);
  const tabGroups = useTerminal((s) => s.tabGroups);
  const list = useMemo(() => openSessions({ tabs, panes }), [tabs, panes]);
  const groups = useSessionGroups();
  const scrollRef = useScrollMemory("sessions");
  // Saved hosts of the sessions, for their avatar and name while connecting.
  const vaultIds = useMemo(
    () => [
      ...new Set(
        list.flatMap(({ pane }) =>
          pane.target.kind === "host" ? [pane.target.vault_id ?? null] : [],
        ),
      ),
    ],
    [list],
  );
  const hostLists = useQueries({
    queries: vaultIds.map((v) => ({ queryKey: keys.hosts(v), queryFn: () => ipc.hostsList(v) })),
  });
  const hostById = new Map<Uuid, HostCard>();
  for (const q of hostLists) for (const h of q.data ?? []) hostById.set(h.id, h);

  return (
    <Page>
      <Toolbar
        trailing={
          list.length > 0 && (
            <Button
              color="error"
              startIcon={<CloseRoundedIcon />}
              onClick={() => requestClosePanes(list.map((s) => s.pane.id))}
            >
              {tr("Close all")}
            </Button>
          )
        }
      >
        <Typography variant="body1" sx={{ fontWeight: 600 }}>
          {list.length === 0
            ? tr("Sessions")
            : list.length === 1
              ? tr("1 open session")
              : tr("{count} open sessions", { count: list.length })}
        </Typography>
      </Toolbar>
      <Box ref={scrollRef} sx={{ flex: 1, minHeight: 0, overflowY: "auto", px: 3, py: 2 }}>
        {list.length === 0 ? (
          <EmptyState
            icon={<TerminalRoundedIcon />}
            title={tr("No open sessions")}
            description={tr(
              "Connect to a host and its session shows up here, ready to jump to or close.",
            )}
            action={
              <Button variant="outlined" onClick={() => goToSection("hosts")}>
                {tr("Pick a host to connect")}
              </Button>
            }
          />
        ) : (
          <>
            {groups.length > 0 && (
              <Box sx={{ mb: 3 }}>
                <SectionTitle>{tr("Groups")}</SectionTitle>
                <CardGrid min={380}>
                  {groups.map((g) => (
                    <GroupCard key={g.key} group={g} />
                  ))}
                </CardGrid>
              </Box>
            )}
            {groups.length > 0 && <SectionTitle>{tr("Sessions")}</SectionTitle>}
            <CardGrid min={340}>
              {list.map(({ pane, tab }) => {
                const status = STATUS[pane.status];
                const host = pane.hostId ? hostById.get(pane.hostId) : undefined;
                const title =
                  pane.status === "connecting" && host ? host.label || host.address : pane.title;
                const groups = tab.groupIds.flatMap((id) => tabGroups[id]?.name ?? []);
                const where = [
                  tab.name,
                  tab.paneIds.length > 1 ? tr("split") : null,
                  ...groups,
                ].filter(Boolean);
                return (
                  <EntityCard
                    key={pane.id}
                    tile={
                      host ? (
                        <HostAvatar host={host} />
                      ) : (
                        <IconTile tone={status.tone}>
                          <TerminalRoundedIcon />
                        </IconTile>
                      )
                    }
                    title={title}
                    subtitle={[
                      pane.subtitle || (host ? host.address : null),
                      pane.startedAt
                        ? tr("started {when}", { when: relativeTime(pane.startedAt) })
                        : null,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                    meta={
                      where.length > 0 && (
                        <Typography variant="caption" color="text.secondary" noWrap>
                          {where.join(" · ")}
                        </Typography>
                      )
                    }
                    onClick={() => goToPane(pane.id)}
                    sx={
                      isAdminTarget(pane.target)
                        ? { boxShadow: "inset 3px 0 0 0 var(--mui-palette-error-main)" }
                        : undefined
                    }
                    trailing={
                      <Stack direction="row" spacing={0.5} sx={{ alignItems: "center" }}>
                        {isAdminTarget(pane.target) && <AdminChip />}
                        <Chip
                          size="small"
                          icon={
                            pane.status === "connecting" ? (
                              <CircularProgress size={10} color="inherit" />
                            ) : undefined
                          }
                          label={status.label()}
                          color={CHIP[status.tone]}
                          variant="outlined"
                          sx={{ height: 20, "& .MuiChip-label": { px: 0.75 } }}
                        />
                      </Stack>
                    }
                    actions={
                      <>
                        <Tooltip title={tr("Go to the session")}>
                          <IconButton
                            aria-label={tr("Go to {title}", { title })}
                            onClick={(e) => {
                              e.stopPropagation();
                              goToPane(pane.id);
                            }}
                          >
                            <OpenInNewRoundedIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                        <Tooltip title={tr("Close session")}>
                          <IconButton
                            aria-label={tr("Close {title}", { title })}
                            onClick={(e) => {
                              e.stopPropagation();
                              requestClosePanes([pane.id]);
                            }}
                          >
                            <CloseRoundedIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                      </>
                    }
                  />
                );
              })}
            </CardGrid>
          </>
        )}
      </Box>
    </Page>
  );
}

const GROUP_KIND = {
  group: { icon: WorkspacesRoundedIcon, label: () => tr("Tab group") },
  hostGroup: { icon: FolderRoundedIcon, label: () => tr("Host group") },
  tag: { icon: LocalOfferOutlinedIcon, label: () => tr("Tag") },
} as const;

/** A group of open sessions: open them as one tab with a session sidebar, or as tiles. */
function GroupCard({ group }: { group: SessionGroup }) {
  const kind = GROUP_KIND[group.kind];
  const count = group.paneIds.length;
  const asList = () =>
    openGroupView(group.target, "list", sessionGroupLabel(group.kind, group.label));
  return (
    <EntityCard
      dense
      tile={
        <IconTile size={32} color={group.color ?? undefined}>
          <kind.icon sx={{ fontSize: 18 }} />
        </IconTile>
      }
      title={group.kind === "tag" ? `#${group.label}` : group.label}
      subtitle={[
        kind.label(),
        count === 1 ? tr("1 session") : tr("{count} sessions", { count }),
      ].join(" · ")}
      onClick={asList}
      trailing={
        <>
          <Tooltip title={tr("Open as one tab with a list of its sessions")}>
            <Button
              size="small"
              startIcon={<ViewListRoundedIcon />}
              onClick={(e) => {
                e.stopPropagation();
                asList();
              }}
            >
              {tr("List")}
            </Button>
          </Tooltip>
          <Tooltip title={tr("Open as tiles in one tab")}>
            <Button
              size="small"
              startIcon={<GridViewRoundedIcon />}
              onClick={(e) => {
                e.stopPropagation();
                openGroupView(group.target, "split", sessionGroupLabel(group.kind, group.label));
              }}
            >
              {tr("Tiles")}
            </Button>
          </Tooltip>
        </>
      }
    />
  );
}
