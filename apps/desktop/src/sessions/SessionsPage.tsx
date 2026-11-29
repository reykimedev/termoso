import { useMemo } from "react";
import { useQueries } from "@tanstack/react-query";
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  IconButton,
  Tooltip,
  Typography,
} from "@mui/material";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import OpenInNewRoundedIcon from "@mui/icons-material/OpenInNewRounded";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import { EmptyState } from "@/components/EmptyState";
import { Page } from "@/components/PageHeader";
import { CardGrid, EntityCard, IconTile, Toolbar, type TileTone } from "@/components/ui";
import { goToSection } from "@/app/navigation";
import * as ipc from "@/ipc/commands";
import { keys } from "@/ipc/hooks";
import type { HostCard, Uuid } from "@/ipc/types";
import { HostAvatar } from "@/hosts/HostAvatar";
import { relativeTime } from "@/hosts/HostList";
import { requestClosePanes, useTerminal, type PaneStatus } from "@/terminal/store";
import { goToPane, openSessions } from "@/terminal/openSessions";
import { tr } from "@/i18n";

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
          {list.length === 1
            ? tr("1 open session")
            : tr("{count} open sessions", { count: list.length })}
        </Typography>
      </Toolbar>
      <Box sx={{ flex: 1, minHeight: 0, overflowY: "auto", px: 3, py: 2 }}>
        {list.length === 0 ? (
          <EmptyState
            icon={<TerminalRoundedIcon />}
            title={tr("No open sessions")}
            description={tr("Sessions you open from your hosts show up here.")}
            action={
              <Button variant="contained" onClick={() => goToSection("hosts")}>
                {tr("Go to Hosts")}
              </Button>
            }
          />
        ) : (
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
                  trailing={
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
        )}
      </Box>
    </Page>
  );
}
