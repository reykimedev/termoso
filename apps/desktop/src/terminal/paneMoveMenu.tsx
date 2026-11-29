import { useState, type ReactNode } from "react";
import { Box } from "@mui/material";
import TabRoundedIcon from "@mui/icons-material/TabRounded";
import OpenInNewRoundedIcon from "@mui/icons-material/OpenInNewRounded";
import WorkspacesRoundedIcon from "@mui/icons-material/WorkspacesRounded";
import type { MenuAction } from "@/components/ui";
import type { Uuid } from "@/ipc/types";
import { NameDialog } from "@/sftp/dialogs";
import { tr } from "@/i18n";
import { liveGroups } from "./commandTargets";
import {
  ensureTabGroup,
  movePaneToNewTab,
  setActivePane,
  setTabInGroup,
  terminalStore,
  useTerminal,
} from "./store";
import { canMoveTab, newWindowLabel, openTabInNewWindow } from "./tabWindows";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

/**
 * "Move to …" actions for one session, for the tile header and the session list. A session that
 * shares its tab with others first gets a tab of its own, since groups and windows hold tabs.
 */
export function usePaneMoveActions(paneId: Uuid): { items: MenuAction[]; dialog: ReactNode } {
  const tab = useTerminal((s) => s.tabs.find((t) => t.paneIds.includes(paneId)));
  const tabs = useTerminal((s) => s.tabs);
  const allGroups = useTerminal((s) => s.tabGroups);
  const connecting = useTerminal((s) => s.panes[paneId]?.status === "connecting");
  const [newGroup, setNewGroup] = useState(false);
  if (!tab) return { items: [], dialog: null };
  const shared = tab.paneIds.length > 1;
  const ownTab = (): string | null => {
    const current = terminalStore.get().tabs.find((t) => t.paneIds.includes(paneId));
    if (!current) return null;
    return current.paneIds.length > 1 ? movePaneToNewTab(paneId) : current.id;
  };
  const groups = Object.values(liveGroups(allGroups, tabs)).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  const toGroup = (groupId: string) => {
    const id = ownTab();
    if (id) setTabInGroup(id, groupId, true);
  };
  const items: MenuAction[] = [
    {
      label: tr("Move to own tab"),
      icon: <TabRoundedIcon fontSize="small" />,
      disabled: !shared,
      onClick: () => void ownTab(),
    },
    {
      label: tr("Move to tab group"),
      icon: <WorkspacesRoundedIcon fontSize="small" />,
      items: [
        ...groups.map((g) => ({
          label: g.name,
          icon: (
            <Box sx={{ width: 10, height: 10, mx: 0.5, borderRadius: "50%", bgcolor: g.color }} />
          ),
          // Already its tab's group with nothing else in the tab: nothing to move.
          disabled: !shared && tab.groupIds.includes(g.id),
          onClick: () => toGroup(g.id),
        })),
        {
          label: tr("New tab group…"),
          divider: groups.length > 0,
          onClick: () => setNewGroup(true),
        },
      ],
    },
    {
      label: newWindowLabel(),
      icon: <OpenInNewRoundedIcon fontSize="small" />,
      disabled: IS_WEB ? false : connecting || (!shared && !canMoveTab(tab)),
      divider: true,
      onClick: () => {
        if (IS_WEB) {
          // The web opens a fresh connection to the same host; the session stays here.
          setActivePane(paneId);
          void openTabInNewWindow(tab.id);
          return;
        }
        const id = ownTab();
        if (id) void openTabInNewWindow(id);
      },
    },
  ];
  const dialog = newGroup ? (
    <NameDialog
      open
      title={tr("New tab group")}
      label={tr("Name")}
      initial=""
      confirmLabel={tr("Create")}
      onCancel={() => setNewGroup(false)}
      onConfirm={(name) => {
        setNewGroup(false);
        toGroup(ensureTabGroup(name));
      }}
    />
  ) : null;
  return { items, dialog };
}
