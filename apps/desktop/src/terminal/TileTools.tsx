import { useMemo, useState } from "react";
import { Box, IconButton, Tooltip } from "@mui/material";
import GridViewRoundedIcon from "@mui/icons-material/GridViewRounded";
import KeyboardCommandKeyRoundedIcon from "@mui/icons-material/KeyboardCommandKeyRounded";
import ViewListRoundedIcon from "@mui/icons-material/ViewListRounded";
import WorkspacesRoundedIcon from "@mui/icons-material/WorkspacesRounded";
import { ActionMenu, type MenuAction } from "@/components/ui";
import { useHosts } from "@/ipc/hooks";
import { withHint } from "@/app/shortcuts";
import { tr } from "@/i18n";
import { hostGroupPaths, liveGroups, tagGroupNames, type CommandTarget } from "./commandTargets";
import { MAX_PANES } from "./layout";
import { useSessionGroups } from "./useSessionGroups";
import {
  openGroupView,
  sessionGroupLabel,
  paneHostInfo,
  splitIntoGrid,
  tileTab,
  tileTarget,
  toggleCommandWindow,
  useTerminal,
  type TerminalTab,
} from "./store";

const PRESETS = [2, 4, 6, 9] as const;

/** Opens the command window, which was only reachable by shortcut or palette. */
export function CommandWindowButton() {
  const open = useTerminal((s) => s.commandWindow.open);
  return (
    <Tooltip title={withHint(tr("Command window: send to several sessions"), "term.commandWindow")}>
      <IconButton
        onClick={() => toggleCommandWindow()}
        aria-label={tr("Command window")}
        sx={open ? { color: "text.primary", bgcolor: "action.selected" } : undefined}
      >
        <KeyboardCommandKeyRoundedIcon fontSize="small" />
      </IconButton>
    </Tooltip>
  );
}

/**
 * Tiles: grid presets for this tab, and gathering a tab group, host group or
 * tag (the automatic groups) into one tab of tiles.
 */
export function TileButton({ tab }: { tab: TerminalTab }) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const tabs = useTerminal((s) => s.tabs);
  const panes = useTerminal((s) => s.panes);
  const groups = useTerminal((s) => s.tabGroups);
  const hosts = useHosts(null);

  const { tagList, hostGroupList } = useMemo(() => {
    const s = { tabs, panes } as Parameters<typeof paneHostInfo>[1];
    const infos = tabs.flatMap((t) => t.paneIds).map((id) => paneHostInfo(id, s));
    return {
      tagList: tagGroupNames(infos.flatMap((i) => [...i.tags])),
      hostGroupList: hostGroupPaths(infos.map((i) => i.groupPath)),
    };
    // hosts.data: tags and groups change when the host list reloads
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tabs, panes, hosts.data]);
  const groupList = Object.values(liveGroups(groups, tabs)).sort((a, b) =>
    a.name.localeCompare(b.name),
  );

  const tile = (target: CommandTarget) => () => tileTarget(target);

  const sessionCount = tabs.reduce((n, t) => n + t.paneIds.length, 0);
  const items: MenuAction[] = [
    {
      label: tr("Arrange as grid"),
      icon: <GridViewRoundedIcon fontSize="small" />,
      disabled: tab.paneIds.length < 2,
      onClick: () => tileTab(tab.id),
    },
    ...PRESETS.map((n, i) => ({
      label: tr("{n} tiles", { n }),
      disabled: tab.paneIds.length >= n,
      divider: i === PRESETS.length - 1,
      onClick: () => splitIntoGrid(tab.id, n),
    })),
    {
      label:
        sessionCount > MAX_PANES
          ? tr("Tile all tabs (first {max})", { max: MAX_PANES })
          : tr("Tile all tabs"),
      disabled: tabs.length < 2,
      onClick: tile({ kind: "all" }),
    },
  ];
  if (groupList.length > 0) {
    items.push({
      label: tr("Tile a tab group"),
      items: groupList.map((g) => ({
        label: g.name,
        icon: (
          <Box sx={{ width: 10, height: 10, mx: 0.5, borderRadius: "50%", bgcolor: g.color }} />
        ),
        onClick: tile({ kind: "group", id: g.id }),
      })),
    });
  }
  if (hostGroupList.length > 0) {
    items.push({
      label: tr("Tile a host group"),
      items: hostGroupList.map((path) => ({
        label: path.join(" / "),
        onClick: tile({ kind: "hostGroup", path }),
      })),
    });
  }
  if (tagList.length > 0) {
    items.push({
      label: tr("Tile a tag"),
      items: tagList.map((tag) => ({ label: tag, onClick: tile({ kind: "tag", tag }) })),
    });
  }

  return (
    <>
      <Tooltip title={tr("Tiles")}>
        <IconButton
          onClick={(e) => setAnchor(e.currentTarget)}
          aria-label={tr("Tiles")}
          aria-haspopup="menu"
        >
          <GridViewRoundedIcon fontSize="small" />
        </IconButton>
      </Tooltip>
      <ActionMenu anchor={anchor} onClose={() => setAnchor(null)} items={items} />
    </>
  );
}

/**
 * Session groups in the tab bar: every tab group, host group and tag of the
 * open sessions, each opened as one tab with a session sidebar or as tiles.
 */
export function GroupsButton() {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const groups = useSessionGroups();
  if (groups.length === 0) return null;
  const sections: { kind: (typeof groups)[number]["kind"]; title: string }[] = [
    { kind: "group", title: tr("Tab groups") },
    { kind: "hostGroup", title: tr("Host groups") },
    { kind: "tag", title: tr("Tags") },
  ];
  const items: MenuAction[] = [];
  for (const { kind, title } of sections) {
    const list = groups.filter((g) => g.kind === kind);
    if (list.length === 0) continue;
    const last = items[items.length - 1];
    if (last) last.divider = true;
    items.push({ label: title, disabled: true });
    for (const g of list) {
      const n = g.paneIds.length;
      items.push({
        label: `${kind === "tag" ? "#" : ""}${g.label} (${n})`,
        icon: g.color ? (
          <Box sx={{ width: 10, height: 10, mx: 0.5, borderRadius: "50%", bgcolor: g.color }} />
        ) : undefined,
        items: [
          {
            label: tr("Show as list"),
            icon: <ViewListRoundedIcon fontSize="small" />,
            onClick: () => openGroupView(g.target, "list", sessionGroupLabel(kind, g.label)),
          },
          {
            label: tr("Show as tiles"),
            icon: <GridViewRoundedIcon fontSize="small" />,
            onClick: () => openGroupView(g.target, "split", sessionGroupLabel(kind, g.label)),
          },
        ],
      });
    }
  }
  return (
    <>
      <Tooltip title={tr("Session groups")}>
        <IconButton
          onClick={(e) => setAnchor(e.currentTarget)}
          aria-label={tr("Session groups")}
          aria-haspopup="menu"
        >
          <WorkspacesRoundedIcon fontSize="small" />
        </IconButton>
      </Tooltip>
      <ActionMenu anchor={anchor} onClose={() => setAnchor(null)} items={items} />
    </>
  );
}
