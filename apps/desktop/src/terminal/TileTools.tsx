import { useMemo, useState } from "react";
import { Box, IconButton, Tooltip } from "@mui/material";
import GridViewRoundedIcon from "@mui/icons-material/GridViewRounded";
import KeyboardCommandKeyRoundedIcon from "@mui/icons-material/KeyboardCommandKeyRounded";
import { ActionMenu, type MenuAction } from "@/components/ui";
import { useHosts } from "@/ipc/hooks";
import { withHint } from "@/app/shortcuts";
import { tr } from "@/i18n";
import { hostGroupPaths, liveGroups, tagGroupNames, type CommandTarget } from "./commandTargets";
import { MAX_PANES } from "./layout";
import {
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
