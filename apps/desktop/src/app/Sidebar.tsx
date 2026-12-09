import {
  Badge,
  Box,
  CircularProgress,
  Divider,
  IconButton,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Tooltip,
  Typography,
} from "@mui/material";
import DnsRoundedIcon from "@mui/icons-material/DnsRounded";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import FolderRoundedIcon from "@mui/icons-material/FolderRounded";
import SwapHorizRoundedIcon from "@mui/icons-material/SwapHorizRounded";
import CodeRoundedIcon from "@mui/icons-material/CodeRounded";
import KeyRoundedIcon from "@mui/icons-material/KeyRounded";
import VerifiedUserRoundedIcon from "@mui/icons-material/VerifiedUserRounded";
import BadgeRoundedIcon from "@mui/icons-material/BadgeRounded";
import HubRoundedIcon from "@mui/icons-material/HubRounded";
import ArticleRoundedIcon from "@mui/icons-material/ArticleRounded";
import SettingsRoundedIcon from "@mui/icons-material/SettingsRounded";
import CloudOffRoundedIcon from "@mui/icons-material/CloudOffRounded";
import CloudDoneRoundedIcon from "@mui/icons-material/CloudDoneRounded";
import CloudSyncRoundedIcon from "@mui/icons-material/CloudSyncRounded";
import ErrorOutlineRoundedIcon from "@mui/icons-material/ErrorOutlineRounded";
import KeyboardDoubleArrowLeftRoundedIcon from "@mui/icons-material/KeyboardDoubleArrowLeftRounded";
import KeyboardDoubleArrowRightRoundedIcon from "@mui/icons-material/KeyboardDoubleArrowRightRounded";
import { Fragment, type ReactNode } from "react";
import { useAccount, useAppInfo, useTeams } from "@/ipc/hooks";
import type { AccountStatus } from "@/ipc/types";
import { sizes } from "@/theme/theme";
import { useTerminal } from "@/terminal/store";
import { isOpen } from "@/terminal/openSessions";
import {
  goToSection,
  goToSettings,
  goToSftp,
  isSftpTab,
  toggleNavExpanded,
  useNav,
  type Section,
} from "./navigation";
import { withHint } from "./shortcuts";
import { HOME_TAB } from "@/terminal/store";
import { useActiveVault, vaultAudience, vaultName } from "./vault";
import { tr, msg } from "@/i18n";
import { VpnStatusStrip } from "@/vpn/VpnStatusStrip";

interface Item {
  id: Section | "sftp" | "settings";
  label: string;
  icon: ReactNode;
  /** Starts a new group: a thin divider above it. */
  group?: boolean;
}

const items: Item[] = [
  { id: "hosts", label: msg("Hosts"), icon: <DnsRoundedIcon fontSize="small" /> },
  {
    id: "sessions",
    label: msg("Sessions"),
    icon: <TerminalRoundedIcon fontSize="small" />,
  },
  { id: "sftp", label: msg("SFTP"), icon: <FolderRoundedIcon fontSize="small" /> },
  { id: "keychain", label: msg("Keychain"), icon: <KeyRoundedIcon fontSize="small" /> },
  {
    id: "forwarding",
    label: msg("Port Forwarding"),
    icon: <SwapHorizRoundedIcon fontSize="small" />,
  },
  { id: "snippets", label: msg("Snippets"), icon: <CodeRoundedIcon fontSize="small" /> },
  {
    id: "knownHosts",
    group: true,
    label: msg("Known Hosts"),
    icon: <VerifiedUserRoundedIcon fontSize="small" />,
  },
  {
    id: "oidcProviders",
    label: msg("OpenID Providers"),
    icon: <BadgeRoundedIcon fontSize="small" />,
  },
  {
    id: "vpnNetworks",
    label: msg("VPN Networks"),
    icon: <HubRoundedIcon fontSize="small" />,
  },
  { id: "logs", group: true, label: msg("Logs"), icon: <ArticleRoundedIcon fontSize="small" /> },
];

const go = (id: Item["id"]) =>
  id === "sftp" ? goToSftp() : id === "settings" ? goToSettings() : goToSection(id);

/**
 * Section navigation. `compact` = the icon strip shown next to terminals (labels in
 * tooltips); `collapsible` adds the button that goes back to the strip.
 */
export function Sidebar({
  compact = false,
  collapsible = false,
}: {
  compact?: boolean;
  collapsible?: boolean;
}) {
  const section = useNav((s) => s.section);
  const settingsOpen = useNav((s) => s.settingsOpen);
  const sftp = useTerminal((s) => isSftpTab(s.activeTabId));
  const home = useTerminal((s) => s.activeTabId === HOME_TAB);
  const openCount = useTerminal((s) => Object.values(s.panes).filter(isOpen).length);
  const { data: info } = useAppInfo();
  const { data: account } = useAccount();
  // Next to a terminal no section is "current": the page is hidden behind the tab.
  const isSelected = (id: Item["id"]) => (id === "sftp" ? sftp : home && !sftp && section === id);

  if (compact) return <IconStrip isSelected={isSelected} openCount={openCount} />;

  return (
    <Box
      component="nav"
      sx={{
        width: sizes.sidebar,
        flexShrink: 0,
        display: "flex",
        flexDirection: "column",
        bgcolor: "surface.lowest",
        borderRight: 1,
        borderColor: "border.light",
      }}
    >
      <List disablePadding sx={{ flex: 1, overflowY: "auto", px: 1, pt: 1 }}>
        <VaultHeader />
        {items.map((item) => (
          <Fragment key={item.id}>
            {item.group && <Divider sx={{ my: 0.75, mx: 1 }} />}
            <NavItem
              item={item}
              count={item.id === "sessions" ? openCount : undefined}
              selected={isSelected(item.id)}
              onClick={() => go(item.id)}
            />
          </Fragment>
        ))}
      </List>
      <Box sx={{ px: 1, pb: 1 }}>
        {collapsible && (
          <Tooltip title={withHint(tr("Collapse sidebar"), "nav.toggleSidebar")} placement="right">
            <ListItemButton onClick={toggleNavExpanded} sx={{ my: 0.25, minHeight: 30 }}>
              <ListItemIcon sx={{ color: "text.secondary" }}>
                <KeyboardDoubleArrowLeftRoundedIcon fontSize="small" />
              </ListItemIcon>
              <ListItemText
                primary={tr("Collapse sidebar")}
                slotProps={{ primary: { variant: "body2", color: "text.secondary" } }}
              />
            </ListItemButton>
          </Tooltip>
        )}
        <VpnStatusStrip />
        <NavItem
          item={{
            id: "settings",
            label: tr("Settings"),
            icon: <SettingsRoundedIcon fontSize="small" />,
          }}
          selected={settingsOpen}
          onClick={() => goToSettings()}
        />
        <Tooltip title={footerTip(account)} placement="right">
          <ListItemButton
            onClick={() => goToSettings("account")}
            sx={{ mt: 0.5, py: 0.75, gap: 1.25, alignItems: "center" }}
          >
            <FooterIcon account={account} />
            <Box sx={{ minWidth: 0 }}>
              <Typography variant="body2" noWrap sx={{ fontWeight: 500 }}>
                {account?.account ? account.account.email : tr("Local vault")}
              </Typography>
              <Typography
                variant="caption"
                color="text.secondary"
                noWrap
                sx={{ display: "block", lineHeight: 1.3 }}
              >
                {footerLine(account, info?.version)}
              </Typography>
            </Box>
          </ListItemButton>
        </Tooltip>
      </Box>
    </Box>
  );
}

/** Icons only, next to terminals: one click to any section, labels in tooltips. */
function IconStrip({
  isSelected,
  openCount,
}: {
  isSelected: (id: Item["id"]) => boolean;
  openCount: number;
}) {
  const settingsOpen = useNav((s) => s.settingsOpen);
  const { data: account } = useAccount();
  const icon = (item: Item, selected: boolean, onClick: () => void, count?: number) => (
    <Tooltip key={item.id} title={tr(item.label)} placement="right">
      <IconButton
        aria-label={tr(item.label)}
        onClick={onClick}
        sx={{
          borderRadius: 1.5,
          width: 36,
          height: 36,
          color: selected ? "text.primary" : "text.secondary",
          bgcolor: selected ? "action.selected" : undefined,
        }}
      >
        <Badge
          badgeContent={count}
          invisible={!count}
          color="primary"
          sx={{ "& .MuiBadge-badge": { fontSize: 10, height: 16, minWidth: 16, px: 0.5 } }}
        >
          {item.icon}
        </Badge>
      </IconButton>
    </Tooltip>
  );
  return (
    <Box
      component="nav"
      aria-label={tr("Sections")}
      sx={{
        width: sizes.sidebarStrip,
        flexShrink: 0,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        bgcolor: "surface.lowest",
        borderRight: 1,
        borderColor: "border.light",
        py: 1,
        gap: 0.25,
      }}
    >
      <Box
        sx={{
          flex: 1,
          minHeight: 0,
          overflowY: "auto",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          gap: 0.25,
        }}
      >
        {items.map((item) => (
          <Fragment key={item.id}>
            {item.group && <Divider flexItem sx={{ my: 0.5, mx: 1 }} />}
            {icon(
              item,
              isSelected(item.id),
              () => go(item.id),
              item.id === "sessions" ? openCount : undefined,
            )}
          </Fragment>
        ))}
      </Box>
      {icon(
        { id: "settings", label: tr("Settings"), icon: <SettingsRoundedIcon fontSize="small" /> },
        settingsOpen,
        () => goToSettings(),
      )}
      <Tooltip title={footerTip(account)} placement="right">
        <IconButton aria-label={tr("Account")} onClick={() => goToSettings("account")}>
          <FooterIcon account={account} />
        </IconButton>
      </Tooltip>
      <Tooltip title={withHint(tr("Expand sidebar"), "nav.toggleSidebar")} placement="right">
        <IconButton
          aria-label={tr("Expand sidebar")}
          onClick={toggleNavExpanded}
          sx={{ color: "text.secondary" }}
        >
          <KeyboardDoubleArrowRightRoundedIcon fontSize="small" />
        </IconButton>
      </Tooltip>
    </Box>
  );
}

/** The vault the sections below belong to; switching happens in the rail. */
function VaultHeader() {
  const { data: v } = useActiveVault();
  const { data: teams } = useTeams(v?.kind === "team");
  if (!v) return null;
  const team = v.team_id ? teams?.find((t) => t.id === v.team_id) : undefined;
  return (
    <Box sx={{ px: 1, pt: 0.5, pb: 1 }}>
      <Typography variant="subtitle2" noWrap sx={{ fontWeight: 700 }}>
        {vaultName(v)}
      </Typography>
      <Typography variant="caption" color="text.secondary" noWrap sx={{ display: "block" }}>
        {team ? team.name : vaultAudience(v)}
        {v.role === "viewer" ? ` · ${tr("Read-only")}` : ""}
      </Typography>
    </Box>
  );
}

function NavItem({
  item,
  selected,
  onClick,
  count,
}: {
  item: Item;
  selected: boolean;
  onClick: () => void;
  /** Shown on the right when above zero (open sessions). */
  count?: number;
}) {
  return (
    <ListItemButton selected={selected} onClick={onClick} sx={{ my: 0.25, minHeight: 34 }}>
      <ListItemIcon sx={{ color: selected ? "text.primary" : "text.secondary" }}>
        {item.icon}
      </ListItemIcon>
      <ListItemText
        primary={tr(item.label)}
        slotProps={{
          primary: {
            variant: "body1",
            sx: { fontWeight: 500, color: selected ? "text.primary" : "text.secondary" },
          },
        }}
      />
      {count !== undefined && count > 0 && (
        <Typography
          variant="caption"
          sx={{
            ml: 1,
            px: 0.75,
            borderRadius: 999,
            fontWeight: 600,
            bgcolor: "primary.main",
            color: "primary.contrastText",
          }}
        >
          {count}
        </Typography>
      )}
    </ListItemButton>
  );
}

function footerTip(a: AccountStatus | undefined): string {
  if (!a?.account) return tr("Offline vault — open Settings › Account to connect to a server");
  const s = a.sync;
  if (s.state === "error") return s.lastError ?? tr("Sync error");
  if (s.state === "syncing") return tr("Syncing…");
  if (s.state === "offline") return tr("Server unreachable — working offline");
  return s.lastSyncAt
    ? tr("Synced {toLocaleString}", { toLocaleString: new Date(s.lastSyncAt).toLocaleString() })
    : tr("Signed in");
}

function footerLine(a: AccountStatus | undefined, version: string | undefined): string {
  const v = version ? `v${version}` : "…";
  if (!a?.account) return tr("{v} · not synced", { v });
  switch (a.sync.state) {
    case "syncing":
      return tr("{v} · syncing", { v });
    case "offline":
      return tr("{v} · offline", { v });
    case "error":
      return tr("{v} · sync error", { v });
    case "idle":
      return `${v} · ${a.sync.realtime ? "live" : "synced"}`;
  }
}

function FooterIcon({ account }: { account: AccountStatus | undefined }) {
  const sx = { color: "text.secondary" } as const;
  if (!account?.account) return <CloudOffRoundedIcon fontSize="small" sx={sx} />;
  switch (account.sync.state) {
    case "syncing":
      return <CircularProgress size={18} thickness={5} />;
    case "offline":
      return <CloudSyncRoundedIcon fontSize="small" sx={sx} />;
    case "error":
      return <ErrorOutlineRoundedIcon fontSize="small" color="error" />;
    case "idle":
      return <CloudDoneRoundedIcon fontSize="small" color="primary" />;
  }
}
