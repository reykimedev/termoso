import { useEffect, useRef } from "react";
import { Box } from "@mui/material";
import { useQueryClient } from "@tanstack/react-query";
import { Sidebar } from "./Sidebar";
import { VaultRail } from "./VaultRail";
import { TopBar } from "./TopBar";
import { HostsPage } from "@/hosts/HostsPage";
import { SettingsView } from "@/settings/SettingsPage";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { SftpPage } from "@/sftp/SftpPage";
import { ForwardingPage } from "@/forwarding/ForwardingPage";
import { SnippetsPage } from "@/snippets/SnippetsPage";
import { KeychainPage } from "@/keychain/KeychainPage";
import { KnownHostsPage } from "@/knownhosts/KnownHostsPage";
import { OidcProvidersPage } from "@/keychain/OidcProvidersPage";
import { VpnNetworksPage } from "@/vpn/VpnNetworksPage";
import { SessionsPage } from "@/sessions/SessionsPage";
import { LogsPage } from "@/logs/LogsPage";
import { PromptHost } from "@/prompts/PromptHost";
import { TerminalWorkspace } from "@/terminal/TerminalWorkspace";
import { TerminalOverlays } from "@/terminal/TerminalOverlays";
import { DockPreviewLayer } from "@/terminal/TerminalPane";
import { PaneLayer } from "@/terminal/PaneHost";
import { dropAllTabs, setActiveTab, startTerminalEvents, useTerminal } from "@/terminal/store";
import { startMultiplayerEvents } from "@/terminal/multiplayer";
import { startWorkspaces } from "@/terminal/workspaces";
import { RestoreBanner } from "@/terminal/RestoreBanner";
import { RotationOwedBanner } from "@/team/RestrictedGroupsSection";
import { CommandWindow } from "@/terminal/CommandWindow";
import { dropAllSftp, startSftpEvents } from "@/sftp/store";
import { startUpdateEvents, useUpdatesEnabled } from "@/update/store";
import { UpdateBanner } from "@/update/UpdateBanner";
import {
  useAccount,
  useCloudSyncEvents,
  useSettings,
  useSyncNotices,
  useVaultEvents,
  useVaultStatus,
} from "@/ipc/hooks";
import * as ipc from "@/ipc/commands";
import { errorMessage } from "@/ipc/types";
import { EmptyState } from "@/components/EmptyState";
import { LockScreen } from "./LockScreen";
import { WelcomeScreen } from "@/welcome/WelcomeScreen";
import { RecoveryPrompt } from "@/account/SignIn";
import {
  closeSettings,
  goToSettings,
  isHomeTab,
  isNewTab,
  isSerialTab,
  isSftpTab,
  syncSessionsFullWidthSetting,
  useNav,
  useNavExpanded,
  useSessionsFullWidth,
} from "./navigation";
import { NewTabPage } from "./NewTabPage";
import { SerialPage } from "@/hosts/SerialPage";
import { startCommands } from "./commands";
import { applyShortcutOverrides } from "./shortcuts";
import { CommandPalette } from "./CommandPalette";
import { startDeepLinks } from "./deepLinks";
import { startNotifications } from "./notifications";
import { startTray } from "./tray";
import { tr } from "@/i18n";
import { usePermsSync } from "@/team/perms";
import { IS_TAB_WINDOW, startTabWindows } from "@/terminal/tabWindows";
import { TabWindowBar } from "./TabWindowBar";

/** Report user input to Rust for the inactivity timer, at most once per interval. */
const ACTIVITY_INTERVAL_MS = 15_000;

function useActivityReporter(enabled: boolean) {
  useEffect(() => {
    if (!enabled) return;
    let last = 0;
    const report = () => {
      const now = Date.now();
      if (now - last < ACTIVITY_INTERVAL_MS) return;
      last = now;
      void ipc.vaultActivity().catch(() => undefined);
    };
    const events = ["keydown", "pointerdown", "wheel"] as const;
    for (const ev of events) window.addEventListener(ev, report, { capture: true, passive: true });
    return () => {
      for (const ev of events) window.removeEventListener(ev, report, { capture: true });
    };
  }, [enabled]);
}

/**
 * Lock gate: the whole shell (queries, event listeners, terminals) lives only
 * while the vault is open, so a lock tears everything down and an unlock
 * starts from a clean slate.
 */
export function AppShell() {
  usePermsSync();
  const status = useVaultStatus();
  useVaultEvents();
  // Outside the lock gate: a hidden window must stay reachable while locked.
  useEffect(() => (IS_TAB_WINDOW ? undefined : startTray()), []);
  useEffect(() => {
    let active = true;
    const un = ipc.onVaultEvent((e) => {
      if (!active || e.type !== "locked") return;
      dropAllTabs();
      dropAllSftp();
    });
    return () => {
      active = false;
      void un.then((f) => f());
    };
  }, []);
  useActivityReporter(status.data?.protected === true && !status.data.locked);

  if (status.isPending) return <Box sx={{ height: "100%", bgcolor: "surface.lowest" }} />;
  if (status.error)
    return <EmptyState title={tr("Vault unavailable")} description={errorMessage(status.error)} />;
  if (status.data.locked) return <LockScreen />;
  return <UnlockedShell />;
}

function UnlockedShell() {
  const section = useNav((s) => s.section);
  const updatesEnabled = useUpdatesEnabled();
  const queryClient = useQueryClient();
  const tabs = useTerminal((s) => s.tabs);
  const activeTabId = useTerminal((s) => s.activeTabId);
  const home = isHomeTab(activeTabId);
  const sftp = isSftpTab(activeTabId);
  const newTab = isNewTab(activeTabId);
  const serial = isSerialTab(activeTabId);
  const account = useAccount();
  const settings = useSettings();

  useSyncNotices();
  useCloudSyncEvents();
  useCloseSettingsOnTabSwitch(activeTabId);
  // Vault rail + sections on every tab. Collapsed (Ctrl+Shift+B) they shrink to icons,
  // on pages and next to terminals alike, so the choice holds when switching tabs.
  const navExpanded = useNavExpanded();
  // Full width (Ctrl+Alt+F or the tab bar button): a terminal tab gets the whole window.
  const fullWidth = useSessionsFullWidth();
  const onSession = tabs.some((t) => t.id === activeTabId);
  const hideNav = fullWidth && onSession;
  useEffect(() => {
    if (settings.data) syncSessionsFullWidthSetting(settings.data.sessionsFullWidth);
  }, [settings.data]);
  useEffect(() => {
    startTerminalEvents(queryClient);
    startMultiplayerEvents();
    const stopCommands = startCommands();
    const stopWindows = startTabWindows();
    // A tab window only shows terminals; the rest runs once, in the main window.
    if (IS_TAB_WINDOW) {
      return () => {
        stopCommands();
        stopWindows();
      };
    }
    startWorkspaces();
    startSftpEvents(queryClient);
    startUpdateEvents();
    const stopLinks = startDeepLinks();
    const stopNotifications = startNotifications();
    return () => {
      stopCommands();
      stopWindows();
      stopLinks();
      stopNotifications();
    };
  }, [queryClient]);
  useEffect(() => {
    if (settings.data) applyShortcutOverrides(settings.data.shortcuts);
  }, [settings.data]);

  if (account.isPending || settings.isPending) {
    return <Box sx={{ height: "100%", bgcolor: "surface.lowest" }} />;
  }
  if (IS_TAB_WINDOW) return <TabWindowShell />;
  if (settings.data && account.data && !account.data.account && !settings.data.welcomeSeen) {
    return (
      <>
        <WelcomeScreen settings={settings.data} />
        <RecoveryPrompt />
      </>
    );
  }

  return (
    <Box
      sx={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        bgcolor: "background.default",
      }}
    >
      <TopBar />
      {/* Settings covers this whole row, vault rail and sidebar included (Mike, 2026-12-16). */}
      <Box sx={{ flex: 1, minHeight: 0, display: "flex", position: "relative" }}>
        {!hideNav && <VaultRail />}
        {!hideNav && <Sidebar compact={!navExpanded} />}
        <Box
          sx={{
            flex: 1,
            minWidth: 0,
            display: "flex",
            flexDirection: "column",
            bgcolor: "surface.base",
            position: "relative",
          }}
        >
          {home && updatesEnabled && (
            <UpdateBanner onOpenSettings={() => goToSettings("updates")} />
          )}
          {home && <RestoreBanner />}
          {home && <RotationOwedBanner />}
          {tabs.map((t) => (
            <Box
              key={t.id}
              sx={{
                flex: 1,
                minHeight: 0,
                display: t.id === activeTabId ? "flex" : "none",
                flexDirection: "column",
              }}
            >
              <ErrorBoundary>
                <TerminalWorkspace tabId={t.id} />
              </ErrorBoundary>
            </Box>
          ))}
          {onSession && <CommandWindow />}
          <Box
            sx={{
              flex: 1,
              minHeight: 0,
              display: sftp ? "flex" : "none",
              flexDirection: "column",
            }}
          >
            <SftpPage />
          </Box>
          {newTab && <NewTabPage />}
          {serial && <SerialPage />}
          <Box
            sx={{
              flex: 1,
              minHeight: 0,
              display: home ? "flex" : "none",
              flexDirection: "column",
            }}
          >
            <ErrorBoundary resetKey={section}>
              {section === "hosts" && <HostsPage />}
              {section === "sessions" && <SessionsPage />}
              {section === "forwarding" && <ForwardingPage />}
              {section === "snippets" && <SnippetsPage />}
              {section === "keychain" && <KeychainPage />}
              {section === "knownHosts" && <KnownHostsPage />}
              {section === "oidcProviders" && <OidcProvidersPage />}
              {section === "vpnNetworks" && <VpnNetworksPage />}
              {section === "logs" && <LogsPage />}
            </ErrorBoundary>
          </Box>
        </Box>
        <SettingsView />
      </Box>
      <TerminalOverlays />
      <PaneLayer />
      <DockPreviewLayer />
      <CommandPalette />
      <PromptHost />
      <RecoveryPrompt />
    </Box>
  );
}

/** Settings covers the content area: switching to another tab leaves it. */
function useCloseSettingsOnTabSwitch(activeTabId: string | null) {
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    closeSettings();
  }, [activeTabId]);
}

/** A window holding tabs moved out of the main one: just the terminals. */
function TabWindowShell() {
  const tabs = useTerminal((s) => s.tabs);
  const activeTabId = useTerminal((s) => s.activeTabId);
  useCloseSettingsOnTabSwitch(activeTabId);
  // Home, SFTP and new-tab pages live in the main window; stay on a terminal tab here.
  const first = tabs[0]?.id;
  const offTab = !tabs.some((t) => t.id === activeTabId);
  useEffect(() => {
    if (offTab && first) setActiveTab(first);
  }, [offTab, first]);
  return (
    <Box
      sx={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        bgcolor: "background.default",
      }}
    >
      <TabWindowBar />
      <Box
        sx={{
          flex: 1,
          minHeight: 0,
          display: "flex",
          flexDirection: "column",
          bgcolor: "surface.base",
          position: "relative",
        }}
      >
        {tabs.map((t) => (
          <Box
            key={t.id}
            sx={{
              flex: 1,
              minHeight: 0,
              display: t.id === activeTabId ? "flex" : "none",
              flexDirection: "column",
            }}
          >
            <ErrorBoundary>
              <TerminalWorkspace tabId={t.id} />
            </ErrorBoundary>
          </Box>
        ))}
        {tabs.some((t) => t.id === activeTabId) && <CommandWindow />}
        <SettingsView />
      </Box>
      <TerminalOverlays />
      <PaneLayer />
      <DockPreviewLayer />
      <CommandPalette />
      <PromptHost />
    </Box>
  );
}
