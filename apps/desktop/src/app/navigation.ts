// Top-level navigation: which top tab is showing (vaults home / SFTP / a
// terminal tab) and which sidebar section is open inside the vaults tab.

import { useEffect, useRef } from "react";
import { createStore, useStore } from "@/lib/store";
import { HOME_TAB, setActiveTab, terminalStore } from "@/terminal/store";
import type { Uuid } from "@/ipc/types";

export type Section =
  | "hosts"
  | "sessions"
  | "keychain"
  | "forwarding"
  | "snippets"
  | "knownHosts"
  | "oidcProviders"
  | "vpnNetworks"
  | "logs";

/** `terminalStore.activeTabId` is the source of truth for the top tab; the SFTP
 *  tab is one more pseudo id alongside `HOME_TAB`. */
export const SFTP_TAB = "sftp";
/** The "New Tab" page opened by the `+` after the session tabs. */
export const NEW_TAB = "newtab";
/** The Serial connection page (Hosts toolbar → Serial); becomes a terminal on Connect. */
export const SERIAL_TAB = "serial";

interface NavState {
  section: Section;
  /** Settings is a full page over the content area (right of the sidebar), not a sidebar section. */
  settingsOpen: boolean;
  /** Settings sub-page (Settings is a page group like Termius' settings window). */
  settingsPage: SettingsPage;
  /** "New …" picked from the top bar; the section page consumes it. */
  pendingCreate: CreateKind | null;
  /** Fields a "New host" request starts with ("Add as host" on a VPN peer). */
  pendingHostDraft: HostDraft | null;
  /** Host whose edit panel should open once the hosts page shows. */
  pendingEdit: Uuid | null;
  /** VPN network whose details the networks page should open. */
  pendingVpnNetwork: Uuid | null;
  /** Host a new port-forwarding rule should be pre-filled with. */
  pendingForwardHost: Uuid | null;
  /** Team shown by Settings → Teams (each team has its own entry in the settings sidebar). */
  settingsTeamId: Uuid | null;
  /** Vault shown by Settings → Vaults (each vault has its own entry); null = the vault list. */
  settingsVaultId: Uuid | null;
  /** Something the Team / Vaults settings page should open as soon as it shows. */
  pendingSettingsIntent: SettingsIntent | null;
  /** A file the OS opened with the app (Open with… / drop on the icon); the matching page imports it. */
  pendingOpenFile: string | null;
}

export type SettingsPage =
  | "team"
  | "account"
  | "vaults"
  | "sshid"
  | "security"
  | "general"
  | "terminal"
  | "keyboard"
  | "sftp"
  | "logs"
  | "updates"
  | "about";

export type SettingsIntent =
  { kind: "invite" } | { kind: "newVault"; teamId?: Uuid } | { kind: "vault"; id: Uuid };

export type CreateKind = "host" | "group" | "snippet";

/** What a new host starts with when another page creates it. */
export interface HostDraft {
  vaultId: Uuid;
  label: string;
  address: string;
  transportId: Uuid | null;
}

export const navStore = createStore<NavState>({
  section: "hosts",
  settingsOpen: false,
  settingsPage: "account",
  pendingCreate: null,
  pendingHostDraft: null,
  pendingEdit: null,
  pendingVpnNetwork: null,
  pendingForwardHost: null,
  settingsTeamId: null,
  settingsVaultId: null,
  pendingSettingsIntent: null,
  pendingOpenFile: null,
});

export const useNav = <S>(selector: (s: NavState) => S) => useStore(navStore, selector);

// The sidebar is either full or an icon strip, the same on pages and terminal tabs;
// Ctrl+Shift+B or the collapse/expand button switches it. Remembered per device; with
// nothing stored it starts full, so pages look as before until someone collapses it.
const NAV_EXPANDED_KEY = "labterm.navExpanded";
const navExpandedStore = createStore<{ expanded: boolean }>({
  expanded: (() => {
    try {
      return localStorage.getItem(NAV_EXPANDED_KEY) !== "0";
    } catch {
      return true;
    }
  })(),
});

/** Full sidebar instead of the icon strip, on every tab. */
export const useNavExpanded = () => useStore(navExpandedStore, (s) => s.expanded);

export function toggleNavExpanded() {
  const expanded = !navExpandedStore.get().expanded;
  navExpandedStore.set({ expanded });
  try {
    localStorage.setItem(NAV_EXPANDED_KEY, expanded ? "1" : "0");
  } catch {
    // Private mode or storage off: the choice lasts for this window only.
  }
}

// Full width: terminal tabs without the vault rail and sidebar. Settings holds the
// default; the button and shortcut flip it until the app restarts or the default changes.
const fullWidthStore = createStore<{ setting: boolean; override: boolean | null }>({
  setting: false,
  override: null,
});

/** Terminal tabs hide the vault rail and sidebar. */
export const useSessionsFullWidth = () => useStore(fullWidthStore, (s) => s.override ?? s.setting);

/** Called with the saved default; a changed default drops the running toggle. */
export function syncSessionsFullWidthSetting(setting: boolean) {
  fullWidthStore.set((s) => (s.setting === setting ? s : { setting, override: null }));
}

export function toggleSessionsFullWidth() {
  fullWidthStore.set((s) => ({ ...s, override: !(s.override ?? s.setting) }));
}

export function goToSection(section: Section) {
  // Settings covers the page: picking a section in the sidebar leaves it.
  navStore.set((s) =>
    s.section === section && !s.settingsOpen ? s : { ...s, section, settingsOpen: false },
  );
  setActiveTab(HOME_TAB);
}

export function goToSettings(page?: SettingsPage) {
  navStore.set((s) => ({ ...s, settingsOpen: true, settingsPage: page ?? s.settingsPage }));
}

export function closeSettings() {
  navStore.set((s) => (s.settingsOpen ? { ...s, settingsOpen: false } : s));
}

/** Settings → Teams → this team. */
export function openTeamSettings(id: Uuid) {
  navStore.set((s) => ({ ...s, settingsOpen: true, settingsPage: "team", settingsTeamId: id }));
}

export function setSettingsTeam(id: Uuid | null) {
  navStore.set((s) => (s.settingsTeamId === id ? s : { ...s, settingsTeamId: id }));
}

/** Settings → Vaults → this vault, or the vault list for null. */
export function setSettingsVault(id: Uuid | null) {
  navStore.set((s) =>
    s.settingsVaultId === id && s.settingsPage === "vaults"
      ? s
      : { ...s, settingsPage: "vaults", settingsVaultId: id },
  );
}

export function setSettingsPage(page: SettingsPage) {
  navStore.set((s) => (s.settingsPage === page ? s : { ...s, settingsPage: page }));
}

/** Open Settings → Team with the invite dialog, or Settings → Vaults on a vault / new vault. */
export function goToSettingsWith(intent: SettingsIntent) {
  if (intent.kind === "vault") {
    navStore.set((s) => ({
      ...s,
      settingsOpen: true,
      settingsPage: "vaults",
      settingsVaultId: intent.id,
    }));
    return;
  }
  navStore.set((s) => ({
    ...s,
    settingsOpen: true,
    settingsPage: intent.kind === "invite" ? "team" : "vaults",
    settingsVaultId: intent.kind === "newVault" ? null : s.settingsVaultId,
    pendingSettingsIntent: intent,
  }));
}

/** Run `onIntent` once for the pending settings intent of the given kinds. */
export function useSettingsIntent(
  kinds: SettingsIntent["kind"][],
  onIntent: (intent: SettingsIntent) => void,
) {
  const key = kinds.join(",");
  const cb = useRef(onIntent);
  useEffect(() => {
    cb.current = onIntent;
  });
  useEffect(() => {
    const take = () => {
      const intent = navStore.get().pendingSettingsIntent;
      if (!intent || !key.split(",").includes(intent.kind)) return;
      navStore.set((s) => ({ ...s, pendingSettingsIntent: null }));
      cb.current(intent);
    };
    const timer = setTimeout(take, 0);
    const unsubscribe = navStore.subscribe(take);
    return () => {
      clearTimeout(timer);
      unsubscribe();
    };
  }, [key]);
}

export function requestCreate(kind: CreateKind) {
  navStore.set((s) => ({
    ...s,
    section: kind === "snippet" ? "snippets" : "hosts",
    pendingCreate: kind,
    pendingHostDraft: null,
  }));
  setActiveTab(HOME_TAB);
}

/** Open the new-host editor with some fields filled in. */
export function requestNewHost(draft: HostDraft) {
  navStore.set((s) => ({ ...s, section: "hosts", pendingCreate: "host", pendingHostDraft: draft }));
  setActiveTab(HOME_TAB);
}

/** The draft that came with the "New host" request being taken, if any. */
export function takeHostDraft(): HostDraft | null {
  const draft = navStore.get().pendingHostDraft;
  if (draft) navStore.set((s) => ({ ...s, pendingHostDraft: null }));
  return draft;
}

/** Hand a file path to the page that imports that kind of file. */
export function requestOpenFile(path: string) {
  navStore.set((s) => ({ ...s, pendingOpenFile: path }));
}

/**
 * Consume `requestOpenFile` paths accepted by `matches` — one made just before
 * the page mounted and later ones while it shows.
 */
export function useOpenFileRequests(
  matches: (path: string) => boolean,
  onFile: (path: string) => void,
) {
  const cb = useRef({ matches, onFile });
  useEffect(() => {
    cb.current = { matches, onFile };
  });
  useEffect(() => {
    const take = () => {
      const path = navStore.get().pendingOpenFile;
      if (!path || !cb.current.matches(path)) return;
      navStore.set((s) => ({ ...s, pendingOpenFile: null }));
      cb.current.onFile(path);
    };
    const timer = setTimeout(take, 0);
    const unsubscribe = navStore.subscribe(take);
    return () => {
      clearTimeout(timer);
      unsubscribe();
    };
  }, []);
}

export function requestEditHost(id: Uuid) {
  navStore.set((s) => ({ ...s, section: "hosts", pendingEdit: id }));
  setActiveTab(HOME_TAB);
}

/** Open Port Forwarding with a new-rule dialog for `hostId`. */
export function requestForwardingRule(hostId: Uuid) {
  navStore.set((s) => ({ ...s, section: "forwarding", pendingForwardHost: hostId }));
  setActiveTab(HOME_TAB);
}

function usePendingHost(
  key: "pendingEdit" | "pendingForwardHost" | "pendingVpnNetwork",
  onTake: (id: Uuid) => void,
) {
  const cb = useRef(onTake);
  useEffect(() => {
    cb.current = onTake;
  });
  useEffect(() => {
    const take = () => {
      const id = navStore.get()[key];
      if (!id) return;
      navStore.set((s) => ({ ...s, [key]: null }));
      cb.current(id);
    };
    const timer = setTimeout(take, 0);
    const unsubscribe = navStore.subscribe(take);
    return () => {
      clearTimeout(timer);
      unsubscribe();
    };
  }, [key]);
}

/** Open the edit panel for hosts requested via `requestEditHost`. */
export const useEditRequests = (onEdit: (id: Uuid) => void) =>
  usePendingHost("pendingEdit", onEdit);

/** Show the details of the network requested via `openVpnNetwork`. */
export const useVpnNetworkRequests = (onOpen: (id: Uuid) => void) =>
  usePendingHost("pendingVpnNetwork", onOpen);

/** Start a rule for the host requested via `requestForwardingRule`. */
export const useForwardRequests = (onRule: (hostId: Uuid) => void) =>
  usePendingHost("pendingForwardHost", onRule);

/**
 * Run `onCreate` for "New …" requests of the given kinds — both ones made
 * while the page is showing and one made just before it mounted.
 */
export function useCreateRequests(kinds: CreateKind[], onCreate: (kind: CreateKind) => void) {
  const key = kinds.join(",");
  const cb = useRef(onCreate);
  useEffect(() => {
    cb.current = onCreate;
  });
  useEffect(() => {
    const take = () => {
      const kind = navStore.get().pendingCreate;
      if (!kind || !key.split(",").includes(kind)) return;
      navStore.set((s) => ({ ...s, pendingCreate: null }));
      cb.current(kind);
    };
    const timer = setTimeout(take, 0);
    const unsubscribe = navStore.subscribe(take);
    return () => {
      clearTimeout(timer);
      unsubscribe();
    };
  }, [key]);
}

export function goToSftp() {
  setActiveTab(SFTP_TAB);
}

export function goToNewTab() {
  setActiveTab(NEW_TAB);
}

export function goToSerial() {
  setActiveTab(SERIAL_TAB);
}

export function goHome() {
  setActiveTab(HOME_TAB);
}

export const isHomeTab = (id: string) => id === HOME_TAB;
export const isSftpTab = (id: string) => id === SFTP_TAB;
export const isNewTab = (id: string) => id === NEW_TAB;
export const isSerialTab = (id: string) => id === SERIAL_TAB;

export function activeTopTab(): string {
  return terminalStore.get().activeTabId;
}
