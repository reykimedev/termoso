// Thin typed wrappers over Tauri `invoke`. One function per Rust command.

import { invoke, Channel } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ClaudeSession,
  ProjectCard,
  ProjectForm,
  ProjectSessions,
  ClusterCard,
  ClusterForm,
  LabdexCard,
  LabdexForm,
  Dashboard,
  PolicyDirection,
  PolicySource,
  PolicySourceOptions,
  KubeCandidate,
  FoundTools,
  KubeKind,
  ToolRef,
  ResourceList,
  WebBounds,
  WebEvent,
  CertInfo,
  WebFound,
  WebLink,
  WebLinkOwner,
  WebLinkView,
  WebOpened,
  WebItemCard,
  WebItemForm,
  RdpEvent,
  RdpOp,
  RdpOpened,
  AccessReview,
  AccessReviewDetail,
  AccessReviewItem,
  AccessReviewList,
  AccountStatus,
  AgentImportFileForm,
  AgentImportForm,
  AgentKeys,
  AgentServerStatus,
  AgentAnswer,
  AgentEvent,
  AgentModels,
  AgentStartForm,
  AgentStarted,
  AiCommandResponse,
  AiKeyCard,
  AiKeyForm,
  SecretCard,
  SecretForm,
  AiStatus,
  AppInfo,
  DebugLogFile,
  AuditFilter,
  AuditPage,
  AuditVerification,
  Automation,
  AutomationList,
  AutomationRun,
  AutomationRunList,
  BackupSummary,
  BookmarkCard,
  BreakGlass,
  CertificateCard,
  CloudConfig,
  CloudImportReport,
  CloudPreview,
  CloudSelection,
  CloudSyncConfig,
  CloudSyncGroup,
  CloudSyncSecret,
  CommandHistory,
  Conflict,
  CreateAutomationRequest,
  CsvExportReport,
  Device,
  DiffResult,
  DiffSide,
  DirEntry,
  Direction,
  EditEvent,
  EditInfo,
  Entity,
  ExportToHostResult,
  Fido2Device,
  Fido2GenerateForm,
  Fido2LoadForm,
  FileCacheOverview,
  FileCacheSettings,
  ForwardEvent,
  FsEntry,
  GatewayInfo,
  GenerateKeyForm,
  GroupForm,
  GroupNode,
  HistoryItem,
  HostCard,
  HostForm,
  HostKeyImportResult,
  HostKeyPick,
  HostKeyPin,
  HostKeyScan,
  IdentityCard,
  IdentityForm,
  OverlayCard,
  OverlayForm,
  UnlinkedCredential,
  OverlayScope,
  ImportApplyReport,
  ImportKeyFileForm,
  ImportKeyForm,
  ImportPreview,
  ImportReport,
  ImportSelection,
  ImportSource,
  Inherited,
  InviteResult,
  IssuedCertificate,
  IssuedCertificateList,
  KeyCard,
  KeychainView,
  KeyGroupBy,
  KeyOrganizeForm,
  OidcKeyOptions,
  OidcProvider,
  RestrictedGroup,
  RestrictedGroupMember,
  RestrictedMode,
  VpnActivity,
  VpnDetails,
  VpnHostTest,
  HostReach,
  VpnNetwork,
  VpnNetworkForm,
  VpnState,
  OidcSession,
  OpksshHostSetup,
  OpksshKeyForm,
  KeyPreview,
  KnownHostCard,
  Listing,
  LiveEvent,
  LocalDevice,
  LocalTeamCertificate,
  LocalVault,
  LogBody,
  LogCard,
  LoginForm,
  LoginOutcome,
  MasterKeySource,
  MfaCredential,
  MfaStatus,
  WebauthnCredentialInfo,
  OpenTarget,
  PackageNode,
  PendingVaultKey,
  PermissionInfo,
  PfRuleCard,
  PfRuleForm,
  PfRuntime,
  PromptAnswer,
  PromptClosedEvent,
  PromptEvent,
  QuietProgress,
  QuietRun,
  ReauthOutcome,
  RegisterForm,
  Registered,
  RestoreReport,
  RoleMapping,
  RunResult,
  SerialPortInfo,
  ServerInfo,
  SessionEvent,
  SessionInfo,
  Settings,
  SftpEvent,
  SftpInfo,
  SftpTarget,
  ShareInfo,
  SnippetCard,
  SnippetForm,
  SshIdFido2Form,
  SshIdView,
  SsoOutcome,
  SsoStartForm,
  SyncCard,
  SyncEvent,
  SyncInfo,
  SyncNotice,
  SyncStatus,
  TagForm,
  TagInfo,
  TailnetScan,
  Team,
  TeamCa,
  TeamInvite,
  TeamMember,
  TeamPoliciesResponse,
  TeamPresence,
  TeamRole,
  TeamRoleDef,
  TeamRoleList,
  ThemeImport,
  TransferEvent,
  TransferInfo,
  UpdateAutomationRequest,
  UpdateEvent,
  UpdateInfo,
  UpdateTeamCaRequest,
  UpdateTeamPolicies,
  UserProfile,
  Uuid,
  VaultAccess,
  VaultConnection,
  VaultEvent,
  VaultMember,
  VaultRole,
  VaultStatus,
  Webhook,
  WebhookDelivery,
  WebhookKind,
  WorkspacesState,
  TransferPlan,
  TransferRequest,
  TransferResult,
  Suite2Status,
  VaultUpgrade,
} from "./types";
import type {
  AccessRequest,
  AccessRequestList,
  AccessRole,
  EntityAclRule,
  MyAclRule,
  RotationJob,
  RotationOverview,
  RotationRunResult,
  SsoDiscoverResponse,
  TeamDataStatus,
  TeamDeviceList,
  TeamIdpResponse,
  TeamLogList,
  UpdateTeamIdp,
  UpsertEntityAcl,
} from "./types";

export const appInfo = () => invoke<AppInfo>("app_info");
export const appQuit = () => invoke<null>("app_quit");
export const debugLogFiles = () => invoke<DebugLogFile[]>("debug_log_files");
export const debugLogRead = (name: string) => invoke<string[]>("debug_log_read", { name });

export const settingsGet = () => invoke<Settings>("settings_get");

// ───────────────────────────── master password / App Lock ─────────────────────────────

export const vaultStatus = () => invoke<VaultStatus>("vault_status");
export const vaultUnlock = (password: string) => invoke<VaultStatus>("vault_unlock", { password });
export const vaultUnlockHello = () => invoke<VaultStatus>("vault_unlock_hello");
export const vaultLock = () => invoke<VaultStatus>("vault_lock");
export const unlockHelloAdd = (password: string | null, name: string) =>
  invoke<VaultStatus>("unlock_hello_add", { password, name });
export const vaultUnlockSecurityKey = () => invoke<VaultStatus>("vault_unlock_security_key");
/**
 * Step one of adding a security key: confirm with the master password or an
 * unlock method already set up, so the old key can be unplugged before
 * `unlockSecurityKeyAdd(…, confirmed = true)` within a few minutes.
 */
export const unlockOwnerConfirm = (password: string | null) =>
  invoke<null>("unlock_owner_confirm", { password });
/**
 * `pin` only after the key answered `fido2_pin_required`. `confirmed` after
 * `unlockOwnerConfirm`; fails with `confirm_expired` when that is too old.
 */
export const unlockSecurityKeyAdd = (
  password: string | null,
  name: string,
  pin: string | null,
  confirmed = false,
) => invoke<VaultStatus>("unlock_security_key_add", { password, name, pin, confirmed });
export const unlockFactorRemove = (id: string) =>
  invoke<VaultStatus>("unlock_factor_remove", { id });
export const unlockFactorRename = (id: string, name: string) =>
  invoke<VaultStatus>("unlock_factor_rename", { id, name });
export const vaultActivity = () => invoke<null>("vault_activity");
export const masterPasswordSet = (current: string | null, password: string) =>
  invoke<VaultStatus>("master_password_set", { current, password });
export const masterPasswordRemove = (current: string) =>
  invoke<VaultStatus>("master_password_remove", { current });
export const onVaultEvent = (cb: (e: VaultEvent) => void): Promise<UnlistenFn> =>
  listen<VaultEvent>("vault", (ev) => cb(ev.payload));
export const settingsSet = (settings: Settings) => invoke<Settings>("settings_set", { settings });

export const workspacesGet = () => invoke<WorkspacesState>("workspaces_get");
export const workspacesSet = (workspaces: WorkspacesState) =>
  invoke<WorkspacesState>("workspaces_set", { workspaces });

export const vaultsList = () => invoke<LocalVault[]>("vaults_list");
export const vaultDefault = () => invoke<LocalVault>("vault_default");

export const entitiesList = <T>(kind: string, vaultId?: Uuid | null) =>
  invoke<Entity<T>[]>("entities_list", { kind, vaultId: vaultId ?? null });
export const entitySave = <T>(kind: string, vaultId: Uuid, id: Uuid | null, data: T) =>
  invoke<Entity<T>>("entity_save", { kind, vaultId, id, data });
export const entityDelete = (id: Uuid) => invoke<null>("entity_delete", { id });

export const hostsList = (vaultId?: Uuid | null) =>
  invoke<HostCard[]>("hosts_list", { vaultId: vaultId ?? null });
export const hostForm = (id: Uuid) => invoke<HostForm>("host_form", { id });
export const hostSave = (form: HostForm) => invoke<HostCard>("host_save", { form });
export const webdavPemFile = (path: string) =>
  invoke<{ certificate: string; privateKey: string }>("webdav_pem_file", { path });
export const webdavClientIdentityInspect = (certificate: string, privateKey: string) =>
  invoke<string>("webdav_client_identity_inspect", { certificate, privateKey });
export const hostDelete = (id: Uuid) => invoke<null>("host_delete", { id });
export const hostsDelete = (ids: Uuid[]) => invoke<null>("hosts_delete", { ids });
export const hostDuplicate = (id: Uuid) => invoke<HostCard>("host_duplicate", { id });
export const hostsMove = (ids: Uuid[], groupId: Uuid | null) =>
  invoke<null>("hosts_move", { ids, groupId });
export const hostsCopyToVault = (
  ids: Uuid[],
  vaultId: Uuid,
  moveHosts: boolean,
  withCredentials = true,
) => invoke<Uuid[]>("hosts_copy_to_vault", { ids, vaultId, moveHosts, withCredentials });
/** What a host inherits; pass the vault and tags to include tag settings. */
export const hostInherited = (groupId: Uuid | null, vaultId?: Uuid | null, tagIds?: Uuid[]) =>
  invoke<Inherited>("host_inherited", {
    groupId,
    vaultId: vaultId ?? null,
    tagIds: tagIds ?? null,
  });

export const groupsList = (vaultId?: Uuid | null) =>
  invoke<GroupNode[]>("groups_list", { vaultId: vaultId ?? null });
export const groupSave = (args: {
  vaultId: Uuid;
  id: Uuid | null;
  label: string;
  parentId: Uuid | null;
}) => invoke<GroupNode>("group_save", args);
export const groupForm = (id: Uuid) => invoke<GroupForm>("group_form", { id });
export const groupSaveForm = (form: GroupForm) => invoke<GroupNode>("group_save_form", { form });
export const groupDuplicate = (id: Uuid) => invoke<GroupNode>("group_duplicate", { id });
export const groupDelete = (id: Uuid, recursive = false) =>
  invoke<null>("group_delete", { id, recursive });

export const tagsList = (vaultId?: Uuid | null) =>
  invoke<TagInfo[]>("tags_list", { vaultId: vaultId ?? null });
export const tagUpdate = (id: Uuid, label: string, color: string | null) =>
  invoke<TagInfo>("tag_update", { id, label, color });
export const tagForm = (id: Uuid) => invoke<TagForm>("tag_form", { id });
export const tagSaveForm = (form: TagForm) => invoke<TagInfo>("tag_save_form", { form });
export const tagDelete = (id: Uuid) => invoke<null>("tag_delete", { id });
export const tagsMerge = (sources: Uuid[], target: Uuid) =>
  invoke<TagInfo>("tags_merge", { sources, target });

export const serialPorts = () => invoke<SerialPortInfo[]>("serial_ports");
export const localShells = () => invoke<string[]>("local_shells");

/** Register `labterm://` / `ssh://` / `telnet://` handlers for this user; returns the schemes now registered. */
export const deepLinksRegister = () => invoke<string[]>("deep_links_register");
/** Files passed on the command line at launch (file associations), reported once. */
export const launchFiles = () => invoke<string[]>("launch_files");
export const launchLinks = () => invoke<string[]>("launch_links");
export const zmodemReceive = (id: Uuid, dir: string) => invoke<null>("zmodem_receive", { id, dir });
export const zmodemSend = (id: Uuid, paths: string[]) => invoke<null>("zmodem_send", { id, paths });
export const zmodemCancel = (id: Uuid) => invoke<null>("zmodem_cancel", { id });

export const historyConnections = (limit = 50) =>
  invoke<VaultConnection[]>("history_connections", { limit });
export const historyCommands = (limit = 500) =>
  invoke<HistoryItem<CommandHistory>[]>("history_commands", { limit });
export const historyRecordCommand = (hostId: Uuid | null, command: string) =>
  invoke<Uuid | null>("history_record_command", { hostId, command });
export const historyDelete = (id: Uuid) => invoke<null>("history_delete", { id });
export const historyClearCommands = () => invoke<null>("history_clear_commands");
export const historyClearConnections = () => invoke<null>("history_clear_connections");
/** Write the connection log as JSON lines to `path` (a download on the web); returns the count. */
export const historyConnectionsExport = (path: string) =>
  invoke<number>("history_connections_export", { path });

/** Directory listing as the session sees it (path completion). */
export const terminalListDir = (id: Uuid, cwd: string | null, path: string) =>
  invoke<DirEntry[]>("terminal_list_dir", { id, cwd, path });
/** Type a stored password (+ Enter) into the session; `null` = the host's own identity. */
export const terminalInsertPassword = (id: Uuid, identityId: Uuid | null) =>
  invoke<null>("terminal_insert_password", { id, identityId });
/** Label of the identity a saved-host session has a password for, if any. */
export const terminalHostIdentity = (id: Uuid) =>
  invoke<string | null>("terminal_host_identity", { id });

export const sessionsList = () => invoke<SessionInfo[]>("sessions_list");

function outputChannel(onOutput: (bytes: Uint8Array) => void) {
  const output = new Channel<ArrayBuffer | number[]>();
  output.onmessage = (msg) =>
    onOutput(msg instanceof ArrayBuffer ? new Uint8Array(msg) : Uint8Array.from(msg));
  return output;
}

export function terminalOpen(
  id: Uuid,
  target: OpenTarget,
  cols: number,
  rows: number,
  onOutput: (bytes: Uint8Array) => void,
  /** An automatic reconnect: no prompts or sign-ins; fails with `NEEDS_USER` instead. */
  unattended = false,
) {
  const output = outputChannel(onOutput);
  return invoke<SessionInfo>("terminal_open", { id, target, cols, rows, output, unattended });
}

export const terminalAttach = (id: Uuid, onOutput: (bytes: Uint8Array) => void) =>
  invoke<null>("terminal_attach", { id, output: outputChannel(onOutput) });

export const terminalWrite = (id: Uuid, data: string) =>
  invoke<null>("terminal_write", { id, data });
export const terminalResize = (id: Uuid, cols: number, rows: number) =>
  invoke<null>("terminal_resize", { id, cols, rows });
/** Break on a serial console (IAC BRK over Telnet). */
export const terminalSendBreak = (id: Uuid) => invoke<null>("terminal_send_break", { id });
export const terminalClose = (id: Uuid) => invoke<null>("terminal_close", { id });

export const promptAnswer = (id: Uuid, answer: PromptAnswer) =>
  invoke<boolean>("prompt_answer", { id, answer });

export const onSessionEvent = (cb: (e: SessionEvent) => void): Promise<UnlistenFn> =>
  listen<SessionEvent>("session", (ev) => cb(ev.payload));
export const onPrompt = (cb: (e: PromptEvent) => void): Promise<UnlistenFn> =>
  listen<PromptEvent>("prompt", (ev) => cb(ev.payload));
export const onPromptClosed = (cb: (e: PromptClosedEvent) => void): Promise<UnlistenFn> =>
  listen<PromptClosedEvent>("prompt-closed", (ev) => cb(ev.payload));

// ───────────────────────────── SFTP ─────────────────────────────

export const sftpSessionsList = () => invoke<SftpInfo[]>("sftp_sessions_list");
export const sftpOpen = (id: Uuid, target: SftpTarget) =>
  invoke<SftpInfo>("sftp_open", { id, target });
export const sftpClose = (id: Uuid) => invoke<null>("sftp_close", { id });
export const sftpOfflineAvailable = (hostId: Uuid) =>
  invoke<boolean>("sftp_offline_available", { hostId });
export const fileCacheSettings = (hostId: Uuid) =>
  invoke<FileCacheSettings>("file_cache_settings", { hostId });
export const setFileCacheSettings = (hostId: Uuid, settings: FileCacheSettings) =>
  invoke<null>("set_file_cache_settings", { hostId, settings });
export const fileCacheOverview = () => invoke<FileCacheOverview>("file_cache_overview");
export const clearFileCache = (hostId: Uuid | null) =>
  invoke<number>("clear_file_cache", { hostId });
export const sftpList = (id: Uuid, path: string | null) =>
  invoke<Listing>("sftp_list", { id, path });
export const sftpStat = (id: Uuid, path: string) => invoke<FsEntry>("sftp_stat", { id, path });
export const sftpMkdir = (id: Uuid, path: string) => invoke<null>("sftp_mkdir", { id, path });
export const sftpRename = (id: Uuid, from: string, to: string) =>
  invoke<null>("sftp_rename", { id, from, to });
export const sftpRemove = (id: Uuid, path: string, recursive: boolean) =>
  invoke<null>("sftp_remove", { id, path, recursive });
export const sftpChmod = (id: Uuid, path: string, mode: number) =>
  invoke<null>("sftp_chmod", { id, path, mode });
/** Server-side copy (WebDAV `COPY`); only when `capabilities.serverCopy`. */
export const sftpCopy = (id: Uuid, from: string, to: string) =>
  invoke<null>("sftp_copy", { id, from, to });

export const localHome = () => invoke<string>("local_home");
export const localList = (path: string | null) => invoke<Listing>("local_list", { path });
export const localDrives = () => invoke<string[]>("local_drives");
export const localStat = (path: string) => invoke<FsEntry>("local_stat", { path });
export const localMkdir = (path: string) => invoke<null>("local_mkdir", { path });
export const localRename = (from: string, to: string) => invoke<null>("local_rename", { from, to });
export const localRemove = (path: string, recursive: boolean) =>
  invoke<null>("local_remove", { path, recursive });

export const transferStart = (args: {
  sftpId: Uuid;
  toSftpId?: Uuid | null;
  direction: Direction;
  local: string;
  remote: string;
  conflict?: Conflict;
  temp?: boolean;
}) => invoke<TransferInfo>("transfer_start", args);
export const transferProbe = (args: {
  sftpId: Uuid;
  toSftpId?: Uuid | null;
  direction: Direction;
  local: string;
  remote: string;
}) => invoke<FsEntry | null>("transfer_probe", args);
export const transferCancel = (id: Uuid) => invoke<boolean>("transfer_cancel", { id });
export const transferPause = (id: Uuid) => invoke<boolean>("transfer_pause", { id });
export const transferResume = (id: Uuid) => invoke<null>("transfer_resume", { id });
export const transferForget = (id: Uuid) => invoke<null>("transfer_forget", { id });
export const localOpen = (path: string, withApp: string | null) =>
  invoke<null>("local_open", { path, with: withApp });

const b64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));

/** Staging area for files dropped from the OS (webviews hand over blobs). */
export const dropBegin = () => invoke<string>("drop_begin");
export const dropWrite = (dir: string, rel: string, chunk: Uint8Array, append: boolean) =>
  invoke<null>("drop_write", chunk, {
    headers: {
      "x-drop-dir": b64(dir),
      "x-drop-path": b64(rel),
      "x-drop-append": append ? "1" : "0",
    },
  });
export const dropMkdir = (dir: string, rel: string) => invoke<null>("drop_mkdir", { dir, rel });
export const dropAbort = (dir: string) => invoke<null>("drop_abort", { dir });

export const syncsList = () => invoke<SyncCard[]>("syncs_list");
export const syncStart = (args: {
  sftpId: Uuid;
  local: string;
  remote: string;
  ignore: string[];
  deleteRemote: boolean;
  uploadExisting: boolean;
  twoWay: boolean;
}) => invoke<SyncInfo>("sync_start", args);
export const sftpDiff = (left: DiffSide, right: DiffSide) =>
  invoke<DiffResult>("sftp_diff", { left, right });
export const syncStop = (id: Uuid) => invoke<null>("sync_stop", { id });
export const onSyncEvent = (cb: (e: SyncEvent) => void): Promise<UnlistenFn> =>
  listen<SyncEvent>("sftp_sync", (ev) => cb(ev.payload));
export const editsList = () => invoke<EditInfo[]>("edits_list");
export const editOpen = (sftpId: Uuid, remote: string, withApp: string | null) =>
  invoke<EditInfo>("edit_open", { sftpId, remote, with: withApp });
export const editUploadNow = (id: Uuid) => invoke<null>("edit_upload_now", { id });
export const editClose = (id: Uuid) => invoke<null>("edit_close", { id });

export const onSftpEvent = (cb: (e: SftpEvent) => void): Promise<UnlistenFn> =>
  listen<SftpEvent>("sftp", (ev) => cb(ev.payload));
export const onTransferEvent = (cb: (e: TransferEvent) => void): Promise<UnlistenFn> =>
  listen<TransferEvent>("transfer", (ev) => cb(ev.payload));
export const onEditEvent = (cb: (e: EditEvent) => void): Promise<UnlistenFn> =>
  listen<EditEvent>("sftp_edit", (ev) => cb(ev.payload));

// ───────────────────────────── keychain ─────────────────────────────

export const keysList = (vaultId?: Uuid | null) =>
  invoke<KeyCard[]>("keys_list", { vaultId: vaultId ?? null });
export const keyGenerate = (form: GenerateKeyForm) => invoke<KeyCard>("key_generate", { form });
export const keyImport = (form: ImportKeyForm) => invoke<KeyCard>("key_import", { form });
/** USB HID enumeration of FIDO2 authenticators; local only. */
export const fido2Devices = () => invoke<Fido2Device[]>("fido2_devices");
/** Resolves after the token has been touched (or the operation timed out). */
export const fido2Generate = (form: Fido2GenerateForm) =>
  invoke<KeyCard>("fido2_generate", { form });
export const fido2LoadResident = (form: Fido2LoadForm) =>
  invoke<KeyCard[]>("fido2_load_resident", { form });
/** Private material is read from `path` inside Rust and never crosses IPC. */
export const keyImportFile = (form: ImportKeyFileForm) =>
  invoke<KeyCard>("key_import_file", { form });
/** Public-only key signed by the system SSH agent; no private material is ever stored. */
export const keyImportAgent = (form: AgentImportForm) =>
  invoke<KeyCard>("key_import_agent", { form });
export const keyImportAgentFile = (form: AgentImportFileForm) =>
  invoke<KeyCard>("key_import_agent_file", { form });
/** Public half of pasted private key text; nothing is stored. */
export const keyInspect = (text: string) => invoke<KeyPreview>("key_inspect", { text });
export const keyInspectFile = (path: string) => invoke<KeyPreview>("key_inspect_file", { path });
/** Parse + verify a certificate for preview; nothing is stored. */
export const certificateInspect = (text: string) =>
  invoke<CertificateCard>("certificate_inspect", { text });
export const certificateInspectFile = (path: string) =>
  invoke<CertificateCard>("certificate_inspect_file", { path });
export const keyCertificate = (id: Uuid) => invoke<string | null>("key_certificate", { id });
/** `null` detaches the certificate. */
export const keySetCertificate = (id: Uuid, certificate: string | null) =>
  invoke<KeyCard>("key_set_certificate", { id, certificate });
export const keySetCertificateFile = (id: Uuid, path: string) =>
  invoke<KeyCard>("key_set_certificate_file", { id, path });
export const oidcProviders = (vaultId: Uuid | null) =>
  invoke<Entity<OidcProvider>[]>("oidc_providers", { vaultId });
/** `id = null` adds a provider. */
export const oidcProviderSave = (vaultId: Uuid, id: Uuid | null, provider: OidcProvider) =>
  invoke<Entity<OidcProvider>>("oidc_provider_save", { vaultId, id, provider });
export const oidcProviderDelete = (id: Uuid) => invoke<null>("oidc_provider_delete", { id });

// VPN networks (NetBird), joined by the app itself; see src-tauri/src/vpn.rs.
/** Whether this build ships the VPN client (not on Windows on Arm yet). */
export const vpnAvailable = () => invoke<boolean>("vpn_available");
export const vpnNetworks = (vaultId: Uuid | null) =>
  invoke<VpnNetwork[]>("vpn_networks", { vaultId });
/** Team vaults join by signing in, never with a setup key. */
export const vpnSignInOnly = (vaultId: Uuid) => invoke<boolean>("vpn_sign_in_only", { vaultId });
/** `id = null` adds a network. */
export const vpnNetworkSave = (vaultId: Uuid, id: Uuid | null, network: VpnNetworkForm) =>
  invoke<VpnNetwork>("vpn_network_save", { vaultId, id, network });
export const vpnNetworkDelete = (id: Uuid) => invoke<null>("vpn_network_delete", { id });
/** Signs in in the system browser; resolves with the email when the provider gives one. */
export const vpnSignIn = (id: Uuid, account: string | null) =>
  invoke<string | null>("vpn_sign_in", { id, account });
export const vpnSignInCancel = (id: Uuid) => invoke<null>("vpn_sign_in_cancel", { id });
/** Continue a waiting sign-in in the system browser instead of the app's window. */
export const vpnSignInInBrowser = (id: Uuid) => invoke<null>("vpn_sign_in_in_browser", { id });
export const vpnConnect = (id: Uuid) => invoke<null>("vpn_connect", { id });

// Web links and browser tabs; see src-tauri/src/web.rs.
export const webLinks = (hostId: Uuid) => invoke<WebLinkView[]>("web_links", { hostId });
export const webLinksOwn = (owner: WebLinkOwner) => invoke<WebLink[]>("web_links_own", { owner });
export const webLinksSave = (owner: WebLinkOwner, links: WebLink[]) =>
  invoke<WebLink[]>("web_links_save", { owner, links });
/** Probes common ports through the host's path; connects and sends HEAD only. */
export const webFind = (hostId: Uuid) => invoke<WebFound[]>("web_find", { hostId });
/** Opens a web link item (`itemId`), or a host's own link (`hostId`, `scheme`, `port`). */
export const webOpen = (
  paneId: Uuid,
  target: {
    itemId?: Uuid | null;
    hostId?: Uuid | null;
    vaultId?: Uuid | null;
    scheme?: string | null;
    port?: number | null;
  },
  bounds: WebBounds,
) =>
  invoke<WebOpened>("web_open", {
    paneId,
    itemId: target.itemId ?? null,
    hostId: target.hostId ?? null,
    vaultId: target.vaultId ?? null,
    scheme: target.scheme ?? null,
    port: target.port ?? null,
    bounds,
  });
/** Web link items; links still on hosts move over first. */
export const webItemsList = (vaultId: Uuid | null) =>
  invoke<WebItemCard[]>("web_items_list", { vaultId });
export const webItemSave = (form: WebItemForm) => invoke<WebItemCard>("web_item_save", { form });
export const webItemDelete = (id: Uuid) => invoke<null>("web_item_delete", { id });
export const webBounds = (paneId: Uuid, bounds: WebBounds, visible: boolean) =>
  invoke<null>("web_bounds", { paneId, bounds, visible });
export const webNav = (paneId: Uuid, action: "back" | "forward" | "reload" | "home") =>
  invoke<null>("web_nav", { paneId, action });
export const webClose = (paneId: Uuid) => invoke<null>("web_close", { paneId });
/** Reads the certificate the tab's host shows on `port`, over the host's SSH connection. */
export const webCertRead = (paneId: Uuid, port: number) =>
  invoke<CertInfo>("web_cert_read", { paneId, port });
/** Trusts `pin` on the tab's HTTPS link at `port` and reloads the page. */
export const webCertTrust = (paneId: Uuid, port: number, pin: string) =>
  invoke<null>("web_cert_trust", { paneId, port, pin });
/** A pasted PEM certificate, as the pin a link stores. */
export const webCertPaste = (text: string) => invoke<CertInfo>("web_cert_paste", { text });
export const onWebEvent = (cb: (e: WebEvent) => void): Promise<UnlistenFn> =>
  listen<WebEvent>("web://event", (ev) => cb(ev.payload));
/** Of `ids`, the networks this app has joined right now. */
export const vpnRunning = (ids: Uuid[]) => invoke<Uuid[]>("vpn_running", { ids });
/** Each network's state on this device, by id. */
export const vpnStates = (ids: Uuid[]) => invoke<Record<Uuid, VpnState>>("vpn_states", { ids });
export const vpnDetails = (id: Uuid) => invoke<VpnDetails>("vpn_details", { id });
/** Connection test for a host that uses a VPN network: join, look up, dial, read the SSH banner. */
export const vpnActivity = (since: number | null) => invoke<VpnActivity>("vpn_activity", { since });
export const hostReach = (ids: Uuid[]) => invoke<HostReach[]>("host_reach", { ids });
export const hostReachRecheck = (hostId: Uuid) => invoke<null>("host_reach_recheck", { hostId });
export const vpnTestHost = (hostId: Uuid) => invoke<VpnHostTest>("vpn_test_host", { hostId });
/** Leave a network now; the next connection joins again. */
export const vpnDisconnect = (id: Uuid) => invoke<null>("vpn_disconnect", { id });
/** Leave and forget this device's peer key: the next connection signs in again. */
export const vpnSignOut = (id: Uuid) => invoke<null>("vpn_sign_out", { id });
export const keyCreateOpkssh = (form: OpksshKeyForm) =>
  invoke<KeyCard>("key_create_opkssh", { form });
export const keySetOidc = (id: Uuid, oidc: OidcKeyOptions) =>
  invoke<KeyCard>("key_set_oidc", { id, oidc });
export const keyOidcSession = (id: Uuid) => invoke<OidcSession | null>("key_oidc_session", { id });
/** Opens the browser; resolves once the provider sent the user back. */
export const keyOidcSignIn = (id: Uuid) => invoke<OidcSession>("key_oidc_sign_in", { id });
export const keyOidcSignOut = (id: Uuid) => invoke<null>("key_oidc_sign_out", { id });
export const keySetupOpksshOnHost = (args: {
  id: Uuid;
  hostId: Uuid;
  principal: string | null;
  identity: string | null;
}) => invoke<OpksshHostSetup>("key_setup_opkssh_on_host", args);
export const vaultTransferPlan = (request: TransferRequest) =>
  invoke<TransferPlan>("vault_transfer_plan", { request });
export const vaultTransfer = (request: TransferRequest) =>
  invoke<TransferResult>("vault_transfer", { request });
export const keyCopyToVault = (id: Uuid, vaultId: Uuid, moveKey: boolean) =>
  invoke<KeyCard>("key_copy_to_vault", { id, vaultId, moveKey });
export const keyRename = (id: Uuid, label: string) => invoke<KeyCard>("key_rename", { id, label });
/** Save a key's uses, tags, colour, icon and notes. */
export const keyOrganize = (id: Uuid, form: KeyOrganizeForm) =>
  invoke<KeyCard>("key_organize", { id, form });
/** The Keychain list: matching keys grouped, plus the use chips. */
export const keychainView = (vaultId: Uuid | null, query: string, groupBy: KeyGroupBy) =>
  invoke<KeychainView>("keychain_view", { vaultId, query, groupBy });
export const keyChangePassphrase = (args: {
  id: Uuid;
  current: string | null;
  next: string | null;
  remember: boolean;
}) => invoke<KeyCard>("key_change_passphrase", args);
export const keyRememberPassphrase = (id: Uuid, passphrase: string | null) =>
  invoke<KeyCard>("key_remember_passphrase", { id, passphrase });
export const keyPublic = (id: Uuid) => invoke<string>("key_public", { id });
/** Returns private key text; only call on explicit user action. */
export const keyExport = (args: {
  id: Uuid;
  passphrase: string | null;
  exportPassphrase: string | null;
}) => invoke<string>("key_export", args);
export const keyExportFile = (args: {
  id: Uuid;
  path: string;
  passphrase: string | null;
  exportPassphrase: string | null;
}) => invoke<null>("key_export_file", args);
/** ssh-copy-id: append the public key to ~/.ssh/authorized_keys on a saved host. */
export const keyExportToHost = (id: Uuid, hostId: Uuid) =>
  invoke<ExportToHostResult>("key_export_to_host", { id, hostId });
/** Read the private keys in ~/.ssh on a saved host (public data comes back). */
export const keyHostScan = (hostId: Uuid, vaultId: Uuid) =>
  invoke<HostKeyScan>("key_host_scan", { hostId, vaultId });
export const keyHostImport = (scanId: Uuid, picks: HostKeyPick[]) =>
  invoke<HostKeyImportResult>("key_host_import", { scanId, picks });
export const keyHostScanDiscard = (scanId: Uuid) =>
  invoke<null>("key_host_scan_discard", { scanId });
export const agentKeys = () => invoke<AgentKeys>("agent_keys");
/** Our own agent (serves vault keys to local tools). */
export const agentServerStatus = () => invoke<AgentServerStatus>("agent_server_status");
export const agentServerRefresh = () => invoke<AgentServerStatus>("agent_server_refresh");
export const keyDelete = (id: Uuid) => invoke<null>("key_delete", { id });

export const identitiesList = (vaultId?: Uuid | null) =>
  invoke<IdentityCard[]>("identities_list", { vaultId: vaultId ?? null });
export const identitySave = (form: IdentityForm) => invoke<IdentityCard>("identity_save", { form });
export const identityDelete = (id: Uuid) => invoke<null>("identity_delete", { id });
export const vaultPins = () => invoke<Uuid[]>("vault_pins");
export const vaultPinToggle = (vaultId: Uuid) => invoke<boolean>("vault_pin_toggle", { vaultId });
export const vaultPinsReorder = (vaultIds: Uuid[]) =>
  invoke<null>("vault_pins_reorder", { vaultIds });
export const overlaysList = () => invoke<OverlayCard[]>("overlays_list");
export const overlayForTarget = (targetVaultId: Uuid, scope: OverlayScope, targetId: Uuid | null) =>
  invoke<OverlayCard | null>("overlay_for_target", { targetVaultId, scope, targetId });
export const overlaySave = (form: OverlayForm) => invoke<OverlayCard>("overlay_save", { form });
/** The team's member credential connecting to a host still needs a link for. */
export const overlayUnlinkedForHost = (hostId: Uuid, admin: boolean) =>
  invoke<UnlinkedCredential | null>("overlay_unlinked_for_host", { hostId, admin });
export const overlayConfirm = (id: Uuid) => invoke<OverlayCard>("overlay_confirm", { id });
export const overlayDelete = (id: Uuid) => invoke<null>("overlay_delete", { id });
export const identityCopyToVault = (id: Uuid, vaultId: Uuid, moveIdentity: boolean) =>
  invoke<IdentityCard>("identity_copy_to_vault", { id, vaultId, moveIdentity });
/** Move or copy several keys and credentials into one vault at once. */
export const keychainTransfer = (request: {
  keyIds: Uuid[];
  identityIds: Uuid[];
  vaultId: Uuid;
  move: boolean;
}) => invoke<{ keys: number; identities: number }>("keychain_transfer", { request });

export const masterKeyMigrate = () => invoke<MasterKeySource>("master_key_migrate");

// ───────────────────────────── port forwarding ─────────────────────────────

export const pfRules = (vaultId?: Uuid | null) =>
  invoke<PfRuleCard[]>("pf_rules", { vaultId: vaultId ?? null });
export const pfRuntimes = () => invoke<Record<Uuid, PfRuntime>>("pf_runtimes");
export const pfSave = (form: PfRuleForm) => invoke<PfRuleCard>("pf_save", { form });
export const pfStart = (id: Uuid) => invoke<PfRuleCard>("pf_start", { id });
export const pfStop = (id: Uuid) => invoke<null>("pf_stop", { id });
export const pfDelete = (id: Uuid) => invoke<null>("pf_delete", { id });
export const pfDuplicate = (id: Uuid) => invoke<PfRuleCard>("pf_duplicate", { id });
export const pfCopyToVault = (id: Uuid, vaultId: Uuid, moveRule: boolean) =>
  invoke<PfRuleCard>("pf_copy_to_vault", { id, vaultId, moveRule });
export const onForwardEvent = (cb: (e: ForwardEvent) => void): Promise<UnlistenFn> =>
  listen<ForwardEvent>("forward", (ev) => cb(ev.payload));

// ───────────────────────────── snippets ─────────────────────────────

export const snippetsList = (vaultId?: Uuid | null) =>
  invoke<SnippetCard[]>("snippets_list", { vaultId: vaultId ?? null });
export const snippetSave = (form: SnippetForm) => invoke<SnippetCard>("snippet_save", { form });
export const snippetDelete = (id: Uuid) => invoke<null>("snippet_delete", { id });
export const snippetSetTargets = (id: Uuid, hostIds: Uuid[]) =>
  invoke<SnippetCard>("snippet_set_targets", { id, hostIds });
/** `paste` types the script without the final newline so it can be edited first. */
export const snippetRun = (
  id: Uuid,
  sessionIds: Uuid[],
  vars: Record<string, string>,
  paste = false,
) => invoke<RunResult>("snippet_run", { id, sessionIds, vars, paste });
export const snippetRunQuiet = (id: Uuid, hostIds: Uuid[], vars: Record<string, string>) =>
  invoke<QuietRun>("snippet_run_quiet", { id, hostIds, vars });
export const onSnippetQuietProgress = (cb: (p: QuietProgress) => void): Promise<UnlistenFn> =>
  listen<QuietProgress>("snippet-quiet-progress", (e) => cb(e.payload));
export const snippetPackages = (vaultId?: Uuid | null) =>
  invoke<PackageNode[]>("snippet_packages", { vaultId: vaultId ?? null });
export const snippetPackageSave = (args: {
  vaultId: Uuid;
  id: Uuid | null;
  label: string;
  parentId: Uuid | null;
}) => invoke<PackageNode>("snippet_package_save", args);
export const snippetPackageDelete = (id: Uuid) => invoke<null>("snippet_package_delete", { id });
export const snippetCopyToVault = (id: Uuid, vaultId: Uuid, moveSnippet: boolean) =>
  invoke<SnippetCard>("snippet_copy_to_vault", { id, vaultId, moveSnippet });
export const snippetPackageCopyToVault = (id: Uuid, vaultId: Uuid, movePackage: boolean) =>
  invoke<PackageNode>("snippet_package_copy_to_vault", { id, vaultId, movePackage });

// ───────────────────────────── known hosts ─────────────────────────────

export const knownHostsList = () => invoke<KnownHostCard[]>("known_hosts_list");
export const knownHostForget = (id: Uuid) => invoke<null>("known_host_forget", { id });
export const knownHostForgetHost = (hostname: string) =>
  invoke<number>("known_host_forget_host", { hostname });
export const knownHostsImportText = (contents: string) =>
  invoke<ImportReport>("known_hosts_import_text", { contents });
export const knownHostsImportFile = (path: string) =>
  invoke<ImportReport>("known_hosts_import_file", { path });
export const knownHostsExportText = () => invoke<string>("known_hosts_export_text");
export const knownHostsExportFile = (path: string) =>
  invoke<number>("known_hosts_export_file", { path });
export const knownHostsDefaultPath = () => invoke<string | null>("known_hosts_default_path");
export const hostKeyPins = (host: string, port: number) =>
  invoke<HostKeyPin[]>("host_key_pins", { host, port });
export const hostKeyPin = (args: {
  vaultId: Uuid;
  host: string;
  port: number;
  publicKey: string | null;
}) => invoke<HostKeyPin[]>("host_key_pin", args);
export const hostKeyUnpin = (id: Uuid) => invoke<null>("host_key_unpin", { id });

// import from other tools
export const importScanSsh = (dir: string | null) =>
  invoke<ImportPreview>("import_scan_ssh", { dir });
export const importParseFile = (source: ImportSource, path: string) =>
  invoke<ImportPreview>("import_parse_file", { source, path });
export const importScanPuttyRegistry = () => invoke<ImportPreview>("import_scan_putty_registry");
export const importScanSecurecrtDir = (path: string) =>
  invoke<ImportPreview>("import_scan_securecrt_dir", { path });
export const importScanXshellDir = (path: string) =>
  invoke<ImportPreview>("import_scan_xshell_dir", { path });
export const themeImportFile = (path: string) => invoke<ThemeImport>("theme_import_file", { path });
export const importSshDirDefault = () => invoke<string | null>("import_ssh_dir_default");
export const importCsvTemplate = () => invoke<string>("import_csv_template");
export const importCsvTemplateSave = (path: string) =>
  invoke<null>("import_csv_template_save", { path });
export const importApply = (vaultId: Uuid, previewId: Uuid, selection: ImportSelection) =>
  invoke<ImportApplyReport>("import_apply", { vaultId, previewId, selection });
export const importDiscard = (previewId: Uuid) => invoke<null>("import_discard", { previewId });

// ───────────────────────────── cloud integration ─────────────────────────────

/** Lists machines at the provider; `config` is used for this call only. */
export const cloudDiscover = (vaultId: Uuid, config: CloudConfig) =>
  invoke<CloudPreview>("cloud_discover", { vaultId, config });
export const cloudImport = (vaultId: Uuid, previewId: Uuid, selection: CloudSelection) =>
  invoke<CloudImportReport>("cloud_import", { vaultId, previewId, selection });
export const cloudDiscard = (previewId: Uuid) => invoke<null>("cloud_discard", { previewId });

// ───────────────────────────── cloud sync groups ─────────────────────────────

export const cloudSyncList = (vaultId: Uuid | null) =>
  invoke<CloudSyncGroup[]>("cloud_sync_list", { vaultId });
export const cloudSyncGet = (groupId: Uuid) =>
  invoke<CloudSyncGroup | null>("cloud_sync_get", { groupId });
/** `secret === null` keeps the one already stored for the group. */
export const cloudSyncSave = (
  groupId: Uuid,
  config: CloudSyncConfig,
  secret: CloudSyncSecret | null,
) => invoke<CloudSyncGroup>("cloud_sync_save", { groupId, config, secret });
export const cloudSyncForget = (groupId: Uuid) => invoke<null>("cloud_sync_forget", { groupId });
export const cloudSyncRun = (groupId: Uuid) =>
  invoke<CloudSyncGroup>("cloud_sync_run", { groupId });
export const onCloudSync = (cb: (g: CloudSyncGroup) => void): Promise<UnlistenFn> =>
  listen<CloudSyncGroup>("cloud-sync", (ev) => cb(ev.payload));

// ───────────────────────────── local discovery ─────────────────────────────

/** Browse the LAN over mDNS; returns candidates, creates nothing. */
export const mdnsBrowse = (timeoutMs?: number) =>
  invoke<LocalDevice[]>("mdns_browse", { timeoutMs: timeoutMs ?? null });

export const tailnetScan = () => invoke<TailnetScan>("tailnet_scan");

// ───────────────────────────── export / backup ─────────────────────────────

export const hostsExportCsv = (vaultId: Uuid | null, includePasswords: boolean, path: string) =>
  invoke<CsvExportReport>("hosts_export_csv", { vaultId, includePasswords, path });
export const hostsExportAs = (
  vaultId: Uuid | null,
  format: "ssh_config" | "ansible",
  path: string,
) => invoke<CsvExportReport>("hosts_export_as", { vaultId, format, path });
export const gatewaysList = () => invoke<GatewayInfo[]>("gateways_list");

/** Wake a saved host with its stored settings (from here, or through its "wake through" host). */
export const hostWake = (hostId: Uuid) => invoke<string>("host_wake", { hostId });
export const wakeHost = (mac: string, broadcast: string | null) =>
  invoke<number>("wake_host", { mac, broadcast });
/** `keepOpen` also keeps the backup open for `backupRestore`, as after `backupInspect`. */
export const backupExport = (vaultIds: Uuid[], password: string, path: string, keepOpen = false) =>
  invoke<BackupSummary>("backup_export", { vaultIds, password, path, keepOpen });
export const backupInspect = (path: string, password: string) =>
  invoke<BackupSummary>("backup_inspect", { path, password });
export const backupDiscard = (previewId: Uuid) => invoke<null>("backup_discard", { previewId });
export const backupRestore = (previewId: Uuid, source: number, vaultId: Uuid) =>
  invoke<RestoreReport>("backup_restore", { previewId, source, vaultId });

// ───────────────────────────── logs ─────────────────────────────

export const logsList = () => invoke<LogCard[]>("logs_list");
export const logRead = (id: Uuid) => invoke<LogBody>("log_read", { id });
export const logExport = (id: Uuid, path: string) => invoke<number>("log_export", { id, path });
export const logDelete = (id: Uuid) => invoke<null>("log_delete", { id });
/** Pin / annotate for the team; `undefined` leaves a field as it is. */
export const logAnnotate = (id: Uuid, patch: { pinned?: boolean; note?: string }) =>
  invoke<LogCard>("log_annotate", { id, pinned: patch.pinned ?? null, note: patch.note ?? null });
export const vaultSessionLoggingSet = (vaultId: Uuid, on: boolean) =>
  invoke<null>("vault_session_logging_set", { vaultId, on });
/** Tile colour and icon of a vault (manager; any user for the local vault). null clears. */
export const vaultStyleSet = (vaultId: Uuid, color: string | null, icon: string | null) =>
  invoke<null>("vault_style_set", { vaultId, color, icon });
export const logBookmarks = (logId: Uuid) => invoke<BookmarkCard[]>("log_bookmarks", { logId });
export const logBookmarkAdd = (logId: Uuid, offset: number, note: string) =>
  invoke<BookmarkCard>("log_bookmark_add", { logId, offset, note });
export const logBookmarkDelete = (id: Uuid) => invoke<null>("log_bookmark_delete", { id });

// ───────────────────────────── account / sync ─────────────────────────────

export const accountStatus = () => invoke<AccountStatus>("account_status");
export const accountServerInfo = (serverUrl: string) =>
  invoke<ServerInfo>("account_server_info", { serverUrl });
export const accountLogin = (form: LoginForm) => invoke<LoginOutcome>("account_login", { form });
export const accountMfa = (credential: MfaCredential) =>
  invoke<LoginOutcome>("account_mfa", { credential });
export const accountMfaEmailSend = () => invoke<null>("account_mfa_email_send");
export const accountWebauthnChallenge = () => invoke<unknown>("account_webauthn_challenge");
/** Has a security key answer the server's WebAuthn `options`; resolves with the credential JSON. */
export const accountSecurityKeyAssert = (options: unknown, pin: string | null) =>
  invoke<unknown>("account_security_key_assert", { options, pin });
export const accountDeviceApprove = (code: string) =>
  invoke<LoginOutcome>("account_device_approve", { code });
export const accountDeviceResend = () => invoke<null>("account_device_resend");
export const accountCancelLogin = () => invoke<null>("account_cancel_login");
/** Opens the identity provider in the system browser; resolves with the flow id. */
export const accountSsoStart = (form: SsoStartForm) =>
  invoke<string>("account_sso_start", { form });
export const accountSsoPoll = () => invoke<SsoOutcome>("account_sso_poll");
/** The browser came back through `termoso://sso?flow=…`. */
export const accountSsoCallback = (flowId: string) =>
  invoke<SsoOutcome>("account_sso_callback", { flowId });
export const accountSsoCancel = () => invoke<null>("account_sso_cancel");
export const accountRegister = (form: RegisterForm) =>
  invoke<Registered>("account_register", { form });
export const accountSignOut = () => invoke<null>("account_sign_out");
export const accountSyncNow = () => invoke<SyncStatus>("account_sync_now");
/** Turn Personal-vault credential sync on (push + re-pull) or off (server tombstones, local rows kept). */
export const accountSetCredentialSync = (on: boolean) =>
  invoke<AccountStatus>("account_set_credential_sync", { on });
export const accountDevices = () => invoke<Device[]>("account_devices");
export const accountDeviceRevoke = (id: Uuid) => invoke<null>("account_device_revoke", { id });
export const accountMfaStatus = () => invoke<MfaStatus>("account_mfa_status");
/** Adds a security key for account sign-in; `pin` only matters on the USB path, as for sign-in. */
export const accountSecurityKeyAdd = (name: string, pin: string | null) =>
  invoke<WebauthnCredentialInfo>("account_security_key_add", { name, pin });
export const accountSecurityKeyDelete = (id: Uuid) =>
  invoke<null>("account_security_key_delete", { id });
export const accountSetSecurityKeysOnly = (enabled: boolean) =>
  invoke<MfaStatus>("account_set_security_keys_only", { enabled });
export const accountCancelRecoveryWait = () => invoke<null>("account_cancel_recovery_wait");
export const accountSuite2Status = () => invoke<Suite2Status | null>("account_suite2_status");
export const accountSuite2DismissNudge = () => invoke<null>("account_suite2_dismiss_nudge");
export const vaultUpgrades = () => invoke<VaultUpgrade[]>("vault_upgrades");
export const vaultUpgrade = (vaultId: Uuid) => invoke<null>("vault_upgrade", { vaultId });
export const accountReauthStart = (password: string) =>
  invoke<ReauthOutcome>("account_reauth_start", { password });
export const accountReauthMfa = (credential: MfaCredential) =>
  invoke<ReauthOutcome>("account_reauth_mfa", { credential });
export const accountReauthEmailCode = (code: string) =>
  invoke<ReauthOutcome>("account_reauth_email_code", { code });
export const accountReauthMfaEmailSend = () => invoke<null>("account_reauth_mfa_email_send");
export const accountReauthWebauthnChallenge = () =>
  invoke<unknown>("account_reauth_webauthn_challenge");
export const accountReauthCancel = () => invoke<null>("account_reauth_cancel");
export const accountVaultMembers = (vaultId: Uuid) =>
  invoke<VaultMember[]>("account_vault_members", { vaultId });
export const onSyncNotice = (cb: (e: SyncNotice) => void): Promise<UnlistenFn> =>
  listen<SyncNotice>("sync", (ev) => cb(ev.payload));

// ───────────────────────────── SSH ID ─────────────────────────────

export const sshidView = () => invoke<SshIdView>("sshid_view");
export const sshidCreate = (handle: string) => invoke<SshIdView>("sshid_create", { handle });
export const sshidDelete = () => invoke<SshIdView>("sshid_delete");
export const sshidPublish = () => invoke<SshIdView>("sshid_publish");
export const sshidRotate = () => invoke<SshIdView>("sshid_rotate");
export const sshidAddFido2 = (form: SshIdFido2Form) =>
  invoke<SshIdView>("sshid_add_fido2", { form });
export const sshidAddPublicKey = (form: { label: string; publicKey: string }) =>
  invoke<SshIdView>("sshid_add_public_key", form);
export const sshidRemoveKey = (id: Uuid) => invoke<SshIdView>("sshid_remove_key", { id });
export const sshidRemoveDevice = (deviceId: Uuid) =>
  invoke<SshIdView>("sshid_remove_device", { deviceId });

// ───────────────────────────── multiplayer ─────────────────────────────

export const multiplayerStart = (id: Uuid) => invoke<ShareInfo>("multiplayer_start", { id });
export const multiplayerStop = (id: Uuid) => invoke<null>("multiplayer_stop", { id });
export const multiplayerInfo = (id: Uuid) => invoke<ShareInfo | null>("multiplayer_info", { id });
export const multiplayerSetControl = (id: Uuid, userId: Uuid, enabled: boolean) =>
  invoke<null>("multiplayer_set_control", { id, userId, enabled });
export const onLiveEvent = (cb: (e: LiveEvent) => void): Promise<UnlistenFn> =>
  listen<LiveEvent>("multiplayer", (ev) => cb(ev.payload));

// ───────────────────────────── teams ─────────────────────────────

export const teamsList = () => invoke<Team[]>("teams_list");
export const teamCreate = (name: string) => invoke<Team>("team_create", { name });
export const teamRename = (teamId: Uuid, name: string) =>
  invoke<Team>("team_rename", { teamId, name });
/** Tile colour and icon of a team (admins). null clears. */
export const teamStyleSet = (teamId: Uuid, color: string | null, icon: string | null) =>
  invoke<Team>("team_style_set", { teamId, color, icon });
export const teamSetSecurity = (
  teamId: Uuid,
  patch: { multiplayerEnabled?: boolean; requireMfa?: boolean; presenceEnabled?: boolean },
) => invoke<Team>("team_set_security", { teamId, ...patch });
/** Who is connected to the team's hosts right now (empty when presence is off). */
export const teamPermissions = (teamId: Uuid) =>
  invoke<{ permissions: PermissionInfo[] }>("team_permissions", { teamId });
export const teamRoles = (teamId: Uuid) => invoke<TeamRoleList>("team_roles", { teamId });
export const teamRoleCreate = (
  teamId: Uuid,
  req: { name: string; description?: string; permissions: string[]; copy_from?: Uuid },
) => invoke<TeamRoleDef>("team_role_create", { teamId, req });
export const teamRoleUpdate = (
  teamId: Uuid,
  roleId: Uuid,
  req: { name?: string; description?: string; permissions?: string[]; position?: number },
) => invoke<TeamRoleDef>("team_role_update", { teamId, roleId, req });
export const teamRoleDelete = (teamId: Uuid, roleId: Uuid, reassignTo?: Uuid) =>
  invoke<null>("team_role_delete", { teamId, roleId, reassignTo: reassignTo ?? null });
export const teamSetDefaultRole = (teamId: Uuid, roleId: Uuid) =>
  invoke<null>("team_set_default_role", { teamId, roleId });
export const teamRoleMappings = (teamId: Uuid) =>
  invoke<RoleMapping[]>("team_role_mappings", { teamId });
export const teamSetRoleMappings = (teamId: Uuid, mappings: RoleMapping[]) =>
  invoke<RoleMapping[]>("team_set_role_mappings", { teamId, mappings });
export const teamPolicies = (teamId: Uuid) =>
  invoke<TeamPoliciesResponse>("team_policies", { teamId });
export const teamUpdatePolicies = (teamId: Uuid, patch: UpdateTeamPolicies) =>
  invoke<TeamPoliciesResponse>("team_update_policies", { teamId, patch });
export const teamWebhooks = (teamId: Uuid) => invoke<Webhook[]>("team_webhooks", { teamId });
export const teamWebhookCreate = (
  teamId: Uuid,
  req: { url: string; secret: string; kind?: WebhookKind; actions?: string[] | null },
) => invoke<Webhook>("team_webhook_create", { teamId, req });
export const teamWebhookUpdate = (
  teamId: Uuid,
  hookId: Uuid,
  req: {
    url?: string;
    secret?: string;
    kind?: WebhookKind;
    actions?: string[] | null;
    enabled?: boolean;
  },
) => invoke<Webhook>("team_webhook_update", { teamId, hookId, req });
export const teamWebhookDelete = (teamId: Uuid, hookId: Uuid) =>
  invoke<null>("team_webhook_delete", { teamId, hookId });
export const teamWebhookTest = (teamId: Uuid, hookId: Uuid) =>
  invoke<WebhookDelivery[]>("team_webhook_test", { teamId, hookId });
export const teamWebhookDeliveries = (teamId: Uuid, hookId: Uuid) =>
  invoke<WebhookDelivery[]>("team_webhook_deliveries", { teamId, hookId });
export const teamPresence = (teamId: Uuid) => invoke<TeamPresence>("team_presence", { teamId });
export const accountProfile = () => invoke<UserProfile>("account_profile");
/** `data:` URL of a user's picture (disk-cached by tag), or `null` when the server has none. */
/** WebP bytes of a profile picture; empty when the user has none. */
export const userAvatar = (userId: Uuid, tag: string) =>
  invoke<ArrayBuffer>("user_avatar", { userId, tag });
export const accountSetPresenceHidden = (hidden: boolean) =>
  invoke<UserProfile>("account_set_presence_hidden", { hidden });
export const aiStatus = () => invoke<AiStatus>("ai_status");
export const aiSetEnabled = (enabled: boolean) => invoke<AiStatus>("ai_set_enabled", { enabled });
/**
 * One command for a short request. Rust attaches only the session's OS and
 * shell labels; the answer is shown, never run.
 */
export const aiAsk = (prompt: string, sessionId: Uuid | null) =>
  invoke<AiCommandResponse>("ai_ask", { form: { prompt, sessionId } });
/* Agent tab: Claude working on a host through the session's SSH connection (#323). */
export const aiAgentModels = () => invoke<AgentModels>("ai_agent_models");
export const aiAgentStart = (form: AgentStartForm) =>
  invoke<AgentStarted>("ai_agent_start", { form });
export const aiAgentPrompt = (id: Uuid, text: string) =>
  invoke<null>("ai_agent_prompt", { id, text });
export const aiAgentAnswer = (id: Uuid, callId: string, answer: AgentAnswer) =>
  invoke<null>("ai_agent_answer", { id, callId, answer });
export const aiAgentStop = (id: Uuid) => invoke<null>("ai_agent_stop", { id });
export const aiAgentClose = (id: Uuid) => invoke<null>("ai_agent_close", { id });
export const onAiAgentEvent = (cb: (e: AgentEvent) => void): Promise<UnlistenFn> =>
  listen<AgentEvent>("ai-agent://event", (ev) => cb(ev.payload));
export const aiKeysList = () => invoke<AiKeyCard[]>("ai_keys_list");
export const aiKeysSave = (form: AiKeyForm) => invoke<AiKeyCard>("ai_keys_save", { form });
export const aiKeysDelete = (id: Uuid) => invoke<null>("ai_keys_delete", { id });
export const secretsList = (vaultId: Uuid) => invoke<SecretCard[]>("secrets_list", { vaultId });
export const secretsSave = (form: SecretForm) => invoke<SecretCard>("secrets_save", { form });
export const secretsDelete = (id: Uuid) => invoke<null>("secrets_delete", { id });
export const secretsReveal = (id: Uuid) => invoke<string>("secrets_reveal", { id });

// Kubernetes clusters and their dashboards (src-tauri/src/clusters.rs).
export const clustersList = (vaultId?: Uuid | null) =>
  invoke<ClusterCard[]>("clusters_list", { vaultId: vaultId ?? null });
export const clusterSave = (form: ClusterForm) => invoke<ClusterCard>("cluster_save", { form });
export const clusterDelete = (id: Uuid) => invoke<null>("cluster_delete", { id });
export const clusterImportParse = (text: string) =>
  invoke<KubeCandidate[]>("cluster_import_parse", { text });
export const clusterImport = (
  vaultId: Uuid | null,
  groupId: Uuid | null,
  picked: KubeCandidate[],
) => invoke<ClusterCard[]>("cluster_import", { vaultId, groupId, picked });
/** Read the cluster for the dashboard tab `paneId` (keeps its SSH connection between reads). */
export const clusterRead = (paneId: Uuid, clusterId: Uuid) =>
  invoke<Dashboard>("cluster_read", { paneId, clusterId });
export const clusterClose = (paneId: Uuid) => invoke<null>("cluster_close", { paneId });
/** Every kind the cluster lists, CRDs included (resources browser). */
export const clusterKinds = (paneId: Uuid, clusterId: Uuid) =>
  invoke<KubeKind[]>("cluster_kinds", { paneId, clusterId });
/** One kind as a table with `kubectl get`'s columns. */
export const clusterList = (paneId: Uuid, clusterId: Uuid, kind: KubeKind) =>
  invoke<ResourceList>("cluster_list", { paneId, clusterId, kind });
/** One object as YAML; Secret values only with `reveal`. */
export const clusterObject = (
  paneId: Uuid,
  clusterId: Uuid,
  object: { kind: KubeKind; namespace: string | null; name: string; reveal: boolean },
) => invoke<string>("cluster_object", { paneId, clusterId, object });
/** The cluster CA (PEM) read from a control-plane node over SSH. */
/** Alertmanager and VictoriaLogs of the tab's cluster (named on it, or found by name). */
export const clusterTools = (paneId: Uuid, clusterId: Uuid) =>
  invoke<FoundTools>("cluster_tools", { paneId, clusterId });
export const dockerRead = (paneId: Uuid, hostId: Uuid) =>
  invoke<Dashboard>("docker_read", { paneId, hostId });
export const dockerClose = (paneId: Uuid) => invoke<null>("docker_close", { paneId });

// Labdex sources and their Lab tabs (src-tauri/src/labdex.rs).
export const labdexList = (vaultId?: Uuid | null) =>
  invoke<LabdexCard[]>("labdex_list", { vaultId: vaultId ?? null });
export const labdexSave = (form: LabdexForm) => invoke<LabdexCard>("labdex_save", { form });
export const labdexDelete = (id: Uuid) => invoke<null>("labdex_delete", { id });
/** Read Labdex for the Lab tab `paneId` (keeps an SSH connection between reads, if any). */
export const labdexRead = (paneId: Uuid, sourceId: Uuid) =>
  invoke<Dashboard>("labdex_read", { paneId, sourceId });
export const labdexClose = (paneId: Uuid) => invoke<null>("labdex_close", { paneId });

/** Open a host's remote desktop; screen updates arrive on `onFrame` (binary). */
export const rdpOpen = (
  paneId: Uuid,
  hostId: Uuid,
  vaultId: Uuid | null,
  size: { width: number; height: number; scale: number },
  login: { username?: string | null; password?: string | null },
  onFrame: (data: ArrayBuffer) => void,
) => {
  const frames = new Channel<ArrayBuffer>();
  frames.onmessage = onFrame;
  return invoke<RdpOpened>("rdp_open", {
    paneId,
    hostId,
    vaultId,
    width: size.width,
    height: size.height,
    scale: size.scale,
    username: login.username ?? null,
    password: login.password ?? null,
    frames,
  });
};
export const rdpInput = (paneId: Uuid, ops: RdpOp[]) => invoke<null>("rdp_input", { paneId, ops });
export const rdpResize = (paneId: Uuid, width: number, height: number, scale: number) =>
  invoke<null>("rdp_resize", { paneId, width, height, scale });
export const rdpClipboard = (paneId: Uuid, text: string) =>
  invoke<null>("rdp_clipboard", { paneId, text });
export const rdpTrust = (paneId: Uuid, accept: boolean) =>
  invoke<null>("rdp_trust", { paneId, accept });
export const rdpClose = (paneId: Uuid) => invoke<null>("rdp_close", { paneId });
export const onRdpEvent = (cb: (e: RdpEvent) => void): Promise<UnlistenFn> =>
  listen<RdpEvent>("rdp://event", (ev) => cb(ev.payload));
export const clusterPolicies = (paneId: Uuid, clusterId: Uuid) =>
  invoke<Dashboard>("cluster_policies", { paneId, clusterId });
/** Namespaces, pods and labels from the Policies view's last read. */
export const clusterPolicySources = (paneId: Uuid) =>
  invoke<PolicySourceOptions>("cluster_policy_sources", { paneId });
/** What a source may reach (or what may reach it), from the Policies view's last read. */
export const clusterPolicyReach = (
  paneId: Uuid,
  source: PolicySource,
  direction: PolicyDirection,
) => invoke<Dashboard>("cluster_policy_reach", { paneId, source, direction });
export const clusterAlerts = (paneId: Uuid, clusterId: Uuid, tool: ToolRef) =>
  invoke<Dashboard>("cluster_alerts", { paneId, clusterId, tool });
export const clusterLogs = (
  paneId: Uuid,
  clusterId: Uuid,
  query: { tool: ToolRef; query: string; range: string },
) => invoke<Dashboard>("cluster_logs", { paneId, clusterId, query });
export const clusterReadCa = (hostId: Uuid) => invoke<string>("cluster_read_ca", { hostId });
// Claude Code projects (src-tauri/src/projects.rs, docs/CLAUDE_CODE.md).
export const projectsList = (vaultId?: Uuid | null) =>
  invoke<ProjectCard[]>("projects_list", { vaultId: vaultId ?? null });
export const projectSave = (form: ProjectForm) => invoke<ProjectCard>("project_save", { form });
export const projectDelete = (id: Uuid) => invoke<null>("project_delete", { id });
/** The Claude Code sessions in a project, read on its host (keeps one connection per host). */
export const projectSessions = (projectId: Uuid) =>
  invoke<ProjectSessions>("project_sessions", { projectId });
/** What to type into a new terminal on the project's host to start Claude Code. */
export const projectStartCommand = (projectId: Uuid) =>
  invoke<string>("project_start_command", { projectId });
/** What to type to open a listed session. */
export const projectAttachCommand = (session: ClaudeSession) =>
  invoke<string>("project_attach_command", { session });
/** The Claude Code panel closed: drop its host connections. */
export const projectsClose = () => invoke<null>("projects_close");
export const teamDelete = (teamId: Uuid) => invoke<null>("team_delete", { teamId });
export const teamLeave = (teamId: Uuid) => invoke<null>("team_leave", { teamId });
export const teamAcceptInvite = (link: string) => invoke<Team>("team_accept_invite", { link });
export const teamMembers = (teamId: Uuid) => invoke<TeamMember[]>("team_members", { teamId });
export const teamMemberSetRole = (teamId: Uuid, userId: Uuid, role: TeamRole) =>
  invoke<null>("team_member_set_role", { teamId, userId, role });
export const teamMemberRemove = (teamId: Uuid, userId: Uuid) =>
  invoke<null>("team_member_remove", { teamId, userId });
/** Owner-only; the server asks for a fresh re-authentication. */
export const teamMemberDeleteAccount = (teamId: Uuid, userId: Uuid) =>
  invoke<null>("team_member_delete_account", { teamId, userId });
export const teamInvites = (teamId: Uuid) => invoke<TeamInvite[]>("team_invites", { teamId });
export const teamInvite = (teamId: Uuid, emails: string[], role: TeamRole, vaultIds: Uuid[]) =>
  invoke<InviteResult[]>("team_invite", { teamId, emails, role, vaultIds });
export const teamInviteRevoke = (teamId: Uuid, inviteId: Uuid) =>
  invoke<null>("team_invite_revoke", { teamId, inviteId });
export const teamPendingKeys = (teamId: Uuid) =>
  invoke<PendingVaultKey[]>("team_pending_keys", { teamId });
export const teamAudit = (teamId: Uuid, filter: AuditFilter = {}) =>
  invoke<AuditPage>("team_audit", { teamId, filter });
/** Returns the new vault's id. */
export const teamVaultCreate = (teamId: Uuid, name: string, access: VaultAccess[]) =>
  invoke<Uuid>("team_vault_create", { teamId, name, access });
export const teamVaultRename = (vaultId: Uuid, name: string) =>
  invoke<null>("team_vault_rename", { vaultId, name });
export const teamVaultDelete = (vaultId: Uuid) => invoke<null>("team_vault_delete", { vaultId });
export const teamVaultSetAccess = (vaultId: Uuid, userId: Uuid, role: VaultRole) =>
  invoke<null>("team_vault_set_access", { vaultId, userId, role });
export const teamVaultRemoveAccess = (vaultId: Uuid, userId: Uuid) =>
  invoke<null>("team_vault_remove_access", { vaultId, userId });
export const teamVaultRotateKey = (vaultId: Uuid) =>
  invoke<null>("team_vault_rotate_key", { vaultId });
export const restrictedGroups = (vaultId: Uuid) =>
  invoke<RestrictedGroup[]>("restricted_groups", { vaultId });
export const restrictedGroupsOrphanedBy = (vaultId: Uuid, userId: Uuid) =>
  invoke<RestrictedGroup[]>("restricted_groups_orphaned_by", { vaultId, userId });
export const restrictedGroupTakeOver = (vaultId: Uuid, id: Uuid) =>
  invoke<null>("restricted_group_take_over", { vaultId, id });
export const restrictedGroupRotate = (vaultId: Uuid, id: Uuid) =>
  invoke<null>("restricted_group_rotate", { vaultId, id });
export const restrictGroupPlan = (groupId: Uuid) =>
  invoke<TransferPlan>("restrict_group_plan", { groupId });
export const restrictGroup = (groupId: Uuid) =>
  invoke<TransferResult>("restrict_group", { groupId });
export const restrictedGroupMembers = (vaultId: Uuid, id: Uuid) =>
  invoke<RestrictedGroupMember[]>("restricted_group_members", { vaultId, id });
export const restrictedGroupAddMember = (
  vaultId: Uuid,
  id: Uuid,
  userId: Uuid,
  mode: RestrictedMode,
  fingerprint: string,
) => invoke<null>("restricted_group_add_member", { vaultId, id, userId, mode, fingerprint });
export const restrictedGroupRemoveMember = (vaultId: Uuid, id: Uuid, userId: Uuid) =>
  invoke<null>("restricted_group_remove_member", { vaultId, id, userId });
export const restrictedGroupSetMode = (
  vaultId: Uuid,
  id: Uuid,
  userId: Uuid,
  mode: RestrictedMode,
) => invoke<null>("restricted_group_set_mode", { vaultId, id, userId, mode });
export const restrictedGroupSetManager = (
  vaultId: Uuid,
  id: Uuid,
  userId: Uuid,
  manager: boolean,
) => invoke<null>("restricted_group_set_manager", { vaultId, id, userId, manager });
export const mySigningFingerprint = () => invoke<string>("my_signing_fingerprint");

// ───────────────────────────── updates ─────────────────────────────

export const updateCheck = () => invoke<UpdateInfo | null>("update_check");
export const updateInstall = () => invoke<UpdateInfo>("update_install");
export const updateRestart = () => invoke<null>("update_restart");
export const onUpdateEvent = (cb: (e: UpdateEvent) => void): Promise<UnlistenFn> =>
  listen<UpdateEvent>("update", (ev) => cb(ev.payload));

// ── 0.9.1 enterprise ──
export const ssoDiscover = (serverUrl: string, email: string) =>
  invoke<SsoDiscoverResponse>("account_sso_discover", { serverUrl, email });
export const teamIdp = (teamId: Uuid) => invoke<TeamIdpResponse>("team_idp", { teamId });
export const teamUpdateIdp = (teamId: Uuid, patch: UpdateTeamIdp) =>
  invoke<TeamIdpResponse>("team_update_idp", { teamId, patch });
export const teamTestIdp = (teamId: Uuid, patch: UpdateTeamIdp) =>
  invoke<TeamIdpResponse>("team_test_idp", { teamId, patch });
export const teamDeleteIdp = (teamId: Uuid) => invoke<null>("team_delete_idp", { teamId });
export const teamAcl = (teamId: Uuid, vaultId: Uuid) =>
  invoke<EntityAclRule[]>("team_acl", { teamId, vaultId });
export const teamUpsertAcl = (teamId: Uuid, vaultId: Uuid, rule: UpsertEntityAcl) =>
  invoke<EntityAclRule[]>("team_upsert_acl", { teamId, vaultId, rule });
export const teamDeleteAcl = (teamId: Uuid, vaultId: Uuid, ruleId: Uuid) =>
  invoke<null>("team_delete_acl", { teamId, vaultId, ruleId });
export const aclMe = () => invoke<MyAclRule[]>("acl_me");
export const teamLogs = (teamId: Uuid, vaultId?: Uuid) =>
  invoke<TeamLogList>("team_logs", { teamId, vaultId: vaultId ?? null });
export const teamLogsExport = (teamId: Uuid) => invoke<string>("team_logs_export", { teamId });
export const teamRotation = (teamId: Uuid) => invoke<RotationOverview>("team_rotation", { teamId });
export const teamCreateRotationJobs = (
  teamId: Uuid,
  req: { vault_id: Uuid; entity_ids: Uuid[]; note: string },
) => invoke<RotationJob[]>("team_create_rotation_jobs", { teamId, req });
export const rotationJobs = () => invoke<RotationJob[]>("rotation_jobs");
export const rotationUpdateJob = (jobId: Uuid, req: { status: string; error?: string | null }) =>
  invoke<RotationJob>("rotation_update_job", { jobId, req });
export const rotationCancelJob = (jobId: Uuid) => invoke<null>("rotation_cancel_job", { jobId });
export const teamAccessRequests = (teamId: Uuid) =>
  invoke<AccessRequestList>("team_access_requests", { teamId });
export const teamCreateAccessRequest = (
  teamId: Uuid,
  req: { vault_id: Uuid; role: AccessRole; hours: number; reason: string },
) => invoke<AccessRequest>("team_create_access_request", { teamId, req });
export const teamCancelAccessRequest = (teamId: Uuid, rid: Uuid) =>
  invoke<null>("team_cancel_access_request", { teamId, rid });
export const teamDecideAccessRequest = (
  teamId: Uuid,
  rid: Uuid,
  action: "approve" | "deny" | "revoke",
  req: { hours?: number; role?: AccessRole; note?: string },
) => invoke<AccessRequest>("team_decide_access_request", { teamId, rid, action, req });
export const teamData = (teamId: Uuid) => invoke<TeamDataStatus>("team_data", { teamId });
export const teamExport = (teamId: Uuid) => invoke<string>("team_export", { teamId });
export const teamScheduleDeletion = (teamId: Uuid, confirmName: string) =>
  invoke<TeamDataStatus>("team_schedule_deletion", { teamId, confirmName });
export const teamCancelDeletion = (teamId: Uuid) =>
  invoke<TeamDataStatus>("team_cancel_deletion", { teamId });
export const teamCa = (teamId: Uuid) => invoke<TeamCa | null>("team_ca", { teamId });
export const teamUpdateCa = (teamId: Uuid, patch: UpdateTeamCaRequest) =>
  invoke<TeamCa>("team_update_ca", { teamId, patch });
export const teamDeleteCa = (teamId: Uuid) => invoke<null>("team_delete_ca", { teamId });
export const teamRotateCa = (teamId: Uuid, graceHours: number | null) =>
  invoke<TeamCa>("team_rotate_ca", { teamId, graceHours });
export const teamCaCertificates = (teamId: Uuid) =>
  invoke<IssuedCertificateList>("team_ca_certificates", { teamId });
export const teamCaRevoke = (teamId: Uuid, certificateId: Uuid) =>
  invoke<IssuedCertificate>("team_ca_revoke", { teamId, certificateId });
export const teamAccessReviews = (teamId: Uuid) =>
  invoke<AccessReviewList>("team_access_reviews", { teamId });
export const teamAccessReview = (teamId: Uuid, reviewId: Uuid) =>
  invoke<AccessReviewDetail>("team_access_review", { teamId, reviewId });
export const teamAccessReviewOpen = (teamId: Uuid) =>
  invoke<AccessReviewDetail>("team_access_review_open", { teamId });
export const teamAccessReviewDecide = (
  teamId: Uuid,
  reviewId: Uuid,
  itemId: Uuid,
  decision: "keep" | "remove",
  note: string | null,
) =>
  invoke<AccessReviewItem>("team_access_review_decide", {
    teamId,
    reviewId,
    itemId,
    req: { decision, note },
  });
export const teamAccessReviewComplete = (teamId: Uuid, reviewId: Uuid, undecided: "keep" | null) =>
  invoke<AccessReviewDetail>("team_access_review_complete", {
    teamId,
    reviewId,
    req: { undecided },
  });
export const teamAccessReviewCancel = (teamId: Uuid, reviewId: Uuid) =>
  invoke<AccessReview>("team_access_review_cancel", { teamId, reviewId });
export const teamBreakGlass = (teamId: Uuid) =>
  invoke<BreakGlass | null>("team_break_glass", { teamId });
export const teamBreakGlassConfigure = (teamId: Uuid, userId: Uuid, durationHours: number) =>
  invoke<BreakGlass>("team_break_glass_configure", {
    teamId,
    req: { user_id: userId, duration_hours: durationHours },
  });
export const teamBreakGlassDelete = (teamId: Uuid) =>
  invoke<null>("team_break_glass_delete", { teamId });
export const teamBreakGlassUse = (teamId: Uuid, secret: string, reason: string) =>
  invoke<BreakGlass>("team_break_glass_use", { teamId, req: { secret, reason } });
export const teamBreakGlassEnd = (teamId: Uuid) =>
  invoke<BreakGlass>("team_break_glass_end", { teamId });
export const teamAuditVerify = (teamId: Uuid) =>
  invoke<AuditVerification>("team_audit_verify", { teamId });
export const teamCaLocal = (teamId: Uuid) =>
  invoke<LocalTeamCertificate | null>("team_ca_local", { teamId });
export const teamAutomations = (teamId: Uuid) =>
  invoke<AutomationList>("team_automations", { teamId });
export const teamAutomationCreate = (teamId: Uuid, req: CreateAutomationRequest) =>
  invoke<Automation>("team_automation_create", { teamId, req });
export const teamAutomationUpdate = (teamId: Uuid, id: Uuid, req: UpdateAutomationRequest) =>
  invoke<Automation>("team_automation_update", { teamId, id, req });
export const teamAutomationDelete = (teamId: Uuid, id: Uuid) =>
  invoke<null>("team_automation_delete", { teamId, id });
export const teamAutomationRunNow = (teamId: Uuid, id: Uuid) =>
  invoke<AutomationRun>("team_automation_run_now", { teamId, id });
export const teamAutomationRuns = (teamId: Uuid, id: Uuid) =>
  invoke<AutomationRunList>("team_automation_runs", { teamId, id });
export const teamAutomationsExecute = () => invoke<number>("team_automations_execute");
export const teamDevices = (teamId: Uuid) => invoke<TeamDeviceList>("team_devices", { teamId });
export const teamApproveDevice = (teamId: Uuid, deviceId: Uuid) =>
  invoke<null>("team_approve_device", { teamId, deviceId });
export const teamRejectDevice = (teamId: Uuid, deviceId: Uuid) =>
  invoke<null>("team_reject_device", { teamId, deviceId });
export const saveTextFile = (path: string, contents: string) =>
  invoke<null>("save_text_file", { path, contents });
export const rotationRunJob = (jobId: Uuid) =>
  invoke<RotationRunResult>("rotation_run_job", { jobId });
export const rotationMarkDone = (jobId: Uuid) =>
  invoke<RotationJob>("rotation_mark_done", { jobId });
