import { msg } from "@/i18n";
// Mirrors of the Rust IPC types (apps/desktop/src-tauri/src/*.rs). These are
// shapes only; all validation and domain logic lives in Rust.

export type Uuid = string;

export interface DesktopError {
  kind: string;
  message: string;
}

/** Error kind of an automatic reconnect that stopped because it needed the user. */
export const NEEDS_USER = "needs_user";

export function isDesktopError(e: unknown): e is DesktopError {
  return (
    typeof e === "object" &&
    e !== null &&
    typeof (e as DesktopError).kind === "string" &&
    typeof (e as DesktopError).message === "string"
  );
}

/** The server wants a fresh re-authentication before this sensitive change. */
export function isReauthRequired(e: unknown): boolean {
  return isDesktopError(e) && e.kind === "reauth_required";
}

export function errorMessage(e: unknown): string {
  if (isDesktopError(e)) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}

export type MasterKeySource = "keychain" | "file" | "password" | "factor";

export type UnlockFactorKind = "windows_hello" | "security_key";

/** An enrolled unlock method (Windows Hello, security key); no secrets. */
export interface UnlockFactor {
  id: string;
  kind: UnlockFactorKind;
  name: string;
  /** Unix seconds. */
  createdAt: number;
  lastUsedAt: number | null;
}

/** Master password / App Lock state (`vault_status`). */
export interface VaultStatus {
  locked: boolean;
  /** Starts locked: a master password or an unlock method holds the key. */
  protected: boolean;
  passwordProtected: boolean;
  factors: UnlockFactor[];
  helloAvailable: boolean;
  /** Security keys can unlock on this build (not on Windows yet). */
  securityKeysSupported: boolean;
  masterSource: MasterKeySource;
  minPasswordChars: number;
}

export type VaultEvent = { type: "locked" } | { type: "unlocked" };

/** One debug log file (one per launch), newest first. */
export interface DebugLogFile {
  name: string;
  size: number;
  /** Last write, Unix seconds. */
  modified: number;
  /** The file this launch writes. */
  current: boolean;
}

export interface AppInfo {
  version: string;
  /** Full commit hash the binary was built from (desktop only, like the next three). */
  commit?: string;
  /** null on stable, "dev" on the dev channel. */
  channel?: string | null;
  /** Feed used when no custom update feed is set. */
  updateFeed?: string;
  /** In-app updates available: only in builds carrying Labterm's own signing key. */
  updatesEnabled?: boolean;
  profileDir: string;
  deviceId: Uuid;
  masterKeySource: MasterKeySource;
  signedIn: boolean;
  platform: string;
}

export type ThemeMode = "dark" | "light" | "system";
export type HostsView = "grid" | "list";
export type CursorStyle = "block" | "underline" | "bar";
export const TERM_TYPES = [
  "xterm-256color",
  "xterm",
  "vt100",
  "vt220",
  "linux",
  "screen-256color",
  "tmux-256color",
] as const;
export type TermType = (typeof TERM_TYPES)[number];
export type SyncConflict = "newest_wins" | "local_wins" | "server_wins";

/** A regex watched on terminal output with what to do on a match. */
export interface Trigger {
  id: Uuid;
  name: string;
  /** JavaScript regex source, tested against ANSI-stripped output. */
  pattern: string;
  enabled: boolean;
  notify: boolean;
  highlight: boolean;
  /** Typed into the session on a match (`\n` = Enter). */
  reply?: string | null;
}

export interface Settings {
  theme: ThemeMode;
  hostsView: HostsView;
  forwardingView: HostsView;
  keychainView: HostsView;
  terminalFontSize: number;
  terminalFontFamily: string;
  /** Line height multiplier (1.0 = natural). */
  terminalLineHeight: number;
  /** Colour scheme id; `auto` follows `theme` with Labterm Dark / Light. */
  terminalTheme: string;
  cursorBlink: boolean;
  cursorStyle: CursorStyle;
  scrollback: number;
  copyOnSelect: boolean;
  pasteOnRightClick: boolean;
  confirmCloseTab: boolean;
  /** Terminal tabs start without the vault rail and sidebar. */
  sessionsFullWidth: boolean;
  confirmPasteMultiline: boolean;
  autocomplete: boolean;
  suggestStyle: SuggestStyle;
  /** Install OSC 133 prompt markers into bash / zsh / fish after connecting. */
  shellIntegration: boolean;
  /** Output triggers: regexes watched on every terminal. */
  triggers: Trigger[];
  /** Command a workspace pane was running when saved: put on the prompt, run, or dropped. */
  restoreCommands: RestoreCommands;
  /** Tab title of a saved host: its label (default) or the title the shell sets. */
  tabTitle: TabTitle;
  terminalBell: boolean;
  brightBold: boolean;
  termType: TermType;
  autoReconnect: boolean;
  keywordHighlight: boolean;
  /**
   * Before shell profiles: one program (+ args) for every local terminal. When
   * set it shows up as a custom profile; saving the profiles clears it.
   */
  localShell: string;
  /** Local shell profiles in menu order, per device (see `LocalProfile`). */
  localProfiles: LocalProfile[];
  /** Profile Ctrl+L / "New local terminal" opens; empty = the first visible one. */
  defaultLocalProfile: string;
  keepAliveSeconds: number;
  /** Probe the OS after the first successful connection to pick the host icon. */
  detectOs: boolean;
  /** Offer hybrid ML-KEM-768 + X25519 key exchange. */
  postQuantumKex: boolean;
  /** Offer keys from the system SSH agent (SSH_AUTH_SOCK / Pageant) when authenticating. */
  useSshAgent: boolean;
  /** Run Labterm's own SSH agent serving vault keys to local ssh/git. */
  serveSshAgent: boolean;
  /** Confirm every signature the agent makes. */
  agentConfirm: boolean;
  /** Claim and execute team automations on this computer. */
  runAutomations: boolean;
  recordSessions: boolean;
  logRetentionDays: number;
  /** Relock a password-protected vault after this many idle minutes; 0 = never. */
  lockAfterMinutes: number;
  autostartForwarding: boolean;
  /** Closing the window hides it to the tray; sessions and forwards keep running. */
  minimizeToTray: boolean;
  syncConflict: SyncConflict;
  syncIntervalSeconds: number;
  uploadLogs: boolean;
  /** Sync identities, keys and certificates of the Personal vault; off keeps them on this device. */
  syncCredentials: boolean;
  updateCheck: UpdateCheck;
  /** Release feed URL; empty = project default. */
  updateUrl: string;
  /** Start-up sign-in screen was dismissed with "Continue offline". */
  welcomeSeen: boolean;
  /** Master switch for system notifications. */
  notifications: boolean;
  /** A command finished in a tab that was not in front. */
  notifyCommands: boolean;
  /** Only commands that ran at least this long are reported; 0 = every one. */
  notifyCommandSeconds: number;
  /** A transfer finished or failed while the SFTP tab was not in front. */
  notifyTransfers: boolean;
  /** SFTP transfer speed limit in KiB/s per transfer; 0 is unlimited. */
  sftpRateLimitKib: number;
  /** A live session was dropped by the network / server. */
  notifySessions: boolean;
  /** Shared vault access, someone joined a shared terminal, remote sign-out. */
  notifyAccount: boolean;
  /** Shortcut overrides: command id → chord (`ctrl+shift+k`), `""` = unbound. */
  shortcuts: Record<string, string>;
  /** SFTP “Open with” associations: lower-case extension (`""` = none) → app. */
  sftpOpenWith: Record<string, string>;
  /** OpenSSH ProxyCommand per saved host (host id → command); stored on this device only. */
  proxyCommands: Record<string, string>;
}

export type UpdateCheck = "manual" | "startup" | "every_6h" | "daily" | "weekly";

export type RestoreCommands = "type" | "run" | "never";

export type TabTitle = "label" | "shell";
/** Where terminal suggestions show; see `Settings.suggest_style` in the Tauri state. */
export type SuggestStyle = "bar" | "tab" | "popup";

export interface UpdateInfo {
  currentVersion: string;
  version: string;
  notes: string | null;
  publishedAt: string | null;
  downloadUrl: string;
  target: string;
}

export type UpdateEvent =
  | { type: "available"; info: UpdateInfo }
  | { type: "progress"; downloaded: number; total: number | null }
  | { type: "verifying" }
  | { type: "installing" }
  | { type: "installed"; version: string }
  | { type: "failed"; message: string };

export type LocalVaultKind = "local" | "personal" | "team";
export type VaultRole = "viewer" | "editor" | "manager";

export interface LocalVault {
  id: Uuid;
  kind: LocalVaultKind;
  name: string;
  team_id: Uuid | null;
  role: VaultRole;
  unlocked: boolean;
  key_version: number;
  cursor: number;
  /** Team vault: the manager turned on recording of every member's sessions. */
  session_logging: boolean;
  logs_cursor: number;
  /** Team vault: the team's first vault. It can be renamed but not deleted. */
  is_default: boolean;
  /** Tile colour (`#rrggbb`) set by a manager; null keeps the kind's colour. */
  color?: string | null;
  /** Built-in icon id or `custom:data:` image; null shows the kind's glyph. */
  icon?: string | null;
}

/** Member of a team vault as the server sees it. */
export interface VaultMember {
  user_id: Uuid;
  email: string;
  display_name?: string | null;
  avatar?: string | null;
  role: VaultRole;
  key_version: number;
  pending: boolean;
}

export type TeamRole = "member" | "admin" | "owner";

export interface Team {
  id: Uuid;
  name: string;
  created_at: string;
  my_role: TeamRole;
  member_count: number;
  multiplayer_enabled: boolean;
  require_mfa: boolean;
  /** Members can see who is connected to which team-vault host right now. */
  presence_enabled: boolean;
  /** Fine-grained role (0.9.0+ servers). */
  my_role_ref?: { id: Uuid; slug: string; name: string } | null;
  /** Permission keys the caller holds; `*` for the owner. Absent on 0.8 servers. */
  my_permissions?: string[];
  policies?: TeamPolicies | null;
  /** Tile colour (`#rrggbb`) set by an admin. */
  color?: string | null;
  /** Built-in icon id or `custom:data:` image. */
  icon?: string | null;
}

export interface TeamPolicies {
  mfa: "off" | "any" | "passkey";
  /** `deny` = device-local identities must not be used for this team's hosts (client-enforced). */
  local_keys: "allow" | "deny";
  session_ttl_hours: number | null;
  sso_only: boolean;
  sso_provider: string | null;
  sso_domains: string[];
  device_approval: boolean;
  audit_retention_days: number;
  /** `required` forces recording in every team vault. */
  session_recording: "optional" | "required";
  /** Days recordings are kept; 0 = forever. */
  log_retention_days: number;
  key_max_age_days: number;
  password_max_age_days: number;
  ip_allowlist: string[];
  device_admin_approval: boolean;
  /** `keys_only` = no password / keyboard-interactive auth for team hosts (client-enforced). */
  auth: "any" | "keys_only";
  /** Team hosts must be reached through a jump host (client-enforced). */
  jump_host_required: boolean;
  /** `deny` = no local export/backup of team vault data (client-enforced). */
  export: "allow" | "deny";
  /** `deny` = no offline copies of files read from team hosts (client-enforced). */
  offline_cache: "allow" | "deny";
  /** Remote ports members may forward from team hosts (`22`, `8000-8999`); empty = any. */
  forward_ports: string[];
  /** Sign-in requires the device to prove disk encryption / a screen lock / a hardware-backed key. */
  posture_disk_encryption: boolean;
  posture_screen_lock: boolean;
  posture_secure_key: boolean;
  updated_at: string;
}

/** What a client reported about its own device; `null` facts could not be determined. */
export interface Posture {
  os_version: string;
  disk_encryption?: boolean | null;
  screen_lock?: boolean | null;
  secure_key_storage?: boolean | null;
}

/** One open connection of a device to a team-vault host (routing metadata only). */
export interface PresenceSession {
  vault_id: Uuid;
  host_id: Uuid;
  /** `ssh`, `mosh`, `telnet`, `sftp` or `forward`. */
  protocol: string;
  since: string;
}

/** One device of one teammate and what it is connected to. */
export interface PresenceEntry {
  user_id: Uuid;
  email: string;
  display_name?: string | null;
  avatar?: string | null;
  device_id: Uuid;
  device_name: string;
  platform: string;
  sessions: PresenceSession[];
  seen_at: string;
}

export interface TeamPresence {
  enabled: boolean;
  entries: PresenceEntry[];
}

/** Server-side account profile (`GET /account`). */
export interface UserProfile {
  id: Uuid;
  email: string;
  email_verified: boolean;
  display_name?: string | null;
  created_at: string;
  is_admin: boolean;
  mfa_enabled: boolean;
  reset_scheduled_for?: string | null;
  /** Teammates never see which hosts this user is connected to. */
  presence_hidden: boolean;
  avatar?: string | null;
}

/** `GET /account/ai`: what the server offers and whether this account opted in. */
export interface AiStatus {
  /** The server has a model configured at all. */
  available: boolean;
  /** This account opted in. */
  enabled: boolean;
  provider: string | null;
  model: string | null;
  /** The model runs in confidential compute (TEE): the operator cannot read prompts. */
  confidential: boolean;
  daily_quota: number;
  used_today: number;
}

/** One suggestion; text for the user to read and paste, never executed here. */
export interface AiCommandResponse {
  /** Empty when the model declined (see `explanation`). */
  command: string;
  explanation: string | null;
  remaining_today: number;
}

export interface TeamMember {
  user_id: Uuid;
  email: string;
  display_name: string | null;
  avatar?: string | null;
  role: TeamRole;
  /** Fine-grained role (0.9.0+ servers); access rules on roles match its id. */
  role_ref?: { id: Uuid; slug: string; name: string } | null;
  joined_at: string;
  /** Second factor enrolled; only admins and the member themself see it. */
  mfa_enabled?: boolean | null;
  /** Account was created through this team's invitation; the owner may delete it. */
  managed: boolean;
}

export interface TeamInvite {
  id: Uuid;
  email: string;
  role: TeamRole;
  invited_by: Uuid;
  created_at: string;
  expires_at: string;
}

export interface InviteResult {
  email: string;
  invite: TeamInvite | null;
  url: string | null;
  error: string | null;
}

/** Team-vault member still waiting for a manager to hand them the key. */
export interface PendingVaultKey {
  vault_id: Uuid;
  user_id: Uuid;
  role: VaultRole;
}

export interface VaultAccess {
  userId: Uuid;
  role: VaultRole;
}

/** One row of the team activity log (metadata only, never secrets). */
export interface AuditEvent {
  id: number;
  team_id: Uuid;
  actor_id?: Uuid;
  actor_email?: string;
  actor_name?: string;
  actor_avatar?: string;
  device_id?: Uuid;
  action: string;
  vault_id?: Uuid;
  target_user?: Uuid;
  target_email?: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditPage {
  events: AuditEvent[];
  next_before: number | null;
}

export interface AuditFilter {
  before?: number;
  limit?: number;
  /** Exact action, or a prefix ending in `.` (e.g. `vault.`). */
  action?: string;
  actor?: Uuid;
  vault?: Uuid;
}

export interface HostCard {
  /** The host has a Docker section (menus offer its dashboard). */
  docker?: boolean;
  /** Port of the host's RDP section, when it has one (menus offer "Open RDP"). */
  rdpPort?: number | null;
  /** The host has a MAC address: its menus offer "Wake". */
  wake?: boolean;
  id: Uuid;
  vaultId: Uuid;
  label: string;
  address: string;
  /** The host's other addresses (the card shows "+N"). */
  extraAddresses?: string[];
  groupId: Uuid | null;
  groupPath: string[];
  /** Primary protocol: `ssh` unless the host is Telnet-only. */
  protocol: HostProtocol;
  /** Effective username of the primary protocol. */
  username: string;
  /** Effective port of the primary protocol. */
  port: number;
  /** Effective Telnet port when the host also has a Telnet section. */
  telnetPort: number | null;
  /** Collection URL when the host has a WebDAV section. */
  webdavUrl: string | null;
  /** `host[:port]/bucket/prefix/` when the host has an S3 section. */
  s3Url: string | null;
  /** The SSH section connects over Mosh by default. */
  useMosh: boolean;
  /** The host's serial console, when it has one. */
  console?: HostSerial | null;
  /** `9600 8N1`, when the host has a console. */
  consoleSummary?: string | null;
  tags: string[];
  osName: string | null;
  /** User-chosen icon id or `custom:data:`; overrides `osName`. */
  icon: string | null;
  /** User-chosen tile colour (`#rrggbb`); null keeps the icon or theme colour. */
  color: string | null;
  ipVersion: IpVersion;
  notes: string;
  sortOrder: number;
  updatedAt: string;
  lastConnected: string | null;
  /** Provider the host was imported from (`Amazon AWS`, `DigitalOcean`, `azure`). */
  cloudProvider: string | null;
  /** VPN network the host is reached through, own or inherited. */
  vpn?: HostVpn | null;
  /** How the host connects, for the small badges on host rows. */
  badges?: HostBadges;
  /** Web UIs the host's menus offer, own and inherited. */
  webLinks?: WebLinkView[];
  /** The SSH host the web links go through (the Web section's), by label. */
  webVia?: string | null;
  dirty: boolean;
}

export interface HostVpn {
  id: Uuid;
  label: string;
  /** `netbird`, later `tailscale`. */
  provider: string;
  /** Comes from a group or tag, not from the host's own settings. */
  inherited: boolean;
}

/** Connection facts, computed with the member's personal overlay applied. */
export interface HostBadges {
  /** `opkssh` | `ssh_id` | `certificate` | `key` | `password`; null = asked on connect. */
  auth: string | null;
  overlay: boolean;
  overlayPaused: boolean;
  jump: boolean;
  gateway: boolean;
  proxy: boolean;
  /** SSH hosts only; `false` = the first connect confirms the server key. */
  hostKeyTrusted: boolean | null;
  /** An admin credential is set (yours or the team's): offer "Connect as admin". */
  adminLogin: boolean;
  /** Where the login comes from (SSH hosts). */
  credential?: HostCredential | null;
  /** The host uses a team member credential you have not linked yet. */
  credentialUnlinked?: boolean;
}

/** The source of a host's login: "YubiKey (Personal) via Ops login". */
export interface HostCredential {
  /** null for a login typed on the host itself. */
  label: string | null;
  vaultId: Uuid;
  vaultName: string;
  vaultKind: "personal" | "local" | "team";
  /** The team's member credential this fills in (or waits for). */
  memberLabel: string | null;
}

/** A host's Docker section: a read-only dashboard read over its SSH connection. */
export interface HostDocker {
  /** `api` (Engine API over SSH to the socket; default when empty) or `cli`. */
  source?: string;
  /** Socket path; unset = `/var/run/docker.sock`. */
  socket?: string | null;
  /** Run the CLI with `sudo -n`. */
  sudo?: boolean;
  /** Only this Compose project. */
  project?: string | null;
}

/** A host's RDP section in the editor. */
export interface RdpForm {
  /** null = 3389. */
  port: number | null;
  username: string;
  /** null keeps the stored password, "" clears it. */
  password: string | null;
  /** Windows domain of the inline login (a picked login has its own). */
  domain: string | null;
  identityId: Uuid | null;
  hasPassword: boolean;
  /** VPN network, when the host has no SSH section to name one. */
  transportId: Uuid | null;
  /** SSH host that connects on to this host's address. */
  viaHostId: Uuid | null;
  /** Through this host's own SSH section, to localhost. */
  viaSsh: boolean;
  /** "" (server picks), "nla" or "tls". */
  security: string;
  /** Fixed desktop size; both null = follow the tab. */
  width: number | null;
  height: number | null;
  /** Trusted server keys (`sha256/<base64>`). */
  certPins: string[];
}

export const emptyRdp = (): RdpForm => ({
  port: null,
  username: "",
  password: null,
  domain: null,
  identityId: null,
  hasPassword: false,
  transportId: null,
  viaHostId: null,
  viaSsh: false,
  security: "",
  width: null,
  height: null,
  certPins: [],
});

export interface WebForm {
  /** VPN network, for a host without an SSH section to name one. */
  transportId: Uuid | null;
  /** SSH host that connects on to this host's address. */
  viaHostId: Uuid | null;
}

export interface HostForm {
  id: Uuid | null;
  vaultId: Uuid;
  label: string;
  address: string;
  /** Other addresses (IPv4, IPv6 or names, at most 8), raced with `address` on connect. */
  extraAddresses?: string[];
  groupId: Uuid | null;
  /** The host has an SSH section (the SSH fields below belong to it). */
  ssh: boolean;
  port: number | null;
  username: string;
  password: string | null;
  /** TOTP secret (otpauth URI or base32); null keeps the stored one, "" clears it. */
  totpSecret: string | null;
  sshKeyId: Uuid | null;
  /** Certificate pinned here; null = the key's own certificate, if any. */
  sshCertificateId: Uuid | null;
  identityId: Uuid | null;
  /** Admin credential (an identity marked admin) used only by "Connect as admin". */
  adminIdentityId?: Uuid | null;
  /** Log in with the account's SSH ID passkeys. */
  sshId: boolean;
  /** Preferred SSH ID key type; null = ED25519 first. */
  sshIdKeyType: SshIdKeyType | null;
  tagIds: Uuid[];
  notes: string;
  osName: string | null;
  /** User-chosen icon id or `custom:data:`; null follows OS detection. */
  icon: string | null;
  /** User-chosen tile colour (`#rrggbb`); null keeps the icon or theme colour. */
  color: string | null;
  ipVersion: IpVersion;
  agentForwarding: boolean;
  /** Trusted X11 forwarding to the local display. */
  forwardX11: boolean;
  startupSnippetId: Uuid | null;
  /** Shell integration override; null follows Settings → Terminal → Shell integration. */
  shellIntegration: boolean | null;
  hostChainId: Uuid | null;
  proxyId: Uuid | null;
  /** Gateway (API bridge in `labterm-bridge gateway` mode) to tunnel through; null = direct. */
  gatewayId: Uuid | null;
  /** MAC address for Wake-on-LAN; null = unknown. */
  macAddress: string | null;
  /** Wake-on-LAN settings besides the MAC; null = defaults. */
  wol?: WolForm | null;
  /** Telnet section, when the host is also (or only) reachable over Telnet. */
  telnet: TelnetForm | null;
  /** WebDAV section: a file share browsed from Files, next to or instead of SSH. */
  webdav: WebDavForm | null;
  /** S3 section: a bucket on an S3-compatible endpoint at the host's address. */
  s3: S3Form | null;
  /** Serial console: line settings and the cable by USB ids. */
  serial: HostSerial | null;
  /** Web section: how the host's web links are reached; alone = web-only host. */
  web?: WebForm | null;
  /** Docker section: needs the SSH section. */
  docker?: HostDocker | null;
  /** RDP section: the host's remote desktop; alone = RDP-only host. */
  rdp?: RdpForm | null;
  envVariables: [string, string][];
  keepAliveInterval: number | null;
  timeout: number | null;
  /** OpenID (opkssh) key tried before the credentials above. */
  oidcKeyId: Uuid | null;
  /** VPN network (NetBird) to reach the host through; null = direct. */
  transportId: Uuid | null;
  /** Terminal colour scheme id; null follows the app setting. */
  colorScheme: string | null;
  /** Connect with Mosh (mosh-client bootstrapped over this SSH section). */
  useMosh: boolean;
  /** Custom `mosh-server` command; null runs the default. */
  moshServerCommand: string | null;
  hasPassword: boolean;
  hasTotp: boolean;
}

export interface TelnetForm {
  port: number | null;
  username: string;
  /** null keeps the stored password when editing; "" clears it. */
  password: string | null;
  identityId: Uuid | null;
  colorScheme: string | null;
  hasPassword: boolean;
}

export function emptyTelnetForm(): TelnetForm {
  return {
    port: null,
    username: "",
    password: null,
    identityId: null,
    colorScheme: null,
    hasPassword: false,
  };
}

export interface WebDavForm {
  /** TCP port; null = 443 (80 with `http`). */
  port: number | null;
  /** Collection path below the host's address (`/remote.php/dav/files/alice/`); "" = `/`. */
  path: string;
  /** Plain HTTP instead of HTTPS. */
  http: boolean;
  /** TLS name (SNI + certificate check) when it differs from the address. */
  tlsServerName: string | null;
  /** PEM bundle of a private CA to trust instead of the system roots. */
  caCertificate: string | null;
  username: string;
  /** null keeps the stored password when editing; "" clears it. */
  password: string | null;
  identityId: Uuid | null;
  /** Pinned SHA-256 of the server certificate (self-signed / private CA). */
  certificateFingerprint: string | null;
  hasPassword: boolean;
  /** `password` (Basic / Digest, negotiated) or `token` (Bearer). */
  auth: WebDavAuth;
  /** null keeps the stored token when editing; "" clears it. */
  bearerToken: string | null;
  hasBearerToken: boolean;
  /** PEM certificate chain for mTLS; null keeps the stored pair, "" clears it. */
  clientCertificate: string | null;
  /** PEM private key for `clientCertificate`; null keeps the stored one. */
  clientKey: string | null;
  /** SHA-256 of the stored client certificate (read-only). */
  clientCertificateFingerprint: string | null;
}

export type WebDavAuth = "password" | "token";

export function emptyWebDavForm(): WebDavForm {
  return {
    port: null,
    path: "",
    http: false,
    tlsServerName: null,
    caCertificate: null,
    username: "",
    password: null,
    identityId: null,
    certificateFingerprint: null,
    hasPassword: false,
    auth: "password",
    bearerToken: null,
    hasBearerToken: false,
    clientCertificate: null,
    clientKey: null,
    clientCertificateFingerprint: null,
  };
}

export interface S3Form {
  bucket: string;
  /** Signing region; "" = us-east-1. */
  region: string;
  /** TCP port; null = 443 (80 with `http`). */
  port: number | null;
  /** Path the S3 API is mounted below on the host; "" = `/`. */
  path: string;
  /** Key prefix opened as the root; "" = the whole bucket. */
  prefix: string;
  http: boolean;
  /** `bucket.host` addressing instead of `host/bucket`. */
  virtualHost: boolean;
  tlsServerName: string | null;
  caCertificate: string | null;
  accessKey: string;
  /** null keeps the stored secret when editing; "" clears it. */
  secretKey: string | null;
  identityId: Uuid | null;
  certificateFingerprint: string | null;
  hasSecretKey: boolean;
}

export function emptyS3Form(): S3Form {
  return {
    bucket: "",
    region: "",
    port: null,
    path: "",
    prefix: "",
    http: false,
    virtualHost: false,
    tlsServerName: null,
    caCertificate: null,
    accessKey: "",
    secretKey: null,
    identityId: null,
    certificateFingerprint: null,
    hasSecretKey: false,
  };
}

/** Protocol of a host section. `webdav` and `s3` are file stores, not terminals. */
/** `web`: a web-only host (only a Web section), opened in a web tab. */
/** `none`: a host saved without any section yet; it opens its editor. */
export type HostProtocol = "ssh" | "telnet" | "webdav" | "s3" | "serial" | "web" | "rdp" | "none";

/** Terminal protocols. */
export type TerminalProtocol = "ssh" | "telnet";

/** What `Connect ▸` offers: the sections plus Mosh, which rides on the SSH one. */
export type ConnectProtocol = TerminalProtocol | "mosh";

/** Terminal protocols a saved host can be opened with (empty for WebDAV-only hosts). */
export function hostProtocols(h: Pick<HostCard, "protocol" | "telnetPort">): TerminalProtocol[] {
  if (h.protocol === "telnet") return ["telnet"];
  if (
    h.protocol === "webdav" ||
    h.protocol === "s3" ||
    h.protocol === "serial" ||
    h.protocol === "web" ||
    h.protocol === "rdp" ||
    h.protocol === "none"
  )
    return [];
  return h.telnetPort === null ? ["ssh"] : ["ssh", "telnet"];
}

/** `hostProtocols` with Mosh slotted after SSH when the host has it enabled. */
export function connectProtocols(
  h: Pick<HostCard, "protocol" | "telnetPort" | "useMosh">,
): ConnectProtocol[] {
  return hostProtocols(h).flatMap((p) => (p === "ssh" && h.useMosh ? ["ssh", "mosh"] : [p]));
}

/** The host has an SSH section (so SFTP and port forwarding apply). */
export function hasSsh(h: Pick<HostCard, "protocol">): boolean {
  return h.protocol === "ssh";
}

/** The host has a WebDAV section browsable from Files. */
export function hasWebDav(h: Pick<HostCard, "protocol" | "webdavUrl">): boolean {
  return h.protocol === "webdav" || h.webdavUrl !== null;
}

/** The host has an S3 section browsable from Files. */
export function hasS3(h: Pick<HostCard, "protocol" | "s3Url">): boolean {
  return h.protocol === "s3" || h.s3Url !== null;
}

export type IpVersion = "auto" | "prefer4" | "prefer6" | "4" | "6";

export type SerialParity = "none" | "odd" | "even";
export type SerialFlowControl = "none" | "software" | "hardware";

export interface SerialLine {
  baudRate: number;
  dataBits: 5 | 6 | 7 | 8;
  stopBits: 1 | 2;
  parity: SerialParity;
  flowControl: SerialFlowControl;
  /** WHATWG encoding label (`utf-8`, `koi8-r`, …); decoded/encoded in the core. */
  charset: string;
}

export const SERIAL_BAUD_RATES = [
  115200, 9600, 19200, 38400, 57600, 230400, 460800, 921600, 1200, 2400, 4800,
] as const;

/** Mirrors `labterm_core::serial::COMMON_CHARSETS`. */
export const SERIAL_CHARSETS: readonly { value: string; label: string }[] = [
  { value: "utf-8", label: "UTF-8" },
  { value: "iso-8859-1", label: "ISO-8859-1 (Latin-1)" },
  { value: "iso-8859-2", label: "ISO-8859-2 (Latin-2)" },
  { value: "iso-8859-15", label: "ISO-8859-15 (Latin-9)" },
  { value: "windows-1250", label: "Windows-1250" },
  { value: "windows-1251", label: "Windows-1251" },
  { value: "windows-1252", label: "Windows-1252" },
  { value: "koi8-r", label: "KOI8-R" },
  { value: "koi8-u", label: "KOI8-U" },
  { value: "gbk", label: "GBK" },
  { value: "gb18030", label: "GB18030" },
  { value: "big5", label: msg("Big5") },
  { value: "shift_jis", label: msg("Shift_JIS") },
  { value: "euc-jp", label: "EUC-JP" },
  { value: "euc-kr", label: "EUC-KR" },
];

export function defaultSerialLine(): SerialLine {
  return {
    baudRate: 115200,
    dataBits: 8,
    stopBits: 1,
    parity: "none",
    flowControl: "none",
    charset: "utf-8",
  };
}

/** A serial device found on this machine. */
export interface SerialPortInfo {
  path: string;
  kind: "usb" | "pci" | "bluetooth" | "unknown";
  manufacturer: string | null;
  product: string | null;
  serialNumber: string | null;
  /** USB vendor and product id, for USB ports. */
  vendorId?: number | null;
  productId?: number | null;
}

/**
 * A host's serial console. The device path is not part of it: paths differ
 * per machine, so each device finds the cable again from the USB ids.
 */
export interface HostSerial {
  line: SerialLine;
  /** USB vendor id of the cable; null = ask for the port on open. */
  usbVendorId: number | null;
  usbProductId: number | null;
  /** Tells two cables of the same model apart, when the cable has one. */
  usbSerialNumber: string | null;
  /** Cable name for display. */
  portLabel: string | null;
}

export function emptyHostSerial(): HostSerial {
  return {
    line: defaultSerialLine(),
    usbVendorId: null,
    usbProductId: null,
    usbSerialNumber: null,
    portLabel: null,
  };
}

const emptyToNull = (s: string | undefined) => (s === undefined || s === "" ? null : s);

/** Ports that carry the host's saved cable: same USB ids, and serial number when saved. */
export function consolePorts(ports: SerialPortInfo[], c: HostSerial): SerialPortInfo[] {
  if (c.usbVendorId === null || c.usbProductId === null) return [];
  const serial = emptyToNull(c.usbSerialNumber?.trim());
  return ports.filter(
    (p) =>
      p.vendorId === c.usbVendorId &&
      p.productId === c.usbProductId &&
      (serial === null || p.serialNumber?.trim() === serial),
  );
}

/** `FTDI FT232R` for a port, or null when the bus names nothing. */
export function portName(p: SerialPortInfo): string | null {
  const parts = [p.manufacturer, p.product].filter((s): s is string => !!s);
  return parts.length > 0 ? parts.join(" ") : null;
}

/** Raw `proxy` entity payload. */
/** `color_scheme` entity payload: a user colour scheme synced through the vault. */
export interface ColorSchemeData {
  name: string;
  background: string;
  foreground: string;
  cursor: string;
  /** `#rrggbbaa`; derived from the foreground when absent. */
  selection?: string | null;
  /** 16 ANSI colours in xterm order. */
  ansi: string[];
}

export interface ThemeImport {
  schemes: ColorSchemeData[];
  warnings: string[];
}

export interface ProxyData {
  kind: "socks4" | "socks5" | "http";
  host: string;
  port: number;
  /** Identity for proxy auth; wins over the inline username/password. */
  identity_id?: Uuid | null;
  username?: string | null;
  /** Not sent for SOCKS4 (the protocol has no password). */
  password?: string | null;
}

/** Raw `host_chain` entity payload. */
export interface HostChainData {
  label: string;
  host_ids: Uuid[];
}

export function emptyHostForm(vaultId: Uuid, groupId: Uuid | null): HostForm {
  return {
    id: null,
    vaultId,
    label: "",
    address: "",
    groupId,
    ssh: true,
    port: null,
    username: "",
    password: null,
    totpSecret: null,
    sshKeyId: null,
    sshCertificateId: null,
    identityId: null,
    adminIdentityId: null,
    sshId: false,
    sshIdKeyType: null,
    tagIds: [],
    notes: "",
    osName: null,
    icon: null,
    color: null,
    ipVersion: "auto",
    extraAddresses: [],
    agentForwarding: false,
    forwardX11: false,
    startupSnippetId: null,
    shellIntegration: null,
    hostChainId: null,
    proxyId: null,
    gatewayId: null,
    macAddress: null,
    wol: null,
    telnet: null,
    webdav: null,
    s3: null,
    serial: null,
    envVariables: [],
    keepAliveInterval: null,
    timeout: null,
    oidcKeyId: null,
    transportId: null,
    colorScheme: null,
    useMosh: false,
    moshServerCommand: null,
    hasPassword: false,
    hasTotp: false,
  };
}

export interface GroupNode {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  parentId: Uuid | null;
  sortOrder: number;
  hostCount: number;
  groupCount: number;
  hasConfig: boolean;
  /** User-chosen icon id or `custom:data:`; null shows the default folder. */
  icon: string | null;
  /** User-chosen tile colour (`#rrggbb`); null keeps the icon or theme colour. */
  color: string | null;
}

/** Group editor model: name, parent and the SSH defaults its hosts inherit. */
/** SSH defaults a group or tag hands down to its hosts (shared by both editors). */
export interface SshDefaultsForm {
  port: number | null;
  username: string;
  password: string | null;
  /** TOTP secret (otpauth URI or base32); null keeps the stored one, "" clears it. */
  totpSecret: string | null;
  sshKeyId: Uuid | null;
  /** Certificate pinned here; null = the key's own certificate, if any. */
  sshCertificateId: Uuid | null;
  identityId: Uuid | null;
  sshId: boolean;
  sshIdKeyType: SshIdKeyType | null;
  hasPassword: boolean;
  hasTotp: boolean;
  agentForwarding: boolean;
  forwardX11: boolean;
  hostChainId: Uuid | null;
  proxyId: Uuid | null;
  envVariables: [string, string][];
  keepAliveInterval: number | null;
  timeout: number | null;
  /** OpenID (opkssh) key hosts of the group try first. */
  oidcKeyId: Uuid | null;
  /** VPN network hosts of the group are reached through; null = direct. */
  transportId: Uuid | null;
}

export interface GroupForm extends SshDefaultsForm {
  id: Uuid | null;
  vaultId: Uuid;
  label: string;
  parentId: Uuid | null;
  /** User-chosen icon id or `custom:data:`; null shows the default folder. */
  icon: string | null;
  /** User-chosen tile colour (`#rrggbb`); null keeps the icon or theme colour. */
  color: string | null;
}

/** A tag's settings; tags rank below groups (host > groups > tags). */
export interface TagForm extends SshDefaultsForm {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  color: string | null;
  /** Higher wins when a host's tags set the same field. */
  priority: number;
}

export function emptySshDefaults(): SshDefaultsForm {
  return {
    port: null,
    username: "",
    password: null,
    totpSecret: null,
    sshKeyId: null,
    sshCertificateId: null,
    identityId: null,
    sshId: false,
    sshIdKeyType: null,
    hasPassword: false,
    hasTotp: false,
    agentForwarding: false,
    forwardX11: false,
    hostChainId: null,
    proxyId: null,
    envVariables: [],
    keepAliveInterval: null,
    timeout: null,
    oidcKeyId: null,
    transportId: null,
  };
}

export function emptyGroupForm(vaultId: Uuid, parentId: Uuid | null): GroupForm {
  return {
    id: null,
    vaultId,
    label: "",
    parentId,
    icon: null,
    color: null,
    ...emptySshDefaults(),
  };
}

/** What a host inherits from its group chain (placeholders in the editor). */
export interface Inherited {
  groupPath: string[];
  /** The host's tags that carry settings, the winner first. */
  tags: string[];
  port: number | null;
  username: string | null;
  hasPassword: boolean;
  /** A TOTP secret is inherited (codes typed automatically). */
  hasTotp: boolean;
  sshKeyId: Uuid | null;
  sshKeyLabel: string | null;
  identityId: Uuid | null;
  identityLabel: string | null;
  sshId: boolean;
  agentForwarding: boolean;
  forwardX11: boolean;
  hostChainId: Uuid | null;
  proxyId: Uuid | null;
  keepAliveInterval: number | null;
  timeout: number | null;
  oidcKeyId: Uuid | null;
  transportId: Uuid | null;
  envVariables: [string, string][];
}

export interface TagInfo {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  color: string | null;
  /** Hosts carrying the tag. */
  hosts: number;
  /** The tag carries SSH defaults its hosts inherit. */
  hasConfig: boolean;
  /** Order among a host's tags; higher wins. */
  priority: number;
}

export interface Entity<T> {
  id: Uuid;
  vault_id: Uuid;
  version: number;
  updated_at: string;
  dirty: boolean;
  data: T;
}

// ───────────────────────────── keychain ─────────────────────────────

/** Public metadata of an OpenSSH certificate attached to a key. */
export interface CertificateCard {
  /** `null` for an unsaved preview. */
  id: Uuid | null;
  certType: string;
  kind: string;
  keyId: string;
  serial: number;
  principals: string[];
  validAfter: string | null;
  validBefore: string | null;
  fingerprint: string;
  caFingerprint: string;
  caKeyType: string;
  validNow: boolean;
}

/** Public view of a stored key. Never carries private material. */
export interface KeyCard {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  keyType: string;
  bits: number;
  fingerprint: string;
  publicKey: string;
  comment: string;
  encrypted: boolean;
  hasPassphrase: boolean;
  unreadable: boolean;
  /** Public half only: the system SSH agent holds the private key and signs. */
  agentBacked: boolean;
  /** OpenID (opkssh) key: no key material in the vault; each device signs in for a fresh key + certificate. */
  opkssh: boolean;
  /** Provider choice and overrides of an opkssh key. */
  oidc: OidcKeyOptions | null;
  usedBy: number;
  certificate: CertificateCard | null;
  certificateUnreadable: boolean;
  /** Set for FIDO2 security keys: the token signs, the vault keeps only the handle. */
  securityKey: SecurityKeyInfo | null;
  /** Limit from the team's access rules; `null` = vault access. */
  access: ItemAccess | null;
  /** What the key is for: `ssh`, `git`, `sign`, `auto` or the user's own labels. Never empty. */
  uses: string[];
  /** Offered in host and credential pickers (uses include `ssh`). */
  forLogin: boolean;
  /** Tags of the key's vault (the same tags hosts carry). */
  tagIds: Uuid[];
  /** `#rrggbb` tile colour; `null` = theme colour. */
  color: string | null;
  /** Icon, same values as a host's; `null` = by key type. */
  icon: string | null;
  notes: string;
  updatedAt: string;
  dirty: boolean;
}

/** Built-in key uses, in display order. Anything else is a label the user added. */
export const KEY_USES = ["ssh", "git", "sign", "auto"] as const;

/** What the key panel's Organize section saves. */
export interface KeyOrganizeForm {
  uses: string[];
  tagIds: Uuid[];
  color: string | null;
  icon: string | null;
  notes: string;
}

export type KeyGroupBy = "use" | "tag" | "type" | "none";

export interface KeyGroup {
  /** `use:ssh`, `tag:<id>`, `tag:` (no tag), `type:openid`, `none`. */
  key: string;
  title: string;
  color: string | null;
  ids: Uuid[];
}

export interface KeyUseCount {
  value: string;
  label: string;
  count: number;
  builtin: boolean;
}

/** The Keychain list as the core groups it. */
export interface KeychainView {
  groups: KeyGroup[];
  uses: KeyUseCount[];
  matched: number;
}

/** What a team access rule leaves of a key or credential: use it (`connect`) or see it (`read`). */
export type ItemAccess = "connect" | "read";

/** Which provider an OpenID (opkssh) key signs in with; empty fields fall back to the provider. */
export interface OidcKeyOptions {
  /** Provider in the key's vault; absent = the vault default. */
  provider_id?: Uuid | null;
  issuer?: string | null;
  client_id?: string | null;
  principals?: string[];
  /** Provider account to sign in as (e.g. an admin account); absent = anyone. */
  account?: string | null;
}

/** OpenID provider (vault entity `oidc_provider`), as hosts list it in /etc/opk/providers. */
export interface OidcProvider {
  label: string;
  issuer: string;
  client_id: string;
  /** Only for providers that insist on one; browsers (Hatch) cannot use it. */
  client_secret?: string | null;
  scopes?: string[];
  /** Used by keys of this vault that name no provider. */
  default?: boolean;
  reuse_secs?: number | null;
  /** Written to /etc/opk/providers by host setup: 12h, 24h, 48h, 1week, oidc, oidc-refreshed. */
  expiration_policy?: string | null;
}

export interface OpksshKeyForm {
  vaultId: Uuid;
  label: string;
  oidc: OidcKeyOptions;
}

/** Sign-in of an opkssh key on this device. */
export interface OidcSession {
  identity: string;
  /** Unix seconds. */
  useUntil: number;
}

export interface OpksshHostSetup {
  hostLabel: string;
  target: string;
  principal: string;
  identity: string;
}

export interface SkFlags {
  resident: boolean;
  userPresence: boolean;
  userVerification: boolean;
}

/** Public facts about a stored security-key handle; nothing here is secret. */
export interface SecurityKeyInfo {
  application: string;
  /** `null` while the handle is passphrase-protected and locked. */
  flags: SkFlags | null;
  credentialId: string | null;
}

export type SkAlgorithm = "ed25519" | "ecdsa_p256";

/** A FIDO2 authenticator plugged in right now. */
export interface Fido2Device {
  path: string;
  product: string;
  vendorId: number;
  productId: number;
  aaguid: string | null;
  pinSet: boolean | null;
  residentKeys: boolean;
  algorithms: SkAlgorithm[];
  versions: string[];
}

export interface Fido2GenerateForm {
  vaultId: Uuid;
  label: string;
  device: string | null;
  algorithm: SkAlgorithm;
  resident: boolean;
  userPresence: boolean;
  userVerification: boolean;
  pin: string | null;
  user: string | null;
  comment: string;
  passphrase: string | null;
  rememberPassphrase: boolean;
}

export interface Fido2LoadForm {
  vaultId: Uuid;
  device: string | null;
  pin: string;
  passphrase: string | null;
  rememberPassphrase: boolean;
}

/** Public half of pasted/picked private key text (editor preview; not stored). */
export interface KeyPreview {
  keyType: string;
  bits: number;
  fingerprint: string;
  publicKey: string;
  comment: string;
  /** A passphrase is required to import. */
  encrypted: boolean;
  /** PuTTY .ppk; converted to OpenSSH on import. */
  putty: boolean;
}

export type KeyAlgorithm =
  "ed25519" | { rsa: { bits: number } } | "ecdsa_p256" | "ecdsa_p384" | "ecdsa_p521";

export type ExportOutcome = "added" | "already_present";

export interface ExportToHostResult {
  outcome: ExportOutcome;
  hostLabel: string;
  /** `user@host:port` the key was installed for. */
  target: string;
}

/** A private key found in `~/.ssh` on a host (public data only). */
export interface HostKeyCandidate {
  /** File name inside `~/.ssh`; also the handle for the import. */
  name: string;
  /** Empty when the format hides it until the passphrase is known. */
  keyType: string;
  bits: number;
  fingerprint: string;
  comment: string;
  encrypted: boolean;
  /** A `<name>-cert.pub` was found and is imported with the key. */
  hasCertificate: boolean;
  /** Label of the same key already in the vault. */
  existingLabel: string | null;
  /** Why the file cannot be imported. */
  error: string | null;
}

export interface HostKeyScan {
  scanId: Uuid;
  hostLabel: string;
  /** `user@host:port` that was read. */
  target: string;
  keys: HostKeyCandidate[];
}

export interface HostKeyPick {
  name: string;
  label: string;
  passphrase: string | null;
  rememberPassphrase: boolean;
}

export interface HostKeyImportResult {
  imported: KeyCard[];
  failed: { name: string; error: string }[];
}

/** A key held by the system SSH agent (public half only). */
export interface AgentKey {
  keyType: string;
  fingerprint: string;
  publicKey: string;
  comment: string;
  /** The agent holds a certificate for this key rather than the bare key. */
  certificate: boolean;
}

/** Public-only key whose private half lives in the SSH agent (KeePassXC, 1Password, ssh-add…). */
export interface AgentImportForm {
  vaultId: Uuid;
  /** Empty: the key's comment, else its fingerprint. */
  label: string;
  /** `type base64 [comment]` line. */
  publicKey: string;
  /** OpenSSH certificate for this key (`*-cert.pub`), verified before saving. */
  certificate: string | null;
}

/** Like `AgentImportForm`, but the `.pub` (and certificate) are read from disk inside Rust. */
export interface AgentImportFileForm {
  vaultId: Uuid;
  label: string;
  path: string;
  certificatePath: string | null;
}

export interface AgentKeys {
  available: boolean;
  error: string | null;
  keys: AgentKey[];
}

export interface GenerateKeyForm {
  vaultId: Uuid;
  label: string;
  algorithm: KeyAlgorithm;
  comment: string;
  passphrase: string | null;
  rememberPassphrase: boolean;
}

export interface ImportKeyForm {
  vaultId: Uuid;
  label: string;
  /** OpenSSH / PEM / PKCS#8 / PuTTY .ppk text. */
  privateKey: string;
  passphrase: string | null;
  rememberPassphrase: boolean;
  /** OpenSSH certificate for this key (`*-cert.pub`), verified before saving. */
  certificate: string | null;
}

/** Like `ImportKeyForm`, but the private key is read from `path` inside Rust. */
export interface ImportKeyFileForm {
  vaultId: Uuid;
  label: string;
  path: string;
  passphrase: string | null;
  rememberPassphrase: boolean;
  /** Pasted certificate text; ignored when `certificatePath` is set. */
  certificate: string | null;
  certificatePath: string | null;
}

export interface IdentityCard {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  username: string;
  hasPassword: boolean;
  /** A TOTP secret is stored; one-time codes are typed automatically. */
  hasTotp: boolean;
  sshKeyId: Uuid | null;
  sshKeyLabel: string | null;
  /** Certificate pinned on the identity itself (`null` = the key's own). */
  sshCertificateId: Uuid | null;
  hasCertificate: boolean;
  sshId: boolean;
  sshIdKeyType: SshIdKeyType | null;
  /** Admin credential: used only by "Connect as admin", never by plain Connect. */
  isAdmin: boolean;
  /** Member credential (team vault): a login without a secret each member links their own to. */
  perMember?: boolean;
  /** Member credential: your linked credential's label; null while not linked. */
  linkedLabel?: string | null;
  /** Your credential: the team logins it is linked to ("Vault · Login"). */
  linkedTo?: string[];
  /** Account that changed it last (server-reported); null after a local edit until the next sync. */
  updatedBy?: Uuid | null;
  /** Windows domain for RDP, if set. */
  domain?: string | null;
  /** Limit from the team's access rules; `null` = vault access. */
  access: ItemAccess | null;
  updatedAt: string;
}

/** Where a personal overlay applies inside a team vault. */
export type OverlayScope = "host" | "group" | "tag" | "vault" | "credential";

/** The member's own credentials for team hosts, kept in their personal or local vault. */
/** The team's member credential a connect waits for a link for. */
export interface UnlinkedCredential {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  /** An admin login: only admin credentials can be linked to it. */
  isAdmin: boolean;
}

export interface OverlayCard {
  id: Uuid;
  vaultId: Uuid;
  targetVaultId: Uuid;
  targetVaultName: string | null;
  scope: OverlayScope;
  targetId: Uuid | null;
  targetLabel: string | null;
  identityId: Uuid | null;
  identityLabel: string | null;
  adminIdentityId: Uuid | null;
  adminIdentityLabel: string | null;
  oidcKeyId: Uuid | null;
  oidcKeyLabel: string | null;
  agentForwarding: boolean;
  forwardX11: boolean;
  /** The team host, group or tag still exists and its vault is unlocked. */
  linked: boolean;
  /** Host link whose address or port the team changed: not used until confirmed. */
  paused: boolean;
  pinnedAddress: string | null;
}

export interface OverlayForm {
  id: Uuid | null;
  vaultId: Uuid;
  targetVaultId: Uuid;
  scope: OverlayScope;
  targetId: Uuid | null;
  identityId: Uuid | null;
  adminIdentityId?: Uuid | null;
  oidcKeyId: Uuid | null;
  agentForwarding: boolean;
  forwardX11: boolean;
}

export interface IdentityForm {
  id: Uuid | null;
  vaultId: Uuid;
  label: string;
  username: string;
  /** `null` keeps the stored password; `""` clears it. */
  password: string | null;
  /** TOTP secret; `null` keeps the stored one, `""` clears it. */
  totpSecret: string | null;
  sshKeyId: Uuid | null;
  /** Explicit certificate; `null` falls back to the key's own certificate. */
  sshCertificateId: Uuid | null;
  sshId: boolean;
  sshIdKeyType: SshIdKeyType | null;
  /** `undefined`/`null` keeps the stored flag; in a team vault only managers may change it. */
  isAdmin?: boolean | null;
  /** Member credential (team vaults only, no secrets); omitted keeps the stored flag. */
  perMember?: boolean | null;
  /** Windows domain for RDP; omitted keeps the stored one, "" clears it. */
  domain?: string | null;
}

// ───────────────────────────── SSH ID ─────────────────────────────

/** Passkey families an SSH ID publishes (wire form of `SshIdKeyType`). */
export type SshIdKeyType = "ed25519" | "ecdsa" | "rsa" | "ecdsa_sk" | "ed25519_sk";

export const SSH_ID_KEY_TYPES: {
  value: SshIdKeyType;
  label: string;
  hint: string;
  hardware: boolean;
  /** Algorithm token of an `authorized_keys` line. */
  wire: string;
}[] = [
  {
    value: "ecdsa_sk",
    label: "ECDSA-SK",
    hint: "OpenSSH 8.4+",
    hardware: true,
    wire: "sk-ecdsa-sha2-nistp256@openssh.com",
  },
  {
    value: "ed25519_sk",
    label: "ED25519-SK",
    hint: "OpenSSH 8.2+",
    hardware: true,
    wire: "sk-ssh-ed25519@openssh.com",
  },
  {
    value: "ed25519",
    label: "ED25519",
    hint: "OpenSSH 6.5+",
    hardware: false,
    wire: "ssh-ed25519",
  },
  {
    value: "ecdsa",
    label: "ECDSA",
    hint: msg("OpenSSH 5.7+"),
    hardware: false,
    wire: "ecdsa-sha2-nistp256",
  },
  { value: "rsa", label: "RSA", hint: msg("Legacy devices"), hardware: false, wire: "ssh-rsa" },
];

export const SSH_ID_DEFAULT_TYPE: SshIdKeyType = "ed25519";

export function sshIdTypeLabel(t: SshIdKeyType): string {
  return SSH_ID_KEY_TYPES.find((k) => k.value === t)?.label ?? t.toUpperCase();
}

/** One published key as the server lists it (snake_case: proto DTO). */
export interface SshIdKey {
  id: Uuid;
  key_type: SshIdKeyType;
  public_key: string;
  device_id: Uuid | null;
  label: string;
  current_device: boolean;
  updated_at: string;
}

export interface SshIdProfile {
  handle: string;
  url: string;
  created_at: string;
  keys: SshIdKey[];
}

export interface DeviceKeyCard {
  keyType: SshIdKeyType;
  fingerprint: string;
  publicKey: string;
  published: boolean;
}

export interface SshIdView {
  signedIn: boolean;
  profile: SshIdProfile | null;
  deviceKeys: DeviceKeyCard[];
  provisionCommand: string | null;
  /** Handles are published at `<baseUrl>/<handle>`; known before one is claimed. */
  baseUrl: string | null;
  /** Prefill for the setup form, from the account's display name or email; `null` once claimed. */
  suggestedHandle: string | null;
}

export interface SshIdFido2Form {
  label: string;
  device: string | null;
  algorithm: SkAlgorithm;
  resident: boolean;
  userPresence: boolean;
  userVerification: boolean;
  pin: string | null;
  user: string | null;
  comment: string;
}

// ───────────────────────────── port forwarding ─────────────────────────────

export type PfKind = "local" | "remote" | "dynamic";
export type PfState = "stopped" | "starting" | "running" | "reconnecting";

export interface PfRuntime {
  state: PfState;
  startedAt: string | null;
  bound: string | null;
  connections: number;
  active: number;
  bytesIn: number;
  bytesOut: number;
  lastError: string | null;
  /** Reconnect attempt number while `state === "reconnecting"`. */
  attempt: number;
  nextRetryAt: string | null;
}

export interface PfRuleCard {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  hostId: Uuid;
  hostLabel: string;
  kind: PfKind;
  boundAddress: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  autoStart: boolean;
  updatedAt: string;
  runtime: PfRuntime;
}

export interface PfRuleForm {
  id: Uuid | null;
  vaultId: Uuid;
  label: string;
  hostId: Uuid;
  kind: PfKind;
  boundAddress: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  autoStart: boolean;
}

export interface ForwardEvent {
  type: "changed";
  id: Uuid;
  runtime: PfRuntime;
}

// ───────────────────────────── snippets ─────────────────────────────

export interface SnippetCard {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  script: string;
  packageId: Uuid | null;
  closeAfterRun: boolean;
  sortOrder: number;
  variables: string[];
  /** Hosts the snippet is configured to run on, in execution order. */
  targetHostIds: Uuid[];
  /** Limit from the team's access rules (`connect` = run only); null = vault access. */
  access: ItemAccess | null;
  updatedAt: string;
  dirty: boolean;
}

export interface SnippetForm {
  id: Uuid | null;
  vaultId: Uuid;
  label: string;
  script: string;
  packageId: Uuid | null;
  closeAfterRun: boolean;
  sortOrder: number;
}

export interface PackageNode {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  parentId: Uuid | null;
  snippetCount: number;
  /** Like `SnippetCard.access`, for the package and what's inside. */
  access: ItemAccess | null;
}

export interface RunResult {
  sessionIds: Uuid[];
  closeAfterRun: boolean;
}

// ───────────────────────────── known hosts ─────────────────────────────

export interface KnownHostCard {
  id: Uuid;
  vaultId: Uuid;
  hostname: string;
  keyType: string;
  fingerprint: string;
  publicKey: string;
  updatedAt: string;
}

export interface ImportReport {
  added: number;
}

/** A server key pinned for one `host:port`; team-vault pins sync to every member. */
export interface HostKeyPin {
  id: Uuid;
  vaultId: Uuid;
  keyType: string;
  fingerprint: string;
  /** `<type> <base64>` */
  publicKey: string;
}

// ───────────────────────────── import (ssh_config / PuTTY / CSV) ─────────────────────────────

export type ImportSource =
  | "ssh_config"
  | "putty"
  | "csv"
  | "mobaxterm"
  | "securecrt"
  | "zoc"
  | "winscp"
  | "royalts"
  | "iterm2"
  | "tabby"
  | "xshell";

export interface ImportedProxy {
  kind: string;
  host: string;
  port: number;
  username: string;
  /** The password itself never reaches the UI. */
  hasPassword: boolean;
}

export interface ImportedHost {
  label: string;
  address: string;
  protocol: string;
  port: number | null;
  username: string;
  hasPassword: boolean;
  groupPath: string[];
  tags: string[];
  keyPath: string | null;
  jumpHosts: string[];
  proxy: ImportedProxy | null;
  agentForwarding: boolean;
  forwardX11: boolean;
  envVariables: [string, string][];
  keepAliveInterval: number | null;
  timeout: number | null;
  notes: string;
  warnings: string[];
}

export interface ImportedKey {
  path: string;
  name: string;
  keyType: string;
  bits: number;
  fingerprint: string;
  encrypted: boolean;
  publicKey: string;
  /** A lone `.pub`: stored as an agent-backed key, no private material. */
  agentBacked: boolean;
}

export interface ImportedKnownHost {
  hostname: string;
  keyType: string;
  fingerprint: string;
  line: string;
}

export interface ImportedPfRule {
  hostLabel: string;
  kind: PfKind;
  boundAddress: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
}

/** Parsed source; nothing is written until `importApply` with a selection. */
export interface ImportPreview {
  id: Uuid;
  source: ImportSource;
  origin: string;
  hosts: ImportedHost[];
  keys: ImportedKey[];
  knownHosts: ImportedKnownHost[];
  pfRules: ImportedPfRule[];
  warnings: string[];
}

/** Indexes into the preview lists. */
export interface ImportSelection {
  hosts: number[];
  keys: number[];
  knownHosts: number[];
  pfRules: number[];
}

// ───────────────────────────── cloud integration ─────────────────────────────

export type CloudProvider = "aws" | "digital_ocean" | "azure";
export type AwsService = "ec2" | "lightsail";
export type CloudAddressType = "public" | "private";

/**
 * Provider credentials for a single discovery call. They travel to Rust once,
 * are used for the API request and dropped; nothing in them is stored or
 * echoed back.
 */
export type CloudConfig =
  | {
      provider: "aws";
      region: string;
      access_key_id: string;
      secret_access_key: string;
      service: AwsService;
      address_type: CloudAddressType;
    }
  | { provider: "digital_ocean"; token: string }
  | { provider: "azure"; tenant_id: string; client_id: string; client_secret: string };

/** What would happen to a discovered machine on import. */
export type CloudAction = "new" | "update" | "no_address";

export interface CloudInstance {
  instanceId: string;
  label: string;
  address: string | null;
  state: string | null;
  region: string | null;
  size: string | null;
  os: string | null;
  osName: string | null;
  action: CloudAction;
  /** Host already linked to this machine (`action === "update"`). */
  hostId: Uuid | null;
}

export interface CloudPreview {
  id: Uuid;
  provider: CloudProvider;
  providerName: string;
  service: AwsService | null;
  addressType: CloudAddressType | null;
  instances: CloudInstance[];
}

export interface CloudSelection {
  /** Indexes into `CloudPreview.instances`. */
  instances: number[];
  groupId: Uuid | null;
  tagIds: Uuid[];
  /** SSH username for newly created hosts. */
  username: string;
  port: number | null;
  /** Delete hosts previously imported from this provider that are gone. */
  removeMissing: boolean;
}

export interface CloudImportReport {
  created: number;
  updated: number;
  unchanged: number;
  removed: number;
  skipped: number;
  warnings: string[];
}

// ───────────────────────────── cloud sync groups ─────────────────────────────

/**
 * What a group remembers about its cloud account. No secrets: those are
 * encrypted into local metadata by `cloud_sync_save` and never come back.
 */
export interface CloudSyncConfig {
  provider: CloudProvider;
  region?: string;
  service?: AwsService;
  addressType?: CloudAddressType;
  /** AWS key id — not secret, shown so the user knows which key is in use. */
  accessKeyId?: string;
  tenantId?: string;
  clientId?: string;
  username: string;
  port: number | null;
  tagIds: Uuid[];
  removeMissing: boolean;
  /** Background refresh period in minutes; `0` = only on “Sync now”. */
  intervalMinutes: number;
  enabled: boolean;
}

/** Provider secret for `cloud_sync_save`; `null` keeps the stored one. */
export interface CloudSyncSecret {
  secretAccessKey?: string;
  token?: string;
  clientSecret?: string;
}

export interface CloudSyncStatus {
  lastRun?: string;
  lastSuccess?: string;
  errorKind?: string;
  error?: string;
  report?: CloudImportReport;
  instances: number;
}

export interface CloudSyncGroup {
  groupId: Uuid;
  vaultId: Uuid;
  label: string;
  config: CloudSyncConfig;
  status: CloudSyncStatus;
  /** A secret is stored on this device; synced groups elsewhere show as plain groups. */
  hasSecret: boolean;
  running: boolean;
  nextRun?: string;
}

export const CLOUD_SYNC_MIN_INTERVAL = 5;
export const CLOUD_SYNC_MAX_INTERVAL = 7 * 24 * 60;

// ───────────────────────────── local discovery (mDNS) ─────────────────────────────

export type LocalService = "ssh" | "sftp";

/** An SSH server advertised on the LAN. A candidate only — nothing is stored. */
export interface LocalDevice {
  name: string;
  hostname: string;
  /** IPv4 first, link-local last. */
  addresses: string[];
  port: number;
  services: LocalService[];
  txt?: Record<string, string>;
}

export type TailnetProvider = "tailscale" | "netbird" | "zerotier";

/** A machine the local Tailscale / NetBird / ZeroTier client knows. A candidate only. */
export interface TailnetDevice {
  provider: TailnetProvider;
  name: string;
  /** MagicDNS / NetBird FQDN, without trailing dot. */
  dnsName: string | null;
  /** Overlay addresses, IPv4 first. */
  addresses: string[];
  os: string | null;
  online: boolean;
  tags: string[];
  /** This machine itself. */
  thisDevice: boolean;
}

export interface TailnetProviderStatus {
  id: TailnetProvider;
  installed: boolean;
  /** CLI found but it failed (daemon down, logged out…). */
  error: string | null;
}

export interface TailnetScan {
  providers: TailnetProviderStatus[];
  devices: TailnetDevice[];
}

/** One host of a quiet snippet run (no terminal; `exec` channel). */
export interface QuietHostResult {
  hostId: Uuid;
  label: string;
  /** `user@host:port` the command ran on; empty when connecting failed. */
  target: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  /** Connection or transport error — the command never ran. */
  error: string | null;
  ms: number;
}

export interface QuietRun {
  runId: Uuid;
  command: string;
  results: QuietHostResult[];
}

export interface QuietProgress {
  runId: Uuid;
  result: QuietHostResult;
}

// ───────────────────────────── export / backup ─────────────────────────────

/** A bridge in `gateway` mode the account can tunnel through (`GET /gateways`). */
export interface GatewayInfo {
  id: Uuid;
  name: string;
  online: boolean;
  seen_at?: string | null;
  vault_ids: Uuid[];
}

export interface AccessReviewItem {
  id: Uuid;
  kind: string;
  user_id: Uuid;
  email?: string | null;
  display_name?: string | null;
  vault_id?: Uuid | null;
  vault_name?: string | null;
  role: string;
  last_seen_at?: string | null;
  decision?: "keep" | "remove" | null;
  decided_by?: Uuid | null;
  decided_at?: string | null;
  note?: string | null;
}

export interface AccessReview {
  id: Uuid;
  team_id: Uuid;
  status: string;
  opened_by?: Uuid | null;
  opened_at: string;
  due_at: string;
  closed_by?: Uuid | null;
  closed_at?: string | null;
  items: number;
  decided: number;
  kept: number;
  removed: number;
}

export interface AccessReviewList {
  reviews: AccessReview[];
}

export interface AccessReviewDetail {
  review: AccessReview;
  items: AccessReviewItem[];
}

export interface BreakGlass {
  user_id: Uuid;
  email?: string | null;
  duration_hours: number;
  created_by?: Uuid | null;
  created_at: string;
  status: string;
  used_at?: string | null;
  expires_at?: string | null;
  attempts: number;
  /** Only in the response to configuring: the one-time secret. */
  secret?: string | null;
}

export interface AuditVerification {
  ok: boolean;
  events: number;
  first_id?: number | null;
  last_id?: number | null;
  head_hash?: string | null;
  broken_at?: number | null;
  reason?: string | null;
  checkpoint_ok?: boolean | null;
}

export interface CsvExportReport {
  hosts: number;
  /** True when the file contains plaintext passwords. */
  passwordsIncluded: boolean;
  path: string;
}

export interface BackupVaultSummary {
  id: Uuid;
  kind: LocalVaultKind;
  name: string;
  entities: number;
  /** Count per entity kind, only kinds that are present. */
  counts: Record<string, number>;
}

export interface BackupSummary {
  /** Token for `backupRestore`; nil UUID when describing a fresh export. */
  previewId: Uuid;
  createdAt: string;
  appVersion: string;
  vaults: BackupVaultSummary[];
  path: string | null;
}

export interface RestoreReport {
  added: number;
  replaced: number;
  /** Entities whose id already lives in another vault; left untouched. */
  skipped: number;
  warnings: string[];
}

export interface ImportApplyReport {
  hosts: number;
  groups: number;
  tags: number;
  keys: number;
  knownHosts: number;
  pfRules: number;
  hostChains: number;
  proxies: number;
  /** Hosts already in the vault whose empty fields were filled in. */
  updatedHosts: number;
  skippedHosts: number;
  skippedKeys: number;
  warnings: string[];
}

// ───────────────────────────── session logs ─────────────────────────────

export interface LogCard {
  id: Uuid;
  vaultId: Uuid;
  hostId: Uuid | null;
  label: string;
  target: string;
  protocol: string;
  startedAt: string;
  endedAt: string | null;
  durationSecs: number | null;
  cols: number;
  rows: number;
  sizeBytes: number;
  cached: boolean;
  uploaded: boolean;
  completed: boolean;
  createdAt: string;
  bookmarks: number;
  /** Recorded by this account / device. */
  mine: boolean;
  /** Lives in a team vault (teammates see it too). */
  team: boolean;
  author: LogAuthor | null;
  pinned: boolean;
  note: string;
  noteBy: Uuid | null;
  canAnnotate: boolean;
  canDelete: boolean;
}

export interface LogAuthor {
  userId: Uuid;
  email: string;
  displayName: string | null;
  /** Picture tag for `userAvatar`. */
  avatar: string | null;
}

export interface BookmarkCard {
  id: Uuid;
  logId: Uuid;
  offset: number;
  note: string;
  updatedAt: string;
}

export interface LogBody {
  id: Uuid;
  text: string;
  bytes: number;
}

// ───────────────────────────── account / sync ─────────────────────────────

export interface AccountCard {
  serverUrl: string;
  userId: Uuid;
  email: string;
  displayName: string | null;
  /** Content tag of the profile picture; `null` when none. */
  avatar: string | null;
  isAdmin: boolean;
  deviceId: Uuid;
  signedInAt: string;
}

export type MfaMethod = "totp" | "webauthn" | "email" | "backup_code";

export type MfaCredential =
  | { method: "totp"; code: string }
  | { method: "backup_code"; code: string }
  | { method: "webauthn"; credential: unknown }
  | { method: "email"; code: string };

export type LoginOutcome =
  | { step: "done"; account: AccountCard }
  | { step: "mfaRequired"; methods: MfaMethod[] }
  | { step: "deviceApprovalRequired"; emailHint: string };

/** Step-up (`account_reauth_*`): the session is confirmed until `expiresAt`. */
export type ReauthOutcome =
  | { step: "done"; expiresAt: string }
  | { step: "mfaRequired"; methods: MfaMethod[] }
  | { step: "emailCodeRequired"; emailHint: string };

export interface Registered {
  account: AccountCard;
  /** Shown once; Rust never stores it. */
  recoveryPhrase: string;
}

export type SyncState = "idle" | "syncing" | "offline" | "error";

export interface SyncStatus {
  state: SyncState;
  realtime: boolean;
  lastSyncAt: string | null;
  lastError: string | null;
  pushed: number;
  pulled: number;
  conflicts: number;
}

export interface AccountStatus {
  account: AccountCard | null;
  pending: LoginOutcome | null;
  sync: SyncStatus;
  vaults: LocalVault[];
  /** Personal-vault credentials that exist only on this device (0 while credential sync is on). */
  localCredentials: number;
}

export type SyncNotice =
  | { kind: "status"; status: SyncStatus }
  | { kind: "entitiesChanged"; vaultId: Uuid }
  | { kind: "vaultsChanged" }
  | { kind: "historyChanged" }
  | { kind: "logsChanged" }
  | { kind: "accountChanged" }
  | { kind: "presenceChanged"; teamId: Uuid }
  | { kind: "signedOut" };

export interface LoginForm {
  serverUrl: string;
  email: string;
  password: string;
  /** Bind the identity verified by the SSO round trip started with `accountSsoStart`. */
  sso?: boolean;
  /** Turnstile token from the server's `/captcha` page after a `turnstile_required` error. */
  captcha?: string | null;
}

export interface RegisterForm {
  serverUrl: string;
  email: string;
  password: string;
  displayName: string | null;
  inviteToken: string | null;
  /** Bind the identity verified by the SSO round trip started with `accountSsoStart`. */
  sso?: boolean;
  /** Turnstile token from the server's `/captcha` page after a `turnstile_required` error. */
  captcha?: string | null;
}

export interface SsoStartForm {
  serverUrl: string;
  provider: string;
}

/** Where a browser-based SSO sign-in stands; the verified session itself stays in Rust. */
export type SsoOutcome =
  | { step: "pending" }
  | { step: "loginRequired"; email: string }
  | { step: "registrationRequired"; email: string; displayName: string | null }
  | { step: "failed"; message: string };

export type Platform = "windows" | "linux" | "macos" | "android" | "ios" | "web" | "cli";

export interface Device {
  id: Uuid;
  name: string;
  platform: Platform;
  app_version: string;
  created_at: string;
  last_seen_at: string;
  last_ip?: string | null;
  current: boolean;
  posture?: Posture | null;
  posture_at?: string | null;
}

/** A security key for account sign-in (`GET /account/mfa`). */
export interface WebauthnCredentialInfo {
  id: Uuid;
  name: string;
  created_at: string;
  last_used_at?: string | null;
  /** A passkey synced through a cloud account (backup eligible), not a hardware key. */
  synced?: boolean;
}

/** Second factors of the signed-in account. */
/** The account's CNSA 2.0 (suite 2) identity on this device. */
export interface Suite2Status {
  /** Fingerprint v2, ten groups of four hex digits. */
  shortFingerprint: string;
  /** The recovery key predates the suite 2 keys: suggest a new one. */
  recoveryNudge: boolean;
}

/** A suite 1 vault of ours that can move to CNSA 2.0 keys. */
export interface VaultUpgrade {
  vaultId: Uuid;
  name: string;
  /** The personal vault (else a team vault we manage). */
  personal: boolean;
  /** Members still without CNSA 2.0 keys; the upgrade waits for them. */
  waitingFor: string[];
}

export interface MfaStatus {
  totp_enabled: boolean;
  webauthn_credentials: WebauthnCredentialInfo[];
  backup_codes_remaining: number;
  /** Sign-in takes a hardware security key only. */
  security_keys_only?: boolean;
  /** A recovery-phrase reset is waiting and works from this time on. */
  recovery_ready_at?: string | null;
}

export interface SsoProvider {
  id: string;
  name: string;
  kind: "oidc" | "saml";
}

export interface ServerInfo {
  /** Teams may configure their own IdP. */
  team_idp?: boolean;
  /** Corporate mode: password sign-in and sign-up are refused. */
  sso_only?: boolean;
  region?: string | null;
  home_team?: { id: Uuid; name: string } | null;
  name: string;
  version: string;
  registration_open: boolean;
  /** SSO-verified users may create an account even while registration is closed. */
  sso_registration: boolean;
  sso_providers: SsoProvider[];
  features: {
    personal_vaults?: boolean;
    session_logs: boolean;
    email: boolean;
    webauthn: boolean;
    teams: boolean;
  };
  max_entity_bytes: number;
  max_log_bytes: number;
  sshid_url: string;
}

export interface ConnectionHistory {
  host_id: Uuid | null;
  label: string;
  target: string;
  protocol: string;
  duration_secs: number | null;
  error: string | null;
  /** Milliseconds until the session opened or the attempt failed (newer records only). */
  connect_ms?: number | null;
  /** `direct`, `lan`, `vpn`, `jump`, `gateway`, `proxy` or (web) `relay`. */
  path?: string | null;
  /** The VPN network, the jump hosts in order, or the relay, for `path`. */
  via?: string[];
  /** Why an attempt failed before the session opened (`dns`, `timeout`, `auth`, …). */
  failure?: string | null;
  /** Name of the key or identity used; never key material. */
  identity?: string | null;
}

/**
 * A past connection with the vault its saved host lives in today. `vault_id`
 * is `null` for quick connects, local shells and deleted hosts, which belong
 * to the local vault only.
 */
export interface VaultConnection extends HistoryItem<ConnectionHistory> {
  vault_id: Uuid | null;
}

/** A command line typed in a terminal (encrypted at rest; never the output). */
export interface CommandHistory {
  host_id: Uuid | null;
  command: string;
}

export interface HistoryItem<T> {
  id: Uuid;
  created_at: string;
  data: T;
}

export interface DirEntry {
  name: string;
  dir: boolean;
}

export type SessionState = "connecting" | "connected";

export interface SessionInfo {
  id: Uuid;
  protocol: "ssh" | "mosh" | "telnet" | "serial" | "local" | "multiplayer";
  title: string;
  target: string;
  hostId: Uuid | null;
  startedAt: string;
  state: SessionState;
  /** Negotiated SSH algorithms (null for telnet/local or before key exchange). */
  algorithms: SshAlgorithms | null;
  /** Jump hosts the connection went through, outermost first (`user@host:port`). */
  via: string[];
  /** Colour scheme configured on the host (or inherited); null follows the app setting. */
  colorScheme: string | null;
  /** Base name of the user's shell (`bash`, `zsh`, …) once known. */
  shell: string | null;
  /** The host's shell integration override; null follows the app setting. */
  shellIntegration: boolean | null;
  /** Logged in with the host's admin credential (red accent, Admin chip). */
  admin?: boolean;
}

export interface SshAlgorithms {
  kex: string;
  hostKey: string;
  cipher: string;
  mac: string;
}

/** Hybrid / post-quantum key exchanges announce themselves in the name. */
export function isPostQuantumKex(a: SshAlgorithms | null): boolean {
  return !!a && (a.kex.includes("mlkem") || a.kex.includes("sntrup"));
}

/** Stage of an SSH connection attempt (see `ConnectPhase` in labterm-core). */
export type ConnectPhase =
  | { kind: "resolving" }
  | { kind: "connecting"; via: string }
  | { kind: "handshake" }
  | { kind: "host_key" }
  | { kind: "auth"; method: string }
  | { kind: "security_key_touch"; key: string }
  | { kind: "authenticated" }
  | { kind: "mosh_server" };

export type SessionEvent =
  | { type: "connecting"; id: Uuid; info: SessionInfo }
  | { type: "connected"; id: Uuid; info: SessionInfo }
  | { type: "progress"; id: Uuid; hop: string | null; phase: ConnectPhase }
  | { type: "notice"; id: Uuid; message: string }
  | { type: "exit"; id: Uuid; code: number | null; signal: string | null }
  /** `kind` is set when a connect failed (see `NEEDS_USER`); absent for a drop. */
  | { type: "error"; id: Uuid; message: string; kind?: string | null }
  | { type: "shell"; id: Uuid; shell: string }
  | { type: "closed"; id: Uuid }
  /** The remote started `sz` (receive) or `rz` (send); pick a folder / files. */
  | { type: "zmodem"; id: Uuid; kind: ZmodemKind }
  | {
      type: "zmodem_progress";
      id: Uuid;
      kind: ZmodemKind;
      name: string;
      done: number;
      total: number | null;
      files: number;
    }
  | { type: "zmodem_done"; id: Uuid; ok: boolean; files: number; error: string | null };

export type ZmodemKind = "receive" | "send";

export type OpenTarget =
  | {
      kind: "host";
      host_id: Uuid;
      /** Vault the host is expected to live in; the open fails if it lives elsewhere. */
      vault_id?: Uuid | null;
      /** Which section to open; defaults to SSH (or Mosh when enabled) when the host has one. */
      protocol?: ConnectProtocol | null;
      /** Log in with the host's admin credential ("Connect as admin"). */
      admin?: boolean;
    }
  | {
      kind: "serial";
      path: string;
      line: SerialLine;
      /** The saved host whose console this is (titles the tab, links history). */
      host_id?: Uuid | null;
    }
  | {
      kind: "quick";
      address: string;
      username?: string | null;
      port?: number | null;
      /** `ssh` (default) or `telnet`. */
      protocol?: "ssh" | "telnet" | null;
    }
  /** A shell on this machine from a local shell profile; none = the default profile. */
  | { kind: "local"; profile?: string | null }
  /** Someone else's terminal, from a `labterm://join/…` multiplayer link. */
  | { kind: "live"; link: string }
  /** A web link item (`item_id`), or a host's own link, in a browser tab. */
  | {
      kind: "web";
      /** The web link item (vault kind `web_link`). */
      item_id?: Uuid | null;
      /** Before links were items: the host, and its link's scheme and port. */
      host_id?: Uuid | null;
      vault_id?: Uuid | null;
      scheme?: string;
      port?: number;
      /** Shown until the page reports its title. */
      label?: string | null;
    }
  /** A host's remote desktop (its RDP section); no terminal session. */
  | {
      kind: "rdp";
      host_id: Uuid;
      vault_id?: Uuid | null;
      label?: string | null;
    }
  /** A Kubernetes cluster's dashboard (see `ClusterCard`); read-only, no terminal session. */
  | {
      kind: "cluster";
      cluster_id: Uuid;
      vault_id?: Uuid | null;
      label?: string | null;
    }
  /** A host's Docker dashboard (its Docker section); read-only, no terminal session. */
  | {
      kind: "docker";
      host_id: Uuid;
      vault_id?: Uuid | null;
      label?: string | null;
    };

// ───────────────────────────── multiplayer ─────────────────────────────

export interface LiveParticipant {
  userId: Uuid;
  email: string;
  displayName: string | null;
  avatar: string | null;
  isHost: boolean;
  /** Keystrokes of this person reach the shared terminal. */
  canWrite: boolean;
  isMe: boolean;
}

/** A shared (host) or watched (viewer) terminal tab. */
export interface ShareInfo {
  /** Local session (pane) id. */
  id: Uuid;
  liveId: Uuid;
  role: "host" | "viewer";
  /** Host only: the link to hand out. */
  link: string | null;
  participants: LiveParticipant[];
  /** Viewer: whether our keystrokes reach the host terminal. */
  canWrite: boolean;
}

export type LiveEvent =
  | { type: "participants"; id: Uuid; participants: LiveParticipant[] }
  | { type: "typing"; id: Uuid; user_id: Uuid }
  | { type: "control"; id: Uuid; canWrite: boolean }
  | { type: "resize"; id: Uuid; cols: number; rows: number }
  | { type: "title"; id: Uuid; title: string }
  | { type: "ended"; id: Uuid; reason: "stopped" | "disconnected" | "error"; message: string };

/** Split tree of a saved tab; leaves are connection targets. */
export type LayoutTemplate =
  | {
      kind: "leaf";
      target: OpenTarget;
      /** Working directory the shell reported (OSC 7) when the layout was saved. */
      cwd?: string | null;
      /** Command running (between the OSC 133 `C` and `D` marks) when saved. */
      command?: string | null;
    }
  | {
      kind: "split";
      direction: "row" | "column";
      ratio: number;
      first: LayoutTemplate;
      second: LayoutTemplate;
    };

export type TabViewMode = "split" | "list";

export interface WorkspaceTemplate {
  id: Uuid;
  name: string;
  viewMode: TabViewMode;
  layout: LayoutTemplate;
  createdAt: string;
  updatedAt: string;
}

export interface SnapshotTab {
  /** Workspace name; `null` for a plain session tab. */
  name: string | null;
  viewMode: TabViewMode;
  templateId: Uuid | null;
  layout: LayoutTemplate;
}

export interface SessionSnapshot {
  savedAt: string;
  tabs: SnapshotTab[];
}

export interface WorkspacesState {
  templates: WorkspaceTemplate[];
  lastSession: SessionSnapshot | null;
}

export interface HostKeyInfo {
  host: string;
  key_type: string;
  fingerprint: string;
  public_key: string;
}

export type HostKeyVerdict =
  | { status: "known" }
  | { status: "unknown"; key: HostKeyInfo }
  | { status: "changed"; old: HostKeyInfo; new: HostKeyInfo };

export interface Question {
  prompt: string;
  echo: boolean;
}

export type PromptRequest =
  | { kind: "host_key"; verdict: HostKeyVerdict }
  | { kind: "certificate"; host: string; fingerprint: string }
  | { kind: "username"; host: string; retry: boolean }
  | { kind: "password"; username: string; retry: boolean }
  | { kind: "passphrase"; key_label: string }
  | { kind: "pin"; key_label: string; retry: boolean; retries: number | null }
  | { kind: "interactive"; name: string; instructions: string; questions: Question[] }
  | { kind: "agent_sign"; key_label: string; fingerprint: string; process: string | null }
  /** Labterm Web: the browser needs a click before it asks for the security key. */
  | { kind: "security_key"; key_label: string };

export type PromptEvent = {
  id: Uuid;
  session_id: Uuid;
  target: string;
  /** Label of the window that shows the session (desktop); absent means the main window. */
  window?: string;
} & PromptRequest;

export interface PromptClosedEvent {
  id: Uuid;
  session_id: Uuid;
}

export type PromptAnswer =
  | { kind: "host_key"; decision: "reject" | "accept_once" | "accept_and_save" }
  | { kind: "secret"; value: string; remember: boolean }
  /** Answer to a password prompt: sign in with this keychain identity instead. */
  | { kind: "identity"; id: Uuid; remember: boolean }
  | { kind: "interactive"; answers: string[] }
  | { kind: "confirm" }
  | { kind: "cancel" };

// ───────────────────────────── SFTP ─────────────────────────────

export type EntryKind = "dir" | "file" | "symlink" | "other";

/** A file on either side (Rust fills the same shape for local and remote). */
export interface FsEntry {
  name: string;
  path: string;
  kind: EntryKind;
  size: number | null;
  mode: number | null;
  uid: number | null;
  gid: number | null;
  user: string | null;
  group: string | null;
  mtime: number | null;
  atime: number | null;
  link_target: string | null;
  /** What a symlink points at; `null` for non-links and dangling links. */
  target_kind: EntryKind | null;
}

export interface Listing {
  path: string;
  parent: string | null;
  entries: FsEntry[];
}

export type SftpTarget =
  | { kind: "host"; host_id: Uuid; vault_id?: Uuid | null; sudo_password?: string | null }
  | { kind: "session"; session_id: Uuid }
  | { kind: "webdav"; host_id: Uuid; vault_id?: Uuid | null }
  | { kind: "s3"; host_id: Uuid; vault_id?: Uuid | null }
  /** Read-only view of the host's offline copies; no connection is made. */
  | { kind: "offline"; host_id: Uuid };

/** Per-host offline-copy settings (device-local). */
export interface FileCacheSettings {
  /** False when the team policy forbids offline copies for this host. */
  allowed: boolean;
  enabled: boolean;
  maxFileMib: number;
  maxTotalMib: number;
  includePaths: string[];
  excludePaths: string[];
}

export interface FileCacheHost {
  hostId: Uuid;
  label: string;
  files: number;
  bytes: number;
}

export interface FileCacheOverview {
  files: number;
  bytes: number;
  hosts: FileCacheHost[];
}

export type RemoteProtocol = "sftp" | "webdav" | "s3";

/** What the remote side supports; the panel hides controls it cannot honour. */
export interface RemoteCapabilities {
  permissions: boolean;
  symlinks: boolean;
  ownership: boolean;
  serverCopy: boolean;
  resumeUpload: boolean;
}

export const SFTP_CAPABILITIES: RemoteCapabilities = {
  permissions: true,
  symlinks: true,
  ownership: true,
  serverCopy: false,
  resumeUpload: true,
};

export interface SftpInfo {
  id: Uuid;
  title: string;
  target: string;
  hostId: Uuid | null;
  protocol: RemoteProtocol;
  capabilities: RemoteCapabilities;
  home: string;
  startedAt: string;
}

export type SftpEvent = { type: "opened"; id: Uuid; info: SftpInfo } | { type: "closed"; id: Uuid };

export type Direction = "upload" | "download" | "relay";

/** What to do with files that already exist at the destination. */
export type Conflict = "replace" | "skip" | "rename" | "resume";

export interface TransferInfo {
  id: Uuid;
  sftpId: Uuid;
  /** Destination connection of a relay; `null` for uploads and downloads. */
  toSftpId: Uuid | null;
  direction: Direction;
  local: string;
  remote: string;
  conflict: Conflict;
  startedAt: string;
}

export type TransferEvent =
  | { type: "started"; id: Uuid; info: TransferInfo }
  | { type: "queued"; id: Uuid }
  | { type: "running"; id: Uuid }
  | { type: "paused"; id: Uuid }
  | {
      type: "progress";
      id: Uuid;
      done: number;
      total: number | null;
      files_done: number;
      files_total: number;
      files_skipped: number;
      current: string;
    }
  | { type: "finished"; id: Uuid; bytes: number; files_skipped: number }
  | { type: "failed"; id: Uuid; message: string }
  | { type: "cancelled"; id: Uuid };

/** A local folder watched; every save under it is uploaded to `remote` on `sftpId`. */
export interface SyncInfo {
  id: Uuid;
  sftpId: Uuid;
  local: string;
  remote: string;
  ignore: string[];
  deleteRemote: boolean;
  /** Also download files that change on the server. */
  twoWay: boolean;
  startedAt: string;
}

export interface SyncStats {
  uploaded: number;
  downloaded: number;
  bytes: number;
  removed: number;
  failed: number;
  pending: number;
  lastPath: string | null;
  lastAt: string | null;
  lastError: string | null;
}

/** One side of a file comparison; `sftpId: null` is this machine. */
export interface DiffSide {
  sftpId: Uuid | null;
  path: string;
}

export interface DiffLine {
  kind: "equal" | "insert" | "delete" | "skip";
  old: number | null;
  new: number | null;
  /** For `skip`: the number of unchanged lines left out. */
  text: string;
}

export interface DiffResult {
  same: boolean;
  binary: boolean;
  truncated: boolean;
  leftSize: number;
  rightSize: number;
  lines: DiffLine[];
}

export interface SyncCard {
  info: SyncInfo;
  stats: SyncStats;
}

export type SyncEvent =
  | { type: "started"; info: SyncInfo }
  | { type: "progress"; id: Uuid; stats: SyncStats }
  | { type: "stopped"; id: Uuid; reason: string | null };

/** A remote file opened locally; saves are uploaded back while it is open. */
export interface EditInfo {
  id: Uuid;
  sftpId: Uuid;
  remote: string;
  local: string;
  name: string;
  app: string | null;
  size: number | null;
  startedAt: string;
}

export type EditEvent =
  | { type: "opened"; id: Uuid; info: EditInfo }
  | { type: "uploading"; id: Uuid }
  | { type: "uploaded"; id: Uuid; bytes: number; at: string }
  | { type: "failed"; id: Uuid; message: string }
  | { type: "closed"; id: Uuid };

// ── team roles, policies, webhooks (0.9.0) ──

export interface RoleRef {
  id: string;
  slug: string;
  name: string;
}

export interface PermissionInfo {
  key: string;
  group: string;
  title: string;
  description: string;
  dangerous: boolean;
  /** `server` or `client` (honoured by clients, not a security boundary). */
  enforced_by: "server" | "client";
}

export interface TeamRoleDef {
  id: string;
  slug: string;
  name: string;
  description: string;
  permissions: string[];
  builtin: boolean;
  position: number;
  member_count: number;
  created_at: string;
  updated_at: string;
}

export interface TeamRoleList {
  roles: TeamRoleDef[];
  default_role_id: string | null;
}

export interface RoleMapping {
  group_name: string;
  role_id: string;
  priority: number;
}

export type MfaPolicy = "off" | "any" | "passkey";

export type LocalKeysPolicy = "allow" | "deny";

export type UpdateTeamPolicies = Partial<Omit<TeamPolicies, "updated_at">>;

export interface EffectivePolicies {
  mfa: MfaPolicy;
  mfa_team_id: string | null;
  mfa_satisfied: boolean;
  session_ttl_hours: number | null;
  local_keys_denied_by: string[];
  device_approval_by: string[];
  sso_provider: string | null; /** Teams whose policy forces session recording. */
  recording_required_by?: Uuid[];
}

export interface TeamPoliciesResponse {
  policies: TeamPolicies;
  effective_for_me: EffectivePolicies;
}

export type WebhookKind = "generic" | "splunk_hec" | "elastic" | "datadog" | "syslog_tls";

export interface Webhook {
  id: string;
  url: string;
  kind: WebhookKind;
  actions: string[] | null;
  enabled: boolean;
  created_at: string;
  last_status: number | null;
  last_error: string | null;
  last_delivered_at: string | null;
  failures: number;
}

export interface WebhookDelivery {
  id: number;
  event_id: number;
  action: string;
  attempt: number;
  status: "pending" | "sending" | "ok" | "dead";
  response_status: number | null;
  response_body: string | null;
  next_at: string;
  delivered_at: string | null;
}

// ── 0.9.1 enterprise ──

export interface SsoDiscoverResponse {
  provider?: SsoProvider | null;
  team_name?: string | null;
  required: boolean;
}

export type TeamIdpKind = "oidc" | "saml";

export interface TeamIdp {
  kind: TeamIdpKind;
  name: string;
  issuer?: string | null;
  client_id?: string | null;
  has_client_secret: boolean;
  scopes?: string | null;
  saml_metadata?: string | null;
  saml_idp_entity_id?: string | null;
  domains: string[];
  enabled: boolean;
  jit_join: boolean;
  provider_id: string;
  callback_url: string;
  updated_at: string;
}

export interface UpdateTeamIdp {
  kind?: TeamIdpKind;
  name?: string;
  issuer?: string;
  client_id?: string;
  client_secret?: string;
  scopes?: string;
  saml_metadata?: string;
  saml_idp_entity_id?: string;
  domains?: string[];
  enabled?: boolean;
  jit_join?: boolean;
}

export interface TeamIdpResponse {
  idp: TeamIdp | null;
  available: boolean;
}

export type AclMode = "none" | "connect" | "read" | "edit";
export type AclPrincipalKind = "role" | "member" | "group";
export type AclEntityKind =
  "host" | "group" | "ssh_key" | "identity" | "snippet" | "snippet_package";

export interface EntityAclRule {
  id: Uuid;
  vault_id: Uuid;
  entity_id: Uuid;
  entity_kind: AclEntityKind;
  principal_kind: AclPrincipalKind;
  role_id?: Uuid | null;
  user_id?: Uuid | null;
  group_name?: string | null;
  principal_name: string;
  mode: AclMode;
  updated_at: string;
}

export interface UpsertEntityAcl {
  entity_id: Uuid;
  entity_kind: AclEntityKind;
  principal_kind: AclPrincipalKind;
  role_id?: Uuid;
  user_id?: Uuid;
  group_name?: string;
  mode: AclMode;
}

/** A restricted group (a part of a team vault with its own key). */
export interface RestrictedGroup {
  id: Uuid;
  /** Decrypted name; null while locked or offline. */
  name: string | null;
  key_version: number;
  /** Someone's access ended since the last key rotation. */
  rotation_owed: boolean;
  /** This device holds the current key. */
  unlocked: boolean;
  /** You manage it. */
  manager: boolean;
  members: number;
  /** Who took it over last after its managers left (name or email). */
  taken_over_by: string | null;
  /** You hold its key and every manager is gone: you can take it over. */
  can_take_over: boolean;
}

/** What someone in a restricted group may do. */
export type RestrictedMode = "read" | "edit";

/** Someone who is, or could be, in a restricted group. */
export interface RestrictedGroupMember {
  user_id: Uuid;
  /** While they're in the vault. */
  email: string | null;
  display_name: string | null;
  /** Short fingerprint to compare with them; null until their app published a key. */
  fingerprint: string | null;
  /** Their mode while they're in the group. */
  mode: RestrictedMode | null;
  manager: boolean;
  /** They left the vault but the group still lists them: remove them, then rotate. */
  left_vault: boolean;
  /** Their key changed since they were added: compare again or remove them. */
  key_changed: boolean;
}

export interface MyAclRule {
  vault_id: Uuid;
  entity_id: Uuid;
  entity_kind: AclEntityKind;
  mode: AclMode;
}

export type TeamDeviceStatus = "pending" | "approved" | "rejected";

export interface TeamDevice {
  device_id: Uuid;
  user_id: Uuid;
  user_email: string;
  name: string;
  platform: string;
  app_version?: string | null;
  last_seen_at: string;
  last_ip?: string | null;
  status: TeamDeviceStatus;
  decided_by?: Uuid | null;
  decided_at?: string | null;
  requested_at: string;
}

export interface TeamDeviceList {
  admin_approval: boolean;
  devices: TeamDevice[];
}

// ───────────────────────────── team SSH CA ─────────────────────────────

export interface TeamCa {
  team_id: Uuid;
  key_type: string;
  public_key: string;
  fingerprint: string;
  principals: string[];
  ttl_hours: number;
  extensions: string[];
  enabled: boolean;
  retired_public_key?: string | null;
  retired_until?: string | null;
  trusted_keys_url: string;
  active_certificates: number;
  created_at: string;
  rotated_at?: string | null;
  updated_at: string;
}

export interface UpdateTeamCaRequest {
  principals?: string[] | null;
  ttl_hours?: number | null;
  extensions?: string[] | null;
  enabled?: boolean | null;
}

export interface IssuedCertificate {
  id: Uuid;
  team_id: Uuid;
  user_id: Uuid;
  user_email: string;
  device_id?: Uuid | null;
  device_name?: string | null;
  serial: number;
  key_type: SshIdKeyType;
  key_fingerprint: string;
  key_id: string;
  principals: string[];
  valid_after: string;
  valid_before: string;
  revoked_at?: string | null;
  active: boolean;
  current_device: boolean;
  created_at: string;
}

export interface IssuedCertificateList {
  certificates: IssuedCertificate[];
}

/** This device's cached certificate for a team (labterm_core::ca::CachedCert). */
export interface LocalTeamCertificate {
  team_id: Uuid;
  certificate?: string | null;
  ca_public_key?: string | null;
  principals?: string[] | null;
  valid_after?: string | null;
  valid_before?: string | null;
  checked_at: string;
  refusal?: "no_ca" | "disabled" | "forbidden" | "error" | null;
}

export const CA_EXTENSIONS = [
  "permit-pty",
  "permit-port-forwarding",
  "permit-agent-forwarding",
  "permit-X11-forwarding",
  "permit-user-rc",
] as const;

export interface RotationDue {
  entity_id: Uuid;
  vault_id: Uuid;
  kind: string;
  secret_rotated_at?: string | null;
  age_days: number;
  job_id?: Uuid | null;
}

export type RotationJobStatus = "pending" | "running" | "done" | "failed" | "cancelled";

export interface RotationJob {
  id: Uuid;
  team_id: Uuid;
  vault_id: Uuid;
  entity_id: Uuid;
  entity_kind: string;
  status: RotationJobStatus;
  note: string;
  error?: string | null;
  requested_by: Uuid;
  requested_by_email: string;
  claimed_by?: Uuid | null;
  created_at: string;
  updated_at: string;
  finished_at?: string | null;
}

export interface RotationOverview {
  key_max_age_days: number;
  password_max_age_days: number;
  due: RotationDue[];
  jobs: RotationJob[];
}

export type AccessRole = "viewer" | "editor";
export type AccessRequestStatus =
  "pending" | "approved" | "denied" | "revoked" | "expired" | "cancelled";

export interface AccessRequest {
  id: Uuid;
  team_id: Uuid;
  vault_id: Uuid;
  vault_name: string;
  user_id: Uuid;
  user_email: string;
  role: AccessRole;
  hours: number;
  reason: string;
  status: AccessRequestStatus;
  decided_by?: Uuid | null;
  decided_at?: string | null;
  decision_note?: string | null;
  expires_at?: string | null;
  created_at: string;
}

export interface AccessRequestList {
  can_approve: boolean;
  requests: AccessRequest[];
}

export interface TeamDataStatus {
  region?: string | null;
  server_region?: string | null;
  created_at: string;
  deletion_scheduled_at?: string | null;
  deletion_requested_by?: Uuid | null;
  deletion_grace_days: number;
}

/** One server-side session recording row as stored (meta is ciphertext). */
export interface TeamSessionLog {
  id: Uuid;
  vault_id: Uuid;
  user_id: Uuid;
  author?: LogAuthor | null;
  meta: string;
  key_version: number;
  size_bytes: number;
  completed: boolean;
  created_at: string;
  seq: number;
  deleted: boolean;
  pinned: boolean;
  note: string;
  note_by?: Uuid | null;
}

export interface TeamLogList {
  logs: TeamSessionLog[];
  since: number;
  has_more: boolean;
}

export interface RotationRunResult {
  jobId: Uuid;
  status: "done" | "failed";
  hostsUpdated: string[];
  hostsFailed: [string, string][];
}

// ───────────────────────────── SSH agent (ours) ─────────────────────────────

export interface AgentServedKey {
  label: string;
  keyType: string;
  fingerprint: string;
}

export interface AgentSkippedKey {
  label: string;
  reason: string;
}

/** `agent_server_status`: Labterm's own agent serving vault keys. */
export interface AgentServerStatus {
  running: boolean;
  /** Socket path (Unix) or pipe name (Windows). */
  endpoint: string | null;
  /** Shell line pointing SSH_AUTH_SOCK at the agent. */
  exportHint: string | null;
  keys: AgentServedKey[];
  skipped: AgentSkippedKey[];
}

// ---- team automations ----------------------------------------------------

export const AUTOMATION_ALERT_ON = ["never", "failure", "always"] as const;
export type AutomationAlertOn = (typeof AUTOMATION_ALERT_ON)[number];
export const AUTOMATION_TIMEOUT_MIN = 10;
export const AUTOMATION_TIMEOUT_MAX = 3600;
export const AUTOMATION_HOSTS_MAX = 200;

export interface Automation {
  id: Uuid;
  team_id: Uuid;
  vault_id: Uuid;
  snippet_id: Uuid;
  name: string;
  host_ids: Uuid[];
  group_id: Uuid | null;
  schedule: string;
  timezone: string;
  enabled: boolean;
  timeout_secs: number;
  alert_on: AutomationAlertOn;
  alert_emails: string[];
  alert_admins: boolean;
  last_run_at: string | null;
  last_status: string | null;
  next_run_at: string | null;
  created_by: Uuid | null;
  created_at: string;
  updated_at: string;
}

export interface CreateAutomationRequest {
  vault_id: Uuid;
  snippet_id: Uuid;
  name: string;
  host_ids: Uuid[];
  group_id?: Uuid | null;
  schedule: string;
  timezone?: string | null;
  enabled?: boolean | null;
  timeout_secs?: number | null;
  alert_on?: AutomationAlertOn | null;
  alert_emails: string[];
  alert_admins?: boolean | null;
}

export interface UpdateAutomationRequest {
  snippet_id?: Uuid | null;
  name?: string | null;
  host_ids?: Uuid[] | null;
  /** `null` leaves the group alone; `[null]`-style clearing is not needed: pass `group_id: null` inside an object to clear. */
  group_id?: Uuid | null;
  schedule?: string | null;
  timezone?: string | null;
  enabled?: boolean | null;
  timeout_secs?: number | null;
  alert_on?: AutomationAlertOn | null;
  alert_emails?: string[] | null;
  alert_admins?: boolean | null;
}

export interface AutomationList {
  automations: Automation[];
}

export interface HostRunResult {
  host_id: Uuid;
  label: string;
  target: string;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  error: string | null;
  ms: number;
}

export type AutomationRunStatus =
  "pending" | "running" | "done" | "failed" | "missed" | "cancelled";

export interface HostOutcome {
  host_id: Uuid;
  ok: boolean;
}

export interface AutomationRun {
  id: Uuid;
  automation_id: Uuid;
  team_id: Uuid;
  vault_id: Uuid;
  status: AutomationRunStatus;
  scheduled_for: string;
  manual: boolean;
  claimed_by_device: Uuid | null;
  claimed_by_name: string | null;
  claimed_at: string | null;
  finished_at: string | null;
  hosts_total: number;
  hosts_failed: number;
  outcomes: HostOutcome[];
  /** Encrypted per-host results; the desktop opens them when the vault is unlocked. */
  sealed?: string | null;
  key_version?: number | null;
  /** Filled in locally from `sealed`; the server never sends it. */
  results: HostRunResult[];
  error: string | null;
  created_at: string;
}

export interface AutomationRunList {
  runs: AutomationRun[];
}

/** A VPN network of a vault (the `transport` entity) as this device sees it. */
export interface VpnNetwork {
  id: Uuid;
  vaultId: Uuid;
  label: string;
  /** `netbird` or `tailscale`. */
  provider: string;
  /** null = the provider's cloud. */
  managementUrl: string | null;
  hasSetupKey: boolean;
  /** Team vault: no setup key, each member signs in themselves. */
  team: boolean;
  /** This device has joined (signed in or registered with a key). */
  signedIn: boolean;
  /** The account this device signs in as (kept on this device only). */
  account: string | null;
  /** The login renews by itself (saved refresh token); false = this device
   *  signs in again when the server's login expiry runs out. */
  renews: boolean;
  /** Try a host's LAN address directly first ("direct at home"). */
  directFirst: boolean;
  /** Seconds it stays up without a connection; null = the default
   *  (2 minutes), 0 = until disconnected. */
  idleSecs: number | null;
}

/** What the network editor saves; `setupKey: null` keeps the stored key. */
/** A network's state on this device (`vpn_states`): one model for the
 *  networks page, the details page and host badges. */
export interface VpnState {
  state: "off" | "connecting" | "connected" | "needs_sign_in" | "error" | "unavailable";
  error?: string;
}

/** One peer this device sees in a joined network. */
export interface VpnPeer {
  fqdn: string;
  ip: string;
  connected: boolean;
  relayed: boolean;
  latencyMs: number;
  /** Unix seconds of the last handshake; 0 = none yet. */
  handshake: number;
  /** Networks reached through this peer ("0.0.0.0/0" = exit node). */
  routes: string[];
}

/** A host that connects through a network. */
/** Whether a host whose VPN network connects directly on the host's LAN
 *  answers right now, and which way (`host_reach`). */
/** How a host's Wake-on-LAN packet is sent, and whether connecting wakes it first. */
export interface WolForm {
  /** Broadcast address; null = 255.255.255.255. */
  broadcast: string | null;
  /** UDP port; null = 9 and 7. */
  port: number | null;
  /** SSH host to send the packet from (another subnet, or Labterm Web); null = this device. */
  viaHostId: Uuid | null;
  /** Send it before connecting, then retry until the host answers (up to 2 minutes). */
  beforeConnect: boolean;
}

export interface HostReach {
  hostId: Uuid;
  /** `lan`: on this LAN with its trusted key, connects directly. `vpn`:
   *  answers through the running network. `vpn_off`: not on this LAN, the
   *  network isn't running (connecting starts it). `unreachable`: no
   *  answer through the running network. */
  state: "checking" | "lan" | "vpn" | "vpn_off" | "unreachable";
  lanAddress: string | null;
  /** A LAN address answered with another server key, so it isn't used. */
  lanUntrusted: boolean;
  /** What the host's name resolved to on this network; empty: it didn't. */
  lanResolved: string[];
  vpnMs: number | null;
  error: string | null;
  checkedSecsAgo: number | null;
  /** LAN ping round trip in microseconds. */
  lanUs: number | null;
  /** Round trips per path over the last hour, kept in memory only. */
  stats: ReachPathStats[];
}

/** Round trips on one path of the reachability check; times in microseconds. */
export interface ReachPathStats {
  path: "lan" | "vpn";
  sent: number;
  answered: number;
  lossPercent: number;
  minUs: number | null;
  avgUs: number | null;
  maxUs: number | null;
  windowSecs: number;
}

export interface VpnHost {
  id: Uuid;
  label: string;
  address: string;
}

/** What the network details page shows (`vpn_details`). */
export interface VpnDetails {
  network: VpnNetwork;
  state: VpnState;
  /** This device's address and DNS name in the network; empty while not joined. */
  ip: string;
  fqdn: string;
  managementConnected: boolean;
  signalConnected: boolean;
  liveError: string | null;
  peers: VpnPeer[];
  hosts: VpnHost[];
  /** NetBird's nameserver groups as this device applied them. */
  dns: VpnDnsGroup[];
}

/** One nameserver group on the details page. */
export interface VpnDnsGroup {
  /** Match domains; empty = primary (every other name). */
  domains: string[];
  servers: string[];
  /** Reachable through the network, so Labterm asks it itself. */
  tunnel: boolean;
}

/** The connection test's result for one host (`vpn_test_host`). */
export interface VpnHostTest {
  network: string;
  /** Time to get the network up; 0 = it was running. */
  startMs: number;
  networkError: string | null;
  name: string;
  /** `address`, `nameserver`, `netbird` or `tailscale`. */
  via: string;
  server: string;
  remote: string;
  connectMs: number;
  banner: string;
  error: string | null;
  peer: VpnPeer | null;
  route: string | null;
}

export interface VpnNetworkForm {
  label: string;
  provider?: string;
  managementUrl: string | null;
  setupKey: string | null;
  directFirst?: boolean;
  idleSecs?: number | null;
}

/** A network in use on this device, for the status strip. */
export interface VpnActiveNetwork extends VpnState {
  id: Uuid;
  label: string;
  provider: string;
  /** Seconds until it stops by itself; null while a connection uses it or
   *  when it stays up until disconnected. */
  stopsInSecs: number | null;
}

/** A network that stopped by itself after its idle time. */
export interface VpnIdleStop {
  id: Uuid;
  label: string;
  provider: string;
}

/** What the status strip polls (`vpn_activity`). */
export interface VpnActivity {
  networks: VpnActiveNetwork[];
  /** Stops after `since`, oldest first; empty on the first call. */
  stops: VpnIdleStop[];
  /** Pass back as `since` next time. */
  seq: number;
}

// ── vault transfer (labterm_client::vaultmove) ──

export type TransferMode = "copy" | "move";

export interface TransferRequest {
  hostIds: Uuid[];
  groupIds: Uuid[];
  /** Target vault. */
  vaultId: Uuid;
  /** Group in the target vault; null = top level. */
  groupId: Uuid | null;
  mode: TransferMode;
  withCredentials: boolean;
}

export type TransferBlocker =
  | "nothing"
  | "same_vault"
  | "mixed_vaults"
  | "target_locked"
  | "target_read_only"
  | "target_group"
  | "source_read_only"
  | "connect_only"
  | "hidden"
  | "restricted"
  | "cluster"
  | "web_link";

export type TransferAction =
  "reuse" | "copy" | "leave_out" | "unlink" | "move_along" | "rewrite" | "remove" | "breaks";

export interface TransferDependency {
  kind: string;
  id: Uuid;
  label: string;
  action: TransferAction;
}

export interface TransferPlan {
  sourceVaultId: Uuid | null;
  targetVaultId: Uuid;
  hosts: number;
  groups: number;
  /** Clusters inside the groups that go. */
  clusters: number;
  /** Web links inside the groups that go. */
  webLinks?: number;
  blocked: { id: Uuid | null; label: string; reason: TransferBlocker }[];
  dependencies: TransferDependency[];
}

export interface TransferResult {
  hosts: { from: Uuid; to: Uuid }[];
  groups: { from: Uuid; to: Uuid }[];
  plan: TransferPlan;
}

// ───────────────────────────── web links ─────────────────────────────

/** A web UI on a host, as stored on a host, group or tag. */
export interface WebLink {
  label: string;
  /** `https` or `http`. */
  scheme: string;
  port: number;
  path?: string;
  /** Through an SSH tunnel to the host's loopback. */
  via_ssh?: boolean;
  /** Removes a link a tag or group gives the host (same scheme and port). */
  hidden?: boolean;
  /** Server keys trusted on this port although the device doesn't trust their certificate: `sha256/<base64>` of the public key. */
  cert_pins?: string[];
}

/** A certificate as the pin dialog shows it. */
export interface CertInfo {
  pin: string;
  subject: string;
  issuer: string;
  names: string[];
  /** Unix seconds. */
  notBefore: number;
  notAfter: number;
  selfSigned: boolean;
  /** SHA-256 of the whole certificate, colon hex. */
  fingerprint: string;
}

/** A link as a host's menu shows it, with the address it opens. */
export interface WebLinkView {
  label: string;
  scheme: string;
  port: number;
  path: string;
  viaSsh: boolean;
  url: string;
}

/** One way to a web link item, tried in order. */
export interface WebRouteView {
  kind: "direct" | "vpn" | "ssh";
  transport_id: Uuid | null;
  host_id: Uuid | null;
  /** `ssh`: where the host connects on to (`localhost`); null = the link's host. */
  target: string | null;
  /** "direct", the network's name, or "via <host>". */
  label: string;
}

/** A web link item (vault kind `web_link`): a URL and the ways to reach it. */
export interface WebItemCard {
  id: Uuid;
  vault_id: Uuid;
  label: string;
  url: string;
  /** Never empty: no route shows as direct. */
  routes: WebRouteView[];
  cert_pins: string[];
  group_id: Uuid | null;
  tag_ids: Uuid[];
  icon: string | null;
  color: string | null;
  notes: string;
  sort_order: number;
}

export interface WebItemForm {
  id: Uuid | null;
  /** For a new link; null = the personal vault, else the local one. */
  vault_id: Uuid | null;
  label: string;
  url: string;
  routes: {
    kind: string;
    transport_id: Uuid | null;
    host_id: Uuid | null;
    target: string | null;
  }[];
  /** null keeps the stored pins. */
  cert_pins: string[] | null;
  group_id: Uuid | null;
  tag_ids: Uuid[];
  icon: string | null;
  color: string | null;
  notes: string;
}

/** Who a list of web links belongs to. */
export type WebLinkOwner =
  { kind: "host"; id: Uuid } | { kind: "group"; id: Uuid } | { kind: "tag"; id: Uuid };

/** A web UI "Find web UIs" found. */
export interface WebFound {
  port: number;
  scheme: string;
  label: string;
}

export interface WebOpened {
  url: string;
  label: string;
  /** `LAN`, `direct`, `NetBird "home"`, `SSH`. */
  via: string;
}

export interface WebBounds {
  x: number;
  y: number;
  width: number;
  height: number;
}

export type WebEvent =
  | { kind: "navigated"; paneId: Uuid; url: string; loading: boolean }
  | { kind: "title"; paneId: Uuid; title: string }
  | { kind: "external"; paneId: Uuid; url: string }
  | { kind: "cert_refused"; paneId: Uuid; url: string; port: number };

/* ------------------------------------------------------------- Agent tab */

/** A Claude API key in the personal vault (`ai_key`); lists never carry the key. */
/** A vault secret for automation (docs/KEYD.md); lists never carry the value. */
export interface SecretCard {
  id: Uuid;
  vault_id: Uuid;
  name: string;
  /** YYYY-MM-DD. */
  expires_on: string | null;
  /** Expires within 14 days. */
  expiring: boolean;
  expired: boolean;
  notes: string;
}

export interface SecretForm {
  id?: Uuid | null;
  vault_id: Uuid;
  name: string;
  /** Empty or null keeps the stored value when editing. */
  value?: string | null;
  expires_on?: string | null;
  notes: string;
}

export interface AiKeyCard {
  id: Uuid;
  vault_id: Uuid;
  label: string;
  provider: string;
  /** Last four characters of the key. */
  hint: string;
  model: string | null;
  default: boolean;
}

export interface AiKeyForm {
  id?: Uuid | null;
  label: string;
  /** `null` keeps the stored key when editing. */
  api_key?: string | null;
  model?: string | null;
  default?: boolean;
}

export interface AgentModels {
  defaultModel: string;
  models: { id: string; label: string }[];
  efforts: string[];
}

export interface AgentStartForm {
  sessionId: Uuid;
  folder?: string | null;
  keyId?: Uuid | null;
  model?: string | null;
  effort?: string | null;
}

export interface AgentStarted {
  agentId: Uuid;
  folder: string;
  model: string;
  effort: string;
  host: string;
}

export type AgentState = "idle" | "model" | "tools";

export type AgentDecision = { kind: "allow" } | { kind: "ask" } | { kind: "deny"; reason: string };

export type AgentPlan =
  | { op: "list"; path: string }
  | { op: "read"; path: string; offset: number; len: number }
  | { op: "exec"; command: string; timeout_secs: number; max_output: number };

export interface AgentToolResult {
  content: string;
  is_error: boolean;
}

/** One tool call of a response, with the gate's decision. */
export interface AgentCall {
  id: string;
  tool: string;
  summary: string;
  kind: "read" | "command" | null;
  decision: AgentDecision;
  plan: AgentPlan | null;
  result: AgentToolResult | null;
}

export interface AgentUsage {
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_input_tokens: number;
}

export type AgentDelta =
  | { type: "text"; index: number; text: string }
  | { type: "thinking"; index: number; text: string }
  | { type: "tool_start"; index: number; id: string; name: string }
  | ({ type: "usage" } & AgentUsage);

export type AgentAnswer = "once" | "session" | "deny";

/** `ai-agent://event`: everything the Agent tab shows. */
export type AgentEvent = { agentId: Uuid } & (
  | { type: "state"; state: AgentState }
  | { type: "delta"; delta: AgentDelta }
  | { type: "call"; call: AgentCall }
  | { type: "running"; id: string }
  | { type: "result"; id: string; result: AgentToolResult }
  | { type: "done"; stop_reason: string | null; usage: AgentUsage }
  | { type: "refused"; category: string | null }
  | { type: "error"; message: string }
);

// ───────────────────────────── clusters & dashboards ─────────────────────────────
// labterm_client::clusters and labterm_dash::model (docs/DASHBOARDS.md).

export type ClusterSource = "kubectl" | "api";
/** "" = none. */
export type ClusterAuth = "" | "token" | "client_cert";

export interface ClusterCard {
  id: Uuid;
  vault_id: Uuid;
  label: string;
  source: ClusterSource;
  server: string;
  tls_server_name: string | null;
  auth: ClusterAuth;
  has_token: boolean;
  has_client_cert: boolean;
  has_ca: boolean;
  host_id: Uuid | null;
  host_label: string | null;
  transport_id: Uuid | null;
  context: string | null;
  namespaces: string[];
  group_id: Uuid | null;
  tag_ids: Uuid[];
  icon: string | null;
  color: string | null;
  notes: string;
  sort_order: number;
  /** `[https://]namespace/service:port[/path]`; `""` = found by name, `off` = not used. */
  alertmanager: string;
  /** Like `alertmanager`. */
  victorialogs: string;
  /** The host web link that opens Grafana. */
  grafana: GrafanaLink | null;
}

export interface GrafanaLink {
  /** The web link item that opens Grafana. */
  web_link_id?: Uuid | null;
  /** Before links were items: the host whose link opens it. */
  host_id: Uuid | null;
  scheme: string;
  port: number;
}

/** Secrets: `null`/absent keeps the stored value, `""` clears it. */
export interface ClusterForm {
  id?: Uuid | null;
  vault_id?: Uuid | null;
  label: string;
  source: ClusterSource;
  server: string;
  tls_server_name?: string | null;
  ca_pem?: string | null;
  auth: ClusterAuth;
  token?: string | null;
  client_cert_pem?: string | null;
  client_key_pem?: string | null;
  host_id?: Uuid | null;
  transport_id?: Uuid | null;
  context?: string | null;
  namespaces: string[];
  group_id?: Uuid | null;
  tag_ids?: Uuid[];
  icon?: string | null;
  color?: string | null;
  notes?: string;
  /** Leave out to keep the stored setting (see `ClusterCard`). */
  alertmanager?: string | null;
  victorialogs?: string | null;
  /** Leave out to keep; a link without a host removes it. */
  grafana?: GrafanaLink | null;
}

/** A Service that serves Alertmanager or VictoriaLogs. */
export interface ToolRef {
  kind: "alertmanager" | "victorialogs";
  namespace: string;
  service: string;
  port: string;
  scheme: string;
  path: string;
}

export interface FoundTools {
  tools: ToolRef[];
  notes: string[];
}

export type KubeAuth =
  | { kind: "token"; token: string }
  | { kind: "client_cert"; cert_pem: string; key_pem: string }
  | { kind: "unsupported"; reason: string };

/** One context of an imported kubeconfig. */
export interface KubeCandidate {
  context: string;
  current: boolean;
  server: string;
  tls_server_name: string | null;
  ca_pem: string | null;
  namespace: string | null;
  auth: KubeAuth;
  warnings: string[];
}

export type DashState = "ok" | "unknown" | "warning" | "failing";

export interface DashCard {
  id: string;
  label: string;
  value: string;
  detail?: string;
  state: DashState;
  /** Table the card counts; a click opens it. */
  table?: string;
}

export interface DashColumn {
  id: string;
  label: string;
  numeric?: boolean;
}

export interface DashCell {
  text: string;
  state?: DashState;
  sort?: number;
}

export interface DashRow {
  id: string;
  state: DashState;
  cells: DashCell[];
  details?: { label: string; value: string }[];
  /**
   * Object this row leads to (`Pod/app/web-1`). When `related` names it too, the row is only
   * about it (a problem, an event).
   */
  object?: string;
  /** Objects this row belongs to. */
  related?: string[];
}

export interface DashTable {
  id: string;
  title: string;
  columns: DashColumn[];
  rows: DashRow[];
  filter?: string;
  /** Columns worth grouping by; none = only `filter`. */
  groups?: string[];
}

/** Where the network policy explorer starts (labterm_dash::reach::Source). */
export type PolicySource =
  | { kind: "pod"; namespace: string; name: string }
  | { kind: "namespace"; namespace: string }
  | { kind: "selector"; namespace?: string; selector: string };

export type PolicyDirection = "outgoing" | "incoming";

export interface PolicySourceOptions {
  namespaces: string[];
  /** `namespace/name` */
  pods: string[];
  /** `key=value`, most used first */
  labels: string[];
}

export interface Dashboard {
  source: string;
  state: DashState;
  cards: DashCard[];
  tables: DashTable[];
  /** Parts that could not be read and why: what is shown is incomplete. */
  warnings?: string[];
  notes: string[];
}

/** One Kubernetes resource kind from API discovery. */
export interface KubeKind {
  group: string;
  version: string;
  kind: string;
  name: string;
  namespaced: boolean;
  short_names: string[];
}

/** One page of objects of a kind, as a dashboard table. */
export interface ResourceList {
  table: DashTable;
  notes: string[];
}

// ───────────────────────────── remote desktop ─────────────────────────────

/** What opening an RDP tab did. */
export interface RdpOpened {
  /** No password is stored: ask, then open again with it. */
  needsPassword: boolean;
  username: string;
  /** `LAN`, `direct`, `NetBird "home"`, `SSH`… */
  via: string;
  address: string;
  port: number;
}

/** Keys and mouse sent to a remote desktop (desktop pixels, set-1 scancodes). */
export type RdpOp =
  | { t: "key"; code: number; down: boolean }
  | { t: "unicode"; ch: string; down: boolean }
  | { t: "move"; x: number; y: number }
  | { t: "button"; button: number; down: boolean }
  | { t: "wheel"; vertical: boolean; units: number }
  | { t: "releaseAll" };

export type RdpEvent =
  | { kind: "certificate"; paneId: Uuid; info: CertInfo }
  | { kind: "connected"; paneId: Uuid; width: number; height: number; security: string }
  | { kind: "resized"; paneId: Uuid; width: number; height: number }
  | {
      kind: "pointer";
      paneId: Uuid;
      pointer: "default" | "hidden" | "bitmap";
      width: number;
      height: number;
      hotspotX: number;
      hotspotY: number;
      rgba: string | null;
    }
  | { kind: "clipboard"; paneId: Uuid; text: string }
  | { kind: "closed"; paneId: Uuid; error: string | null };

// ───────────────────────────── Claude Code projects ─────────────────────────────

/** A folder on a host where Claude Code runs (src-tauri/src/projects.rs, docs/CLAUDE_CODE.md). */
export interface ProjectCard {
  id: Uuid;
  vault_id: Uuid;
  /** The stored label, or the folder's last part. */
  label: string;
  host_id: Uuid;
  /** `null` when the host is gone. */
  host_label: string | null;
  /** Absolute, or `~/…`. */
  path: string;
  icon: string | null;
  color: string | null;
  notes: string;
  sort_order: number;
}

export interface ProjectForm {
  id: Uuid | null;
  label: string;
  host_id: Uuid | null;
  path: string;
  icon: string | null;
  color: string | null;
  notes: string;
}

/** How a Claude Code session is opened: tmux, `claude attach`, or not from Labterm. */
export type ClaudeSessionKind = "tmux" | "background" | "other";

/** One Claude Code session on a host (`labterm_agent::claude_code::Session`). */
export interface ClaudeSession {
  /** tmux session name, background session id, or `pid:<n>`. */
  id: string;
  kind: ClaudeSessionKind;
  /** Labterm started it. */
  ours: boolean;
  cwd: string;
  started_ms: number | null;
  attached: number;
  name: string | null;
  /** Claude Code still runs in it. */
  claude: boolean;
  /** `working`, `blocked`, `done`, `failed`, `stopped`. */
  state: string | null;
  /** `busy`, `waiting`, `idle`. */
  status: string | null;
  waiting_for: string | null;
}

export interface ProjectSessions {
  project_id: Uuid;
  /** `null` = tmux is not installed on the host. */
  tmux: string | null;
  /** `null` = Claude Code is not installed on the host. */
  claude: string | null;
  sessions: ClaudeSession[];
}

/**
 * A way to start a local shell (Command Prompt, PowerShell, a WSL distro, …).
 * Detected profiles are found on this machine; their command is fixed and they
 * can be hidden but not deleted. Custom profiles are the user's own.
 */
export interface LocalProfile {
  /** `detected:<what>` or a UUID. */
  id: string;
  name: string;
  /** Program and arguments; quote a path with spaces. */
  command: string;
  /** Starting directory (`~`, `%USERPROFILE%` and `$HOME` work); empty = home. */
  cwd: string;
  /** `KEY=value` lines added to the environment. */
  env: string[];
  icon: string | null;
  color: string | null;
  hidden: boolean;
  detected: boolean;
  /** What the automatic icon is picked from (`windows`, `ubuntu`, …). */
  osHint: string | null;
}

/** Every local shell profile in menu order, and the default one's id. */
export interface LocalProfiles {
  profiles: LocalProfile[];
  defaultId: string;
}
