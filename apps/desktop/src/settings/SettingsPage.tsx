import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Box,
  Button,
  IconButton,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  ListSubheader,
  MenuItem,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import PersonRoundedIcon from "@mui/icons-material/PersonRounded";
import GroupsRoundedIcon from "@mui/icons-material/GroupsRounded";
import LockRoundedIcon from "@mui/icons-material/LockRounded";
import FingerprintRoundedIcon from "@mui/icons-material/FingerprintRounded";
import TuneRoundedIcon from "@mui/icons-material/TuneRounded";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import KeyboardRoundedIcon from "@mui/icons-material/KeyboardRounded";
import FolderCopyRoundedIcon from "@mui/icons-material/FolderCopyRounded";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import ArticleRoundedIcon from "@mui/icons-material/ArticleRounded";
import SystemUpdateAltRoundedIcon from "@mui/icons-material/SystemUpdateAltRounded";
import InfoOutlinedIcon from "@mui/icons-material/InfoOutlined";
import ShieldRoundedIcon from "@mui/icons-material/ShieldRounded";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AccountPage } from "@/account/AccountPage";
import {
  type SettingsPage as PageId,
  closeSettings,
  setSettingsPage,
  setSettingsTeam,
  setSettingsVault,
  useNav,
} from "@/app/navigation";
import { vaultName } from "@/app/vault";
import { EmptyState } from "@/components/EmptyState";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { Page, PageBody } from "@/components/PageHeader";
import { useSnackbar } from "@/components/Snackbar";
import { Loading, Mono, SectionCard, SettingRow } from "@/components/ui";
import * as ipc from "@/ipc/commands";
import {
  useAccount,
  useAppInfo,
  useSaveSettings,
  useServerInfo,
  useSettings,
  useTeams,
  useVaults,
} from "@/ipc/hooks";
import { TeamTile, VaultTile } from "@/team/VaultTile";
import { useUpdatesEnabled } from "@/update/store";
import { UpdatesCard } from "@/update/UpdatesCard";
import { DebugLogCard } from "./DebugLogCard";
import { FontPicker, FontPreview } from "./FontPicker";
import { KeyboardPage } from "./KeyboardPage";
import { SecurityPage } from "./SecurityPage";
import { SftpPage } from "./SftpPage";
import { TriggersCard } from "./TriggersCard";
import { TeamPage } from "@/team/TeamPage";
import { VaultsPage } from "@/team/VaultsPage";
import { IS_MAC } from "@/lib/platform";
import { withHint } from "@/app/shortcuts";
import { SshIdPage } from "@/sshid/SshIdPage";
import { ThemeGallery } from "./ThemeGallery";
import { SETTINGS_MAX_WIDTH } from "./layout";
import {
  errorMessage,
  TERM_TYPES,
  type CursorStyle,
  type RestoreCommands,
  type SuggestStyle,
  type TabTitle,
  type Settings,
  type SyncConflict,
  type TermType,
  type ThemeMode,
} from "@/ipc/types";
import { tr, trn, msg } from "@/i18n";
import { fmtBytes } from "@/hosts/LocalCopiesSection";

/** Marks the settings page so native web views (web tabs) hide under it, as under a dialog. */
export const SETTINGS_PAGE_CLASS = "labterm-settings-page";

interface NavGroup {
  title: string;
  pages: { id: PageId; label: string; icon: ReactNode }[];
}

/** The settings sidebar in four groups: who you are, your teams, your vaults, this app. */
const GROUPS: NavGroup[] = [
  {
    title: msg("Account"),
    pages: [
      { id: "account", label: msg("Account & sync"), icon: <PersonRoundedIcon /> },
      { id: "sshid", label: msg("SSH ID"), icon: <FingerprintRoundedIcon /> },
    ],
  },
  { title: msg("Teams"), pages: [{ id: "team", label: msg("Team"), icon: <GroupsRoundedIcon /> }] },
  {
    title: msg("Vaults"),
    pages: [{ id: "vaults", label: msg("All vaults"), icon: <LockRoundedIcon /> }],
  },
  {
    title: msg("App"),
    pages: [
      { id: "general", label: msg("General"), icon: <TuneRoundedIcon /> },
      { id: "terminal", label: msg("Terminal"), icon: <TerminalRoundedIcon /> },
      { id: "keyboard", label: msg("Keyboard"), icon: <KeyboardRoundedIcon /> },
      { id: "security", label: msg("Security"), icon: <ShieldRoundedIcon /> },
      { id: "sftp", label: msg("SFTP"), icon: <FolderCopyRoundedIcon /> },
      { id: "logs", label: msg("Session logs"), icon: <ArticleRoundedIcon /> },
      { id: "updates", label: msg("Updates"), icon: <SystemUpdateAltRoundedIcon /> },
      { id: "about", label: msg("About"), icon: <InfoOutlinedIcon /> },
    ],
  },
];

const ITEM_SX = { "& .MuiListItemIcon-root": { minWidth: 32, "& svg": { fontSize: 18 } } } as const;

/** Every page's title, for the header above it. */
function pageTitle(page: PageId): string {
  for (const g of GROUPS) {
    const p = g.pages.find((x) => x.id === page);
    if (p) return tr(p.label);
  }
  return tr("Settings");
}

export function SettingsPage() {
  const page = useNav((s) => s.settingsPage);
  const teamId = useNav((s) => s.settingsTeamId);
  const vaultId = useNav((s) => s.settingsVaultId);
  const updatesEnabled = useUpdatesEnabled();
  const account = useAccount();
  const teams = useTeams(Boolean(account.data?.account)).data ?? [];
  const serverInfo = useServerInfo();
  const personalHidden = serverInfo.data?.features.personal_vaults === false;
  const vaults = (useVaults().data ?? []).filter((v) => !(personalHidden && v.kind === "personal"));
  // Without an explicit pick, the Team page shows the first team.
  const shownTeam = teams.find((t) => t.id === teamId) ?? teams[0] ?? null;
  const shownVault = page === "vaults" ? vaults.find((v) => v.id === vaultId) : undefined;
  const title =
    page === "team" && shownTeam
      ? shownTeam.name
      : shownVault
        ? vaultName(shownVault)
        : pageTitle(page);
  return (
    <Box sx={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex" }}>
      <Box
        component="nav"
        aria-label={tr("Settings")}
        sx={{
          width: 248,
          flexShrink: 0,
          borderRight: 1,
          borderColor: "border.light",
          py: 1.5,
          px: 1,
          overflowY: "auto",
        }}
      >
        <Typography variant="subtitle1" component="h1" sx={{ px: 1, pb: 0.5, fontWeight: 600 }}>
          {tr("Settings")}
        </Typography>
        <List dense disablePadding>
          {GROUPS.map((g) => (
            <Box component="li" key={g.title} sx={{ listStyle: "none" }}>
              <ListSubheader
                disableSticky
                sx={{ bgcolor: "transparent", lineHeight: "28px", fontSize: 11, px: 1 }}
              >
                {tr(g.title)}
              </ListSubheader>
              <List dense disablePadding>
                {g.pages.flatMap((p) => {
                  if (p.id === "updates" && !updatesEnabled) return [];
                  // Each team is its own entry; "Team" stays for creating or joining one.
                  if (p.id === "team" && teams.length > 0) {
                    return teams.map((t) => (
                      <ListItemButton
                        key={`team-${t.id}`}
                        selected={page === "team" && shownTeam?.id === t.id}
                        onClick={() => {
                          setSettingsTeam(t.id);
                          setSettingsPage("team");
                        }}
                        sx={ITEM_SX}
                      >
                        <ListItemIcon>
                          <TeamTile team={t} size={20} />
                        </ListItemIcon>
                        <ListItemText primary={t.name} slotProps={{ primary: { noWrap: true } }} />
                      </ListItemButton>
                    ));
                  }
                  // "All vaults" (list, add) first, then one page per vault.
                  if (p.id === "vaults") {
                    return [
                      <ListItemButton
                        key="vaults"
                        selected={page === "vaults" && !shownVault}
                        onClick={() => setSettingsVault(null)}
                        sx={ITEM_SX}
                      >
                        <ListItemIcon>{p.icon}</ListItemIcon>
                        <ListItemText primary={tr(p.label)} />
                      </ListItemButton>,
                      ...vaults.map((v) => (
                        <ListItemButton
                          key={`vault-${v.id}`}
                          selected={shownVault?.id === v.id}
                          onClick={() => setSettingsVault(v.id)}
                          sx={ITEM_SX}
                        >
                          <ListItemIcon>
                            <VaultTile vault={v} size={20} />
                          </ListItemIcon>
                          <ListItemText
                            primary={vaultName(v)}
                            slotProps={{ primary: { noWrap: true } }}
                          />
                        </ListItemButton>
                      )),
                    ];
                  }
                  return [
                    <ListItemButton
                      key={p.id}
                      selected={page === p.id}
                      onClick={() => setSettingsPage(p.id)}
                      sx={ITEM_SX}
                    >
                      <ListItemIcon>{p.icon}</ListItemIcon>
                      <ListItemText primary={tr(p.label)} />
                    </ListItemButton>,
                  ];
                })}
              </List>
            </Box>
          ))}
        </List>
      </Box>
      <Box sx={{ flex: 1, minWidth: 0, minHeight: 0, display: "flex", flexDirection: "column" }}>
        {/* Own header row, so page buttons and side panels never sit under the close button. */}
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1,
            minHeight: 48,
            px: 2,
            borderBottom: 1,
            borderColor: "border.light",
            flexShrink: 0,
          }}
        >
          <Typography variant="subtitle1" component="h2" noWrap sx={{ flex: 1, fontWeight: 600 }}>
            {title}
          </Typography>
          <Tooltip title={tr("Close settings (Esc)")}>
            <IconButton onClick={closeSettings} aria-label={tr("Close settings")} size="small">
              <CloseRoundedIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Box>
        <Box sx={{ flex: 1, minWidth: 0, minHeight: 0, display: "flex" }}>
          {page === "team" ? (
            <TeamPage />
          ) : page === "vaults" ? (
            <VaultsPage />
          ) : page === "sshid" ? (
            <SshIdPage />
          ) : (
            <Page>{page === "account" ? <AccountPage /> : <PreferencesPage page={page} />}</Page>
          )}
        </Box>
      </Box>
    </Box>
  );
}

function PreferencesPage({
  page,
}: {
  page: Exclude<PageId, "account" | "team" | "vaults" | "sshid">;
}) {
  const snackbar = useSnackbar();
  const settings = useSettings();
  const save = useSaveSettings();

  const updatesEnabled = useUpdatesEnabled();

  const update = (patch: Partial<Settings>) => {
    if (!settings.data) return;
    save.mutate(
      { ...settings.data, ...patch },
      { onSuccess: () => snackbar.saved(), onError: (e) => snackbar.error(errorMessage(e)) },
    );
  };

  if (settings.isPending) return <Loading />;
  if (settings.error)
    return (
      <EmptyState title={tr("Settings unavailable")} description={errorMessage(settings.error)} />
    );
  const s = settings.data;

  return (
    <PageBody scrollKey={`settings:${page}`}>
      <Box
        sx={{
          maxWidth: SETTINGS_MAX_WIDTH,
          width: "100%",
          mx: "auto",
          display: "flex",
          flexDirection: "column",
          gap: 1.5,
        }}
      >
        {page === "security" && <SecurityPage s={s} update={update} />}
        {page === "general" && <General s={s} update={update} />}
        {page === "terminal" && <Terminal s={s} update={update} />}
        {page === "keyboard" && <KeyboardPage s={s} update={update} />}
        {page === "sftp" && <SftpPage s={s} update={update} />}
        {page === "logs" && <Logs s={s} update={update} />}
        {updatesEnabled && page === "updates" && <UpdatesCard settings={s} onChange={update} />}
        {page === "about" && <About />}
      </Box>
    </PageBody>
  );
}

interface SectionProps {
  s: Settings;
  update: (patch: Partial<Settings>) => void;
}

function Toggle({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return <Switch checked={checked} onChange={(e) => onChange(e.target.checked)} />;
}

function NumberInput({
  value,
  onChange,
  min,
  max,
  step,
  width = 120,
}: {
  value: number;
  onChange: (n: number) => void;
  min: number;
  max: number;
  step?: number;
  width?: number;
}) {
  return (
    <TextField
      type="number"
      value={value}
      onChange={(e) => onChange(Math.max(min, Number(e.target.value)))}
      slotProps={{ htmlInput: { min, max, step } }}
      sx={{ width }}
    />
  );
}

function DeepLinksRow() {
  const snackbar = useSnackbar();
  const register = useMutation({
    mutationFn: ipc.deepLinksRegister,
    onSuccess: (schemes) =>
      snackbar.notify(
        schemes.length
          ? tr("Labterm now opens {schemes} links", {
              schemes: schemes.map((s) => `${s}://`).join(", "),
            })
          : tr("Registration ran, but the system reports no handler — check your desktop settings"),
      ),
    onError: (e) => snackbar.error(errorMessage(e)),
  });
  return (
    <SettingRow
      label={tr("Open ssh://, telnet:// and labterm:// links")}
      hint={tr(
        "Installers register the handler already; use this for AppImage or portable builds. Links open a saved host or a quick connection — passwords in URLs are ignored.",
      )}
      last
      control={
        <Button
          variant="outlined"
          size="small"
          onClick={() => register.mutate()}
          disabled={register.isPending}
        >
          {tr("Register as handler")}
        </Button>
      }
    />
  );
}

function General({ s, update }: SectionProps) {
  return (
    <>
      <SectionCard title={tr("Appearance")}>
        <SettingRow
          label={tr("Theme")}
          last
          control={
            <TextField
              select
              value={s.theme}
              onChange={(e) => update({ theme: e.target.value as ThemeMode })}
              sx={{ width: 200 }}
            >
              <MenuItem value="dark">{tr("Dark")}</MenuItem>
              <MenuItem value="light">{tr("Light")}</MenuItem>
              <MenuItem value="system">{tr("Follow system")}</MenuItem>
            </TextField>
          }
        />
      </SectionCard>

      <SectionCard title={tr("Connections")}>
        <SettingRow
          label={tr("Keep-alive interval")}
          hint={tr("Seconds between SSH keep-alive packets. 0 turns it off.")}
          control={
            <NumberInput
              value={s.keepAliveSeconds}
              onChange={(n) => update({ keepAliveSeconds: n })}
              min={0}
              max={3600}
            />
          }
        />
        <LocalCopiesRow />
        <SettingRow
          label={tr("Start forwarding rules on launch")}
          hint={tr("Rules marked auto-start are brought up when the app opens.")}
          control={
            <Toggle
              checked={s.autostartForwarding}
              onChange={(v) => update({ autostartForwarding: v })}
            />
          }
        />
        <SettingRow
          label={tr("Keep running in the tray")}
          hint={tr(
            "Closing the window hides Labterm to the system tray; sessions and port forwards stay up. Quit from the tray menu or with {keys}.",
            { keys: IS_MAC ? "⌘Q" : "Ctrl+Q" },
          )}
          control={
            <Toggle checked={s.minimizeToTray} onChange={(v) => update({ minimizeToTray: v })} />
          }
        />
        <SettingRow
          label={tr("Detect OS on first connection")}
          hint={tr(
            "Reads /etc/os-release once after connecting to pick the host's icon. Nothing leaves the SSH session.",
          )}
          control={<Toggle checked={s.detectOs} onChange={(v) => update({ detectOs: v })} />}
        />
        <SettingRow
          label={tr("Post-quantum key exchange")}
          help="postQuantum"
          hint={tr(
            "Offers hybrid ML-KEM-768 + X25519 (mlkem768x25519-sha256) first; servers without it negotiate a classical exchange.",
          )}
          last={IS_MAC}
          control={
            <Toggle checked={s.postQuantumKex} onChange={(v) => update({ postQuantumKex: v })} />
          }
        />
        {!IS_MAC && <DeepLinksRow />}
      </SectionCard>

      <SectionCard title={tr("Notifications")}>
        <SettingRow
          label={tr("System notifications")}
          hint={tr(
            "Shown by the operating system for things that happen while the window or tab is not in front. Only the host or file name and a status are included, never command text.",
          )}
          last={!s.notifications}
          control={
            <Toggle checked={s.notifications} onChange={(v) => update({ notifications: v })} />
          }
        />
        {s.notifications && (
          <>
            <SettingRow
              label={tr("Command finished in a background tab")}
              hint={tr("Needs shell integration on the host.")}
              control={
                <Toggle
                  checked={s.notifyCommands}
                  onChange={(v) => update({ notifyCommands: v })}
                />
              }
            />
            {s.notifyCommands && (
              <SettingRow
                label={tr("Only commands longer than")}
                hint={tr("Seconds. 0 reports every command.")}
                control={
                  <NumberInput
                    value={s.notifyCommandSeconds}
                    onChange={(n) => update({ notifyCommandSeconds: n })}
                    min={0}
                    max={3600}
                  />
                }
              />
            )}
            <SettingRow
              label={tr("Transfer finished or failed")}
              control={
                <Toggle
                  checked={s.notifyTransfers}
                  onChange={(v) => update({ notifyTransfers: v })}
                />
              }
            />
            <SettingRow
              label={tr("Connection lost")}
              hint={tr("A live session was closed by the server or the network.")}
              control={
                <Toggle
                  checked={s.notifySessions}
                  onChange={(v) => update({ notifySessions: v })}
                />
              }
            />
            <SettingRow
              label={tr("Team and account")}
              hint={tr(
                "A vault was shared with you, someone joined your shared terminal, this device was signed out.",
              )}
              last
              control={
                <Toggle checked={s.notifyAccount} onChange={(v) => update({ notifyAccount: v })} />
              }
            />
          </>
        )}
      </SectionCard>

      <SectionCard title={tr("SSH agent")}>
        <SettingRow
          label={tr("Use the system SSH agent")}
          hint={tr(
            "Offers keys held by ssh-agent (SSH_AUTH_SOCK), the Windows OpenSSH agent or Pageant after the host's own key. Private keys never leave the agent.",
          )}
          last={!s.useSshAgent}
          control={<Toggle checked={s.useSshAgent} onChange={(v) => update({ useSshAgent: v })} />}
        />
        {s.useSshAgent && <AgentKeyList />}
        <SettingRow
          label={tr("Serve vault keys as an SSH agent")}
          hint={tr(
            "Labterm runs its own agent: ssh, git and editors on this computer can sign with keys from the vault without the private keys ever being written to disk. Point SSH_AUTH_SOCK at it (line below).",
          )}
          control={
            <Toggle checked={s.serveSshAgent} onChange={(v) => update({ serveSshAgent: v })} />
          }
        />
        {s.serveSshAgent && (
          <>
            <SettingRow
              label={tr("Confirm every signature")}
              hint={tr("Ask before a program uses a key; off = sign silently (logged).")}
              control={
                <Toggle checked={s.agentConfirm} onChange={(v) => update({ agentConfirm: v })} />
              }
            />
            <AgentServerCard />
          </>
        )}
        <SettingRow
          label={tr("Run team automations on this computer")}
          hint={tr(
            "Scheduled snippets of your teams run here when their vault is unlocked (otherwise the API bridge or another member's desktop picks them up). Results go to the team page.",
          )}
          last
          control={
            <Toggle checked={s.runAutomations} onChange={(v) => update({ runAutomations: v })} />
          }
        />
      </SectionCard>

      <SectionCard title={tr("Sync")}>
        <SettingRow
          label={tr("On conflict")}
          hint={tr("Which copy wins when the same item changed on two devices.")}
          control={
            <TextField
              select
              value={s.syncConflict}
              onChange={(e) => update({ syncConflict: e.target.value as SyncConflict })}
              sx={{ width: 200 }}
            >
              <MenuItem value="newest_wins">{tr("Newest change wins")}</MenuItem>
              <MenuItem value="local_wins">{tr("This device wins")}</MenuItem>
              <MenuItem value="server_wins">{tr("Server wins")}</MenuItem>
            </TextField>
          }
        />
        <SettingRow
          label={tr("Background sync interval")}
          hint={tr("Seconds. 0 syncs only when something changes or the server signals an update.")}
          last
          control={
            <NumberInput
              value={s.syncIntervalSeconds}
              onChange={(n) => update({ syncIntervalSeconds: n === 0 ? 0 : Math.max(30, n) })}
              min={0}
              max={86_400}
              step={30}
            />
          }
        />
      </SectionCard>
    </>
  );
}

function AgentServerCard() {
  const snackbar = useSnackbar();
  const q = useQuery({
    queryKey: ["agentServer"],
    queryFn: ipc.agentServerStatus,
    refetchInterval: 15_000,
  });
  const a = q.data;
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    snackbar.notify(tr("Copied"));
  };
  return (
    <Box sx={{ py: 1 }}>
      <Box sx={{ display: "flex", alignItems: "center", gap: 2, mb: 0.75 }}>
        <Typography variant="caption" color="text.secondary" sx={{ flex: 1 }}>
          {q.isPending
            ? tr("Starting the agent…")
            : a?.running
              ? trn(a.keys.length, "Agent running · {count} key", "Agent running · {count} keys")
              : tr("Agent not running: {value}", { value: errorMessage(q.error) })}
        </Typography>
        <Button
          size="small"
          color="inherit"
          onClick={() =>
            void ipc
              .agentServerRefresh()
              .then(() => q.refetch())
              .catch((e: unknown) => snackbar.error(errorMessage(e)))
          }
          disabled={q.isFetching}
        >
          {tr("Refresh")}
        </Button>
      </Box>
      {a?.exportHint && (
        <Box sx={{ display: "flex", gap: 1, alignItems: "center", mb: 0.75, minWidth: 0 }}>
          <Mono
            sx={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
          >
            {a.exportHint}
          </Mono>
          <Button size="small" color="inherit" onClick={() => void copy(a.exportHint ?? "")}>
            {tr("Copy")}
          </Button>
        </Box>
      )}
      {a?.keys.map((k) => (
        <Box
          key={k.fingerprint}
          sx={{ display: "flex", gap: 1.5, alignItems: "baseline", minWidth: 0, py: 0.25 }}
        >
          <Mono secondary>{k.keyType}</Mono>
          <Mono
            sx={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
          >
            {k.fingerprint}
          </Mono>
          <Typography variant="caption" color="text.secondary" noWrap sx={{ maxWidth: 200 }}>
            {k.label}
          </Typography>
        </Box>
      ))}
      {a?.skipped.map((k) => (
        <Typography
          key={k.label}
          variant="caption"
          color="text.secondary"
          sx={{ display: "block" }}
        >
          {tr("{label} not served: {reason}", { label: k.label, reason: k.reason })}
        </Typography>
      ))}
    </Box>
  );
}

function AgentKeyList() {
  const q = useQuery({ queryKey: ["agentKeys"], queryFn: ipc.agentKeys, staleTime: 10_000 });
  const a = q.data;
  return (
    <Box sx={{ py: 1 }}>
      <Box sx={{ display: "flex", alignItems: "center", gap: 2, mb: a?.keys.length ? 0.75 : 0 }}>
        <Typography variant="caption" color="text.secondary" sx={{ flex: 1 }}>
          {q.isPending
            ? tr("Looking for an agent…")
            : a?.available
              ? a.keys.length === 0
                ? tr("Agent reachable, no keys loaded (ssh-add to add one).")
                : trn(
                    a.keys.length,
                    "Agent reachable · {count} key",
                    "Agent reachable · {count} keys",
                  )
              : tr("No agent: {value}", { value: a?.error ?? errorMessage(q.error) })}
        </Typography>
        <Button
          size="small"
          color="inherit"
          onClick={() => void q.refetch()}
          disabled={q.isFetching}
        >
          {tr("Refresh")}
        </Button>
      </Box>
      {a?.keys.map((k) => (
        <Box
          key={k.fingerprint}
          sx={{ display: "flex", gap: 1.5, alignItems: "baseline", minWidth: 0, py: 0.25 }}
        >
          <Mono secondary>{k.keyType}</Mono>
          <Mono
            sx={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
          >
            {k.fingerprint}
          </Mono>
          {k.comment && (
            <Typography variant="caption" color="text.secondary" noWrap sx={{ maxWidth: 200 }}>
              {k.comment}
            </Typography>
          )}
        </Box>
      ))}
    </Box>
  );
}

function Terminal({ s, update }: SectionProps) {
  return (
    <>
      <ThemeGallery value={s.terminalTheme} onChange={(id) => update({ terminalTheme: id })} />

      <SectionCard title={tr("Text")}>
        <SettingRow
          label={tr("Font family")}
          hint={tr(
            "Bundled faces ship with the app; Nerd Font symbols are always available as a fallback.",
          )}
          control={
            <FontPicker
              value={s.terminalFontFamily}
              onChange={(name) => update({ terminalFontFamily: name })}
            />
          }
        />
        <SettingRow
          label={tr("Font size")}
          control={
            <NumberInput
              value={s.terminalFontSize}
              onChange={(n) => update({ terminalFontSize: n })}
              min={8}
              max={40}
              width={90}
            />
          }
        />
        <SettingRow
          label={tr("Line height")}
          hint={tr("Multiplier of the font's natural height.")}
          control={
            <NumberInput
              value={s.terminalLineHeight}
              onChange={(n) => update({ terminalLineHeight: Math.min(2, Math.max(0.8, n)) })}
              min={0.8}
              max={2}
              step={0.05}
              width={90}
            />
          }
        />
        <FontPreview
          family={s.terminalFontFamily}
          size={s.terminalFontSize}
          lineHeight={s.terminalLineHeight}
        />
        <SettingRow
          label={tr("Scrollback lines")}
          last
          control={
            <NumberInput
              value={s.scrollback}
              onChange={(n) => update({ scrollback: n })}
              min={100}
              max={100_000}
              step={100}
            />
          }
        />
      </SectionCard>

      <SectionCard title={tr("Colors")}>
        <SettingRow
          label={tr("Bright bold colors")}
          hint={tr("Draw bold text in the bright variant of its color, as classic terminals do.")}
          control={<Toggle checked={s.brightBold} onChange={(v) => update({ brightBold: v })} />}
        />
        <SettingRow
          label={tr("Keyword highlighting")}
          hint={tr(
            "Colors Error, Warning, OK, Info and Debug words plus IP and MAC addresses in the output. Applied locally while rendering; nothing is sent to the host.",
          )}
          last
          control={
            <Toggle
              checked={s.keywordHighlight}
              onChange={(v) => update({ keywordHighlight: v })}
            />
          }
        />
      </SectionCard>

      <SectionCard title={tr("Cursor")}>
        <SettingRow
          label={tr("Style")}
          control={
            <TextField
              select
              value={s.cursorStyle}
              onChange={(e) => update({ cursorStyle: e.target.value as CursorStyle })}
              sx={{ width: 160 }}
            >
              <MenuItem value="bar">{tr("Bar")}</MenuItem>
              <MenuItem value="block">{tr("Block")}</MenuItem>
              <MenuItem value="underline">{tr("Underline")}</MenuItem>
            </TextField>
          }
        />
        <SettingRow
          label={tr("Blinking")}
          last
          control={<Toggle checked={s.cursorBlink} onChange={(v) => update({ cursorBlink: v })} />}
        />
      </SectionCard>

      <SectionCard title={tr("Connection")}>
        <SettingRow
          label={tr("Reconnect automatically")}
          hint={tr(
            "When an SSH or Telnet session drops, keep the terminal contents and try again after 2, 5, 15 and 30 s, then every minute until the host is back, and right away when the network or VPN returns. Tabs that were open when Labterm quit reopen on start. Sessions you close or exit yourself are left alone, and a retry never asks for a password or sign-in: it waits for your Reconnect.",
          )}
          control={
            <Toggle checked={s.autoReconnect} onChange={(v) => update({ autoReconnect: v })} />
          }
        />
        <SettingRow
          label={tr("Terminal type")}
          hint={tr(
            "Sent as TERM to the remote side and to the local shell. Takes effect for new sessions.",
          )}
          control={
            <TextField
              select
              value={s.termType}
              onChange={(e) => update({ termType: e.target.value as TermType })}
              sx={{ width: 200 }}
            >
              {TERM_TYPES.map((t) => (
                <MenuItem key={t} value={t}>
                  {t}
                </MenuItem>
              ))}
            </TextField>
          }
        />
        <LocalShellRow value={s.localShell} onChange={(v) => update({ localShell: v })} />
      </SectionCard>

      <TriggersCard s={s} update={update} />
      <SectionCard title={tr("Behaviour")}>
        <SettingRow
          label={tr("Sessions full width")}
          hint={withHint(
            tr(
              "Terminal tabs show without the sidebar. The Full width button in the tab bar switches it until restart",
            ),
            "nav.sessionsFullWidth",
          )}
          control={
            <Toggle
              checked={s.sessionsFullWidth}
              onChange={(v) => update({ sessionsFullWidth: v })}
            />
          }
        />
        <SettingRow
          label={tr("Audible bell")}
          control={
            <Toggle checked={s.terminalBell} onChange={(v) => update({ terminalBell: v })} />
          }
        />
        <SettingRow
          label={tr("Copy on select")}
          control={
            <Toggle checked={s.copyOnSelect} onChange={(v) => update({ copyOnSelect: v })} />
          }
        />
        <SettingRow
          label={tr("Paste on right click")}
          control={
            <Toggle
              checked={s.pasteOnRightClick}
              onChange={(v) => update({ pasteOnRightClick: v })}
            />
          }
        />
        <SettingRow
          label={tr("Confirm before pasting multiple lines")}
          control={
            <Toggle
              checked={s.confirmPasteMultiline}
              onChange={(v) => update({ confirmPasteMultiline: v })}
            />
          }
        />
        <SettingRow
          label={tr("Confirm before closing a connected tab")}
          control={
            <Toggle checked={s.confirmCloseTab} onChange={(v) => update({ confirmCloseTab: v })} />
          }
        />
        <SettingRow
          label={tr("Shell integration")}
          hint={tr(
            "Marks prompts and commands in bash, zsh and fish (OSC 133) so history, exit codes and the working directory are tracked. Nothing is written to your dotfiles.",
          )}
          control={
            <Toggle
              checked={s.shellIntegration}
              onChange={(v) => update({ shellIntegration: v })}
            />
          }
        />
        <SettingRow
          label={tr("Restore running commands")}
          hint={tr(
            "Workspaces and the previous session remember each pane's working directory and the command it was running. Reopening always returns to the directory; the command can be placed on the prompt for you to confirm, run right away, or dropped.",
          )}
          control={
            <TextField
              select
              value={s.restoreCommands}
              onChange={(e) => update({ restoreCommands: e.target.value as RestoreCommands })}
              sx={{ width: 200 }}
            >
              <MenuItem value="type">{tr("Type, don't run")}</MenuItem>
              <MenuItem value="run">{tr("Run automatically")}</MenuItem>
              <MenuItem value="never">{tr("Directory only")}</MenuItem>
            </TextField>
          }
        />
        <SettingRow
          label={tr("Tab title")}
          hint={tr(
            "What a tab for a saved host shows: the host's label (its name when it has none), or the title the shell sets, such as the working directory or the running program. Local shells always follow the shell.",
          )}
          control={
            <TextField
              select
              value={s.tabTitle}
              onChange={(e) => update({ tabTitle: e.target.value as TabTitle })}
              sx={{ width: 200 }}
            >
              <MenuItem value="label">{tr("Host label")}</MenuItem>
              <MenuItem value="shell">{tr("Shell title")}</MenuItem>
            </TextField>
          }
        />
        <SettingRow
          label={tr("Command suggestions")}
          hint={tr(
            "Offline suggestions from ~500 commands, their options, paths, snippets and your encrypted history. Bar: Tab inserts, Alt+↑ ↓ chooses, Alt+1…9 picks, ↑ ↓ stay with the shell. Popup: ↑ ↓ choose, Tab inserts. Esc hides. Can be paused per session from the terminal menu.",
          )}
          last
          control={
            <TextField
              select
              value={s.autocomplete ? s.suggestStyle : "off"}
              onChange={(e) => {
                const v = e.target.value as SuggestStyle | "off";
                update(
                  v === "off" ? { autocomplete: false } : { autocomplete: true, suggestStyle: v },
                );
              }}
              sx={{ width: 200 }}
            >
              <MenuItem value="bar">{tr("Bar under the terminal")}</MenuItem>
              <MenuItem value="tab">{tr("Popup on Tab")}</MenuItem>
              <MenuItem value="popup">{tr("Popup while typing")}</MenuItem>
              <MenuItem value="off">{tr("Off")}</MenuItem>
            </TextField>
          }
        />
      </SectionCard>
    </>
  );
}

const CUSTOM_SHELL = "\u0000custom";

/** Shells found on this machine plus a free-form path with arguments. */
function LocalShellRow({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const shells = useQuery({
    queryKey: ["localShells"],
    queryFn: ipc.localShells,
    staleTime: 60_000,
  });
  const found = shells.data ?? [];
  const listed = value === "" || found.includes(value);
  const [custom, setCustom] = useState(!listed);
  const [draft, setDraft] = useState(listed ? "" : value);
  const selectValue = custom || !listed ? CUSTOM_SHELL : value;
  const commit = () => {
    const next = draft.trim();
    if (next !== value) onChange(next);
  };
  return (
    <SettingRow
      label={tr("Local terminal shell")}
      hint={tr(
        'Program started by Local Terminal, optionally with arguments. Default is your login shell (or PowerShell on Windows). Quote a path that contains spaces: "C:\\Program Files\\PowerShell\\7\\pwsh.exe" -NoLogo.',
      )}
      last
      control={
        <Box sx={{ display: "flex", flexDirection: "column", gap: 1, alignItems: "flex-end" }}>
          <TextField
            select
            value={selectValue}
            onChange={(e) => {
              if (e.target.value === CUSTOM_SHELL) {
                setCustom(true);
                setDraft(listed ? "" : value);
                return;
              }
              setCustom(false);
              onChange(e.target.value);
            }}
            sx={{ width: 280 }}
          >
            <MenuItem value="">{tr("Default shell")}</MenuItem>
            {found.map((sh) => (
              <MenuItem key={sh} value={sh} sx={{ fontFamily: "monospace", fontSize: 13 }}>
                {sh}
              </MenuItem>
            ))}
            <MenuItem value={CUSTOM_SHELL}>{tr("Custom command…")}</MenuItem>
          </TextField>
          {(custom || !listed) && (
            <TextField
              value={draft}
              placeholder="/usr/bin/fish --login"
              onChange={(e) => setDraft(e.target.value)}
              onBlur={commit}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  commit();
                }
              }}
              sx={{ width: 280 }}
              slotProps={{ htmlInput: { spellCheck: false } }}
            />
          )}
        </Box>
      }
    />
  );
}

function Logs({ s, update }: SectionProps) {
  return (
    <SectionCard title={tr("Session recording")}>
      <SettingRow
        label={tr("Record terminal sessions")}
        hint={tr("Recordings are encrypted with your master key and stay on this device.")}
        control={
          <Toggle checked={s.recordSessions} onChange={(v) => update({ recordSessions: v })} />
        }
      />
      <SettingRow
        label={tr("Keep recordings for")}
        hint={tr("Days. 0 keeps them forever.")}
        control={
          <NumberInput
            value={s.logRetentionDays}
            onChange={(n) => update({ logRetentionDays: n })}
            min={0}
            max={3650}
          />
        }
      />
      <SettingRow
        label={tr("Upload to the account server")}
        hint={tr(
          "Encrypted with your vault key before leaving the device; requires being signed in. Team vaults with session recording turned on by a manager always share their recordings.",
        )}
        last
        control={<Toggle checked={s.uploadLogs} onChange={(v) => update({ uploadLogs: v })} />}
      />
    </SectionCard>
  );
}

function About() {
  const info = useAppInfo();
  const d = info.data;

  return (
    <>
      <SectionCard title={tr("Labterm")}>
        <SettingRow
          label={tr("Version")}
          control={
            <Value>
              {d ? d.version : "…"}
              {d?.commit && (
                <>
                  {" "}
                  <Mono secondary>{d.commit}</Mono>
                </>
              )}
            </Value>
          }
        />
        <SettingRow label={tr("Platform")} control={<Value>{d?.platform ?? "…"}</Value>} />
        <SettingRow
          label={tr("Profile")}
          last
          control={
            <Value>
              <Mono>{d?.profileDir ?? "…"}</Mono>
            </Value>
          }
        />
      </SectionCard>

      <DebugLogCard />

      <SectionCard title={tr("Privacy")}>
        <Typography variant="body2" color="text.secondary">
          {tr(
            "Labterm sends nothing anywhere unless you sign in to a server you chose or ask it to check for updates. No analytics, no crash reports, no background pings.",
          )}
        </Typography>
      </SectionCard>
    </>
  );
}

function Value({ children }: { children: ReactNode }) {
  return (
    <Typography
      variant="body2"
      color="text.secondary"
      sx={{ maxWidth: 360, textAlign: "right", wordBreak: "break-all" }}
    >
      {children}
    </Typography>
  );
}

/**
 * Settings as a full page over the content area, right of the vault rail and the
 * sidebar: the sidebar item, Ctrl+, and every "open Settings" link land here. Esc, ×,
 * another sidebar section or another tab leave it. Tabs and terminals stay mounted
 * underneath, so nothing reconnects.
 */
export function SettingsView() {
  const open = useNav((s) => s.settingsOpen);
  if (!open) return null;
  return <SettingsFrame />;
}

function SettingsFrame() {
  const ref = useRef<HTMLDivElement>(null);
  const page = useNav((s) => s.settingsPage);
  // Take focus from the terminal underneath, so typing goes to the page, not the shell.
  useEffect(() => {
    const el = ref.current;
    if (el && !el.contains(document.activeElement)) el.focus();
  }, []);
  return (
    <Box
      ref={ref}
      tabIndex={-1}
      className={SETTINGS_PAGE_CLASS}
      role="region"
      aria-label={tr("Settings")}
      onKeyDown={(e) => {
        // A dialog or menu inside handles its own Esc and stops it first.
        if (e.key === "Escape" && !e.defaultPrevented) closeSettings();
      }}
      sx={{
        position: "absolute",
        inset: 0,
        zIndex: 10,
        display: "flex",
        bgcolor: "surface.base",
        outline: "none",
      }}
    >
      <ErrorBoundary resetKey={page}>
        <SettingsPage />
      </ErrorBoundary>
    </Box>
  );
}

/** Settings → Connections: footprint of offline file copies, with a one-click clear. */
function LocalCopiesRow() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["fileCacheOverview"], queryFn: ipc.fileCacheOverview });
  const clear = useMutation({
    mutationFn: () => ipc.clearFileCache(null),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["fileCacheOverview"] }),
  });
  const o = q.data;
  return (
    <SettingRow
      label={tr("Local copies")}
      hint={
        o && o.files > 0
          ? tr("{files} files from {hosts} hosts, {size}", {
              files: o.files,
              hosts: o.hosts.length,
              size: fmtBytes(o.bytes),
            })
          : tr("Encrypted offline copies of remote files. Turn them on per host under Files.")
      }
      control={
        <Button
          size="small"
          disabled={!o || o.files === 0 || clear.isPending}
          onClick={() => clear.mutate()}
        >
          {tr("Clear")}
        </Button>
      }
    />
  );
}
