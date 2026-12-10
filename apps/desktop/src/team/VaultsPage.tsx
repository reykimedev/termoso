import { useMemo, useState, type ReactNode } from "react";
import {
  Alert,
  Autocomplete,
  Box,
  Breadcrumbs,
  Button,
  Chip,
  FormControlLabel,
  IconButton,
  Link,
  MenuItem,
  Switch,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import CheckRoundedIcon from "@mui/icons-material/CheckRounded";
import AddBoxRoundedIcon from "@mui/icons-material/AddBoxRounded";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import KeyRoundedIcon from "@mui/icons-material/KeyRounded";
import MoreHorizRoundedIcon from "@mui/icons-material/MoreHorizRounded";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import ExpandMoreRoundedIcon from "@mui/icons-material/ExpandMoreRounded";
import PersonOutlineRoundedIcon from "@mui/icons-material/PersonOutlineRounded";
import GroupsOutlinedIcon from "@mui/icons-material/GroupsOutlined";
import ComputerOutlinedIcon from "@mui/icons-material/ComputerOutlined";
import WorkspacePremiumRoundedIcon from "@mui/icons-material/WorkspacePremiumRounded";
import { useMutation } from "@tanstack/react-query";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Page, PageBody } from "@/components/PageHeader";
import { useSnackbar } from "@/components/Snackbar";
import {
  ActionMenu,
  Field,
  IconTile,
  Loading,
  SectionCard,
  SidePanel,
  type MenuAction,
} from "@/components/ui";
import * as ipc from "@/ipc/commands";
import {
  useAccount,
  useInvalidateTeam,
  useTeamMembers,
  useTeams,
  useVaultMembers,
  useVaults,
  useServerInfo,
  useToggleVaultPin,
} from "@/ipc/hooks";
import {
  errorMessage,
  type LocalVault,
  type Team,
  type TeamMember,
  type Uuid,
  type VaultAccess,
  type VaultMember,
  type VaultRole,
} from "@/ipc/types";
import {
  closeSettings,
  goToSettings,
  goToSettingsWith,
  openTeamSettings,
  setSettingsVault,
  useNav,
  useSettingsIntent,
} from "@/app/navigation";
import { selectVault, usePinnedVaults, vaultHint, vaultIcon, vaultName } from "@/app/vault";
import { IconPicker } from "@/hosts/IconPicker";
import { VaultTile, vaultGlyph } from "./VaultTile";
import { PersonAvatar, initialsOf } from "./PersonAvatar";
import { AclSection } from "./AclSection";
import {
  OrphanedGroupsWarning,
  RestrictedGroupsSection,
  owedRotations,
  useRestrictedGroups,
} from "./RestrictedGroupsSection";
import { PolicyViewer } from "@/policy/PolicyViewer";
import { SecurityRow } from "./TeamPage";
import { VAULT_ROLES, vaultRoleHint, vaultRoleLabel, can } from "./roles";
import { tr, trn } from "@/i18n";

interface Panel {
  kind: "new";
  teamId: Uuid | null;
}

/**
 * Settings → Vaults, after Termius: one compact card listing the vaults on
 * this device (`Personal · Only you`, `Team · Everyone`, …, `Add vault`) and
 * "Vault details" with the people who can open it on the right.
 */
export function VaultsPage() {
  const account = useAccount();
  const vaults = useVaults();
  const signedIn = Boolean(account.data?.account);
  const myId = account.data?.account?.userId ?? null;
  const teams = useTeams(signedIn);
  const [panel, setPanel] = useState<Panel | null>(null);

  // Each vault is its own settings page; the nav store says which one shows.
  const openId = useNav((s) => s.settingsVaultId);
  useSettingsIntent(["newVault"], (intent) => {
    if (intent.kind === "newVault") setPanel({ kind: "new", teamId: intent.teamId ?? null });
  });

  const serverInfo = useServerInfo();
  const personalHidden = serverInfo.data?.features.personal_vaults === false;
  const list = (vaults.data ?? []).filter((v) => !(personalHidden && v.kind === "personal"));
  const adminTeams = useMemo(
    () => (teams.data ?? []).filter((t) => can(t, "vaults.create")),
    [teams.data],
  );
  const open = openId ? list.find((v) => v.id === openId) : undefined;

  if (open) {
    return (
      <VaultDetails
        key={open.id}
        v={open}
        team={(teams.data ?? []).find((t) => t.id === open.team_id) ?? null}
        myId={myId}
        onClose={() => setSettingsVault(null)}
      />
    );
  }

  return (
    <Box sx={{ display: "flex", flex: 1, minHeight: 0, minWidth: 0 }}>
      <Page>
        <PageBody scrollKey="settings:vaults">
          {vaults.isPending ? (
            <Loading />
          ) : vaults.error ? (
            <Alert severity="error">{errorMessage(vaults.error)}</Alert>
          ) : (
            <Stack spacing={1.5} sx={{ maxWidth: 880, mx: "auto", width: "100%" }}>
              <SectionCard sx={{ p: 1, gap: 0 }}>
                {list.map((v) => (
                  <VaultRow
                    key={v.id}
                    v={v}
                    team={(teams.data ?? []).find((t) => t.id === v.team_id) ?? null}
                    selected={false}
                    onClick={() => setSettingsVault(v.id)}
                  />
                ))}
                {panel?.kind === "new" && (
                  <ListRow
                    selected
                    icon={<GroupsOutlinedIcon fontSize="small" />}
                    title={
                      <Typography variant="body2" color="text.disabled">
                        {tr("Enter vault name, e.g. Production…")}
                      </Typography>
                    }
                  />
                )}
                <Tooltip
                  title={
                    !signedIn
                      ? tr("Sign in to create shared vaults")
                      : adminTeams.length === 0
                        ? tr("Only team admins create vaults — create a team first")
                        : ""
                  }
                  placement="bottom-start"
                >
                  <Box sx={{ mt: 0.5 }}>
                    <ListRow
                      icon={<AddBoxRoundedIcon fontSize="small" />}
                      title={tr("Add vault")}
                      disabled={adminTeams.length === 0}
                      onClick={() => setPanel({ kind: "new", teamId: adminTeams[0]?.id ?? null })}
                    />
                  </Box>
                </Tooltip>
              </SectionCard>
              {!signedIn && (
                <Typography variant="caption" color="text.secondary" sx={{ px: 0.5 }}>
                  {tr(
                    "Sign in under Account & sync to get a Personal vault that follows you across devices and to share vaults with a team.",
                  )}
                </Typography>
              )}
            </Stack>
          )}
        </PageBody>
      </Page>
      {panel?.kind === "new" && (
        <NewVaultPanel
          teams={adminTeams}
          initialTeamId={panel.teamId}
          myId={myId}
          onClose={() => setPanel(null)}
          onCreated={() => setPanel(null)}
        />
      )}
    </Box>
  );
}

/** One line of the vaults card: `icon  Name  · who`, optional right-hand note. */
function ListRow({
  icon,
  title,
  hint,
  trailing,
  selected,
  disabled,
  onClick,
}: {
  icon: ReactNode;
  title: ReactNode;
  hint?: ReactNode;
  trailing?: ReactNode;
  selected?: boolean;
  disabled?: boolean;
  onClick?: () => void;
}) {
  return (
    <Box
      role={onClick ? "button" : undefined}
      tabIndex={onClick && !disabled ? 0 : undefined}
      onClick={disabled ? undefined : onClick}
      onKeyDown={(e) => {
        if (!disabled && onClick && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault();
          onClick();
        }
      }}
      sx={{
        display: "flex",
        alignItems: "center",
        gap: 1.25,
        px: 1.5,
        minHeight: 44,
        borderRadius: 1.5,
        cursor: onClick && !disabled ? "pointer" : "default",
        opacity: disabled ? 0.5 : 1,
        bgcolor: selected ? "surface.highest" : "transparent",
        "&:hover": onClick && !disabled && !selected ? { bgcolor: "action.hover" } : undefined,
        "&:focus-visible": {
          outline: "2px solid",
          outlineColor: "primary.main",
          outlineOffset: -2,
        },
      }}
    >
      <Box sx={{ display: "grid", placeItems: "center", color: "text.primary", flexShrink: 0 }}>
        {icon}
      </Box>
      <Box sx={{ display: "flex", alignItems: "center", gap: 0.75, minWidth: 0, flex: 1 }}>
        {typeof title === "string" ? (
          <Typography variant="body2" noWrap sx={{ fontWeight: 500 }}>
            {title}
          </Typography>
        ) : (
          title
        )}
        {hint}
      </Box>
      {trailing}
    </Box>
  );
}

function VaultRow({
  v,
  team,
  selected,
  onClick,
}: {
  v: LocalVault;
  team: Team | null;
  selected: boolean;
  onClick: () => void;
}) {
  const members = useVaultMembers(v.kind === "team" ? v.id : null);
  const count = members.data?.length;
  const everyone = team !== null && count !== undefined && count >= team.member_count;
  const who =
    v.kind === "team"
      ? everyone
        ? tr("Everyone")
        : count !== undefined
          ? trn(count, "{count} person", "{count} people")
          : (team?.name ?? tr("Team"))
      : v.kind === "personal"
        ? tr("Only you")
        : tr("This device");
  const whoIcon =
    v.kind === "team" ? (
      <GroupsOutlinedIcon sx={{ fontSize: 15 }} />
    ) : v.kind === "personal" ? (
      <PersonOutlineRoundedIcon sx={{ fontSize: 15 }} />
    ) : (
      <ComputerOutlinedIcon sx={{ fontSize: 15 }} />
    );
  const owed = owedRotations(
    useRestrictedGroups(v.kind === "team" && v.unlocked ? v.id : null).data,
  ).length;
  const note = !v.unlocked
    ? tr("Locked")
    : owed > 0
      ? tr("Key rotation owed")
      : v.role === "viewer"
        ? tr("Read-only")
        : v.is_default
          ? tr("Default")
          : null;
  return (
    <ListRow
      icon={vaultIcon(v)}
      title={vaultName(v)}
      selected={selected}
      onClick={onClick}
      hint={
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 0.5,
            color: "text.secondary",
            typography: "caption",
            minWidth: 0,
          }}
        >
          {whoIcon}
          <Typography variant="caption" noWrap>
            {who}
          </Typography>
        </Box>
      }
      trailing={
        note ? (
          <Typography variant="caption" color={owed > 0 ? "warning.main" : "text.secondary"}>
            {note}
          </Typography>
        ) : undefined
      }
    />
  );
}

/* --------------------------------------------------------------- details */

function VaultDetails({
  v,
  team,
  myId,
  onClose,
}: {
  v: LocalVault;
  team: Team | null;
  myId: Uuid | null;
  onClose: () => void;
}) {
  const snackbar = useSnackbar();
  const invalidate = useInvalidateTeam();
  const isTeam = v.kind === "team";
  const teamsForAcl = useTeams(isTeam);
  const aclTeam = isTeam ? (teamsForAcl.data?.find((t) => t.id === v.team_id) ?? null) : null;
  const manager = isTeam && v.unlocked && v.role === "manager";
  // Any vault's look: the local one is this device's, synced ones need a manager.
  const canStyle = v.kind === "local" || (v.unlocked && v.role === "manager");
  const members = useVaultMembers(isTeam ? v.id : null);
  const teamMembers = useTeamMembers(isTeam ? v.team_id : null);
  const [name, setName] = useState(v.name);
  const [menu, setMenu] = useState<HTMLElement | null>(null);
  const [confirm, setConfirm] = useState<"rotate" | "delete" | null>(null);
  const [overview, setOverview] = useState(false);

  const op = useMutation({
    mutationFn: async (job: () => Promise<string | null>) => job(),
    onSuccess: (msg) => {
      invalidate();
      setConfirm(null);
      if (msg) snackbar.notify(msg);
    },
    onError: (e) => snackbar.error(errorMessage(e)),
  });

  const memberList = members.data ?? [];
  const candidates = (teamMembers.data ?? []).filter(
    (m) => !memberList.some((x) => x.user_id === m.user_id),
  );

  const menuItems: MenuAction[] = [
    {
      label: tr("Rotate vault key"),
      icon: <RefreshRoundedIcon fontSize="small" />,
      disabled: !manager,
      onClick: () => setConfirm("rotate"),
      divider: !v.is_default,
    },
    ...(v.is_default
      ? []
      : [
          {
            label: tr("Delete vault"),
            icon: <DeleteOutlineRoundedIcon fontSize="small" />,
            danger: true,
            disabled: !manager,
            onClick: () => setConfirm("delete"),
          } satisfies MenuAction,
        ]),
  ];

  const commitName = () => {
    const n = name.trim();
    if (!n || n === v.name) {
      setName(v.name);
      return;
    }
    op.mutate(() => ipc.teamVaultRename(v.id, n).then(() => tr("Vault renamed")));
  };

  return (
    <VaultSettingsFrame
      v={v}
      subtitle={team ? team.name : vaultHint(v)}
      onBack={onClose}
      actions={
        isTeam ? (
          <IconButton onClick={(e) => setMenu(e.currentTarget)} aria-label={tr("Vault actions")}>
            <MoreHorizRoundedIcon fontSize="small" />
          </IconButton>
        ) : undefined
      }
    >
      <SectionCard title={tr("General")}>
        <Box sx={{ display: "flex", alignItems: "center", gap: 1.5 }}>
          {canStyle ? (
            <IconPicker
              value={v.icon ?? null}
              onChange={(icon) =>
                op.mutate(() =>
                  ipc.vaultStyleSet(v.id, v.color ?? null, icon).then(() => tr("Vault icon saved")),
                )
              }
              color={v.color ?? null}
              onColorChange={(color) =>
                op.mutate(() =>
                  ipc
                    .vaultStyleSet(v.id, color, v.icon ?? null)
                    .then(() => tr("Vault colour saved")),
                )
              }
              autoLabel={tr("Default")}
              fallback={vaultGlyph({ ...v, icon: null, color: null })}
            />
          ) : (
            <VaultTile vault={v} size={32} />
          )}
          {manager ? (
            <TextField
              fullWidth
              size="small"
              value={name}
              onChange={(e) => setName(e.target.value)}
              onBlur={commitName}
              onKeyDown={(e) => {
                if (e.key === "Enter") (e.target as HTMLInputElement).blur();
                if (e.key === "Escape") setName(v.name);
              }}
            />
          ) : (
            <Typography variant="subtitle2" noWrap sx={{ flex: 1 }}>
              {vaultName(v)}
            </Typography>
          )}
        </Box>
        <PinRow v={v} />
        {team && (
          <Button
            size="small"
            onClick={() => openTeamSettings(team.id)}
            sx={{ alignSelf: "flex-start", px: 0, minWidth: 0 }}
          >
            {tr("Team settings: {name}", { name: team.name })}
          </Button>
        )}
      </SectionCard>
      {!isTeam && (
        <SectionCard>
          <Typography variant="caption" color="text.secondary">
            {v.kind === "personal"
              ? tr(
                  "Your Personal vault is encrypted with a key only your devices hold. Nobody else can be given access — copy items to a team vault to share them.",
                )
              : tr(
                  "Local is stored on this computer only. Sign in to sync a Personal vault or share with a team.",
                )}
          </Typography>
        </SectionCard>
      )}

      {isTeam && (
        <SectionCard title={tr("People with access to this vault")}>
          {!v.unlocked && (
            <Alert severity="info" icon={<KeyRoundedIcon fontSize="small" />}>
              {tr("Locked on this device until a manager hands you the key.")}
            </Alert>
          )}
          {manager && candidates.length === 0 && (
            <Box
              sx={{
                bgcolor: "surface.highest",
                borderRadius: 1.5,
                p: 1.25,
                typography: "caption",
                color: "text.secondary",
              }}
            >
              {tr("Everyone in the team has access to this vault.")}{" "}
              <Button
                size="small"
                onClick={() => goToSettingsWith({ kind: "invite" })}
                sx={{ p: 0, minWidth: 0, fontSize: "inherit", verticalAlign: "baseline" }}
              >
                {tr("Invite members")}
              </Button>
            </Box>
          )}
          {manager && candidates.length > 0 && (
            <MemberPicker
              candidates={candidates}
              disabled={op.isPending}
              onPick={(m) =>
                op.mutate(() =>
                  ipc.teamVaultSetAccess(v.id, m.user_id, "editor").then(() =>
                    tr("{value} can edit — key sealed to their account", {
                      value: m.display_name ?? m.email,
                    }),
                  ),
                )
              }
            />
          )}
          {members.isPending ? (
            <Loading pt={1} />
          ) : (
            <Stack spacing={0.25}>
              {[false, true].map((pendingGroup) => {
                const rows = memberList.filter((m) => m.pending === pendingGroup);
                if (rows.length === 0) return null;
                return (
                  <Box key={pendingGroup ? "pending" : "active"}>
                    {pendingGroup && (
                      <Typography
                        variant="subtitle2"
                        sx={{ mt: 1, mb: 0.5, pt: 1.5, borderTop: 1, borderColor: "border.light" }}
                      >
                        {tr("Pending")}
                      </Typography>
                    )}
                    {rows.map((m) => (
                      <VaultMemberRow
                        key={m.user_id}
                        vaultId={v.id}
                        m={m}
                        me={m.user_id === myId}
                        manager={manager}
                        onlyManager={
                          m.role === "manager" &&
                          memberList.filter((x) => x.role === "manager" && !x.pending).length <= 1
                        }
                        onRole={(role) =>
                          op.mutate(() =>
                            ipc
                              .teamVaultSetAccess(v.id, m.user_id, role)
                              .then(() =>
                                m.pending ? tr("Key handed over") : tr("Access updated"),
                              ),
                          )
                        }
                        onRemove={() =>
                          op.mutate(() =>
                            ipc.teamVaultRemoveAccess(v.id, m.user_id).then(() =>
                              m.user_id === myId
                                ? tr("You left {name}", { name: v.name })
                                : tr("{value} removed · key rotated", {
                                    value: m.display_name ?? m.email,
                                  }),
                            ),
                          )
                        }
                      />
                    ))}
                  </Box>
                );
              })}
            </Stack>
          )}
        </SectionCard>
      )}

      {isTeam && (
        <SectionCard title={tr("Session logs")}>
          <SecurityRow
            label={tr("Record members' sessions")}
            hint={tr(
              "Every terminal session to a host of this vault is recorded on the member's device, encrypted with the vault key and shared with the vault. Members can read each other's recordings; editors can pin and comment on them. Only vault managers change this.",
            )}
            enabled={v.session_logging}
            canChange={manager}
            onChange={(on) =>
              op.mutate(() =>
                ipc
                  .vaultSessionLoggingSet(v.id, on)
                  .then(() =>
                    on
                      ? tr("Sessions in this vault are now recorded")
                      : tr("Session recording turned off"),
                  ),
              )
            }
          />
          <Typography variant="caption" color="text.secondary">
            {tr("Recordings never leave a device unencrypted; the server stores ciphertext only.")}
          </Typography>
        </SectionCard>
      )}

      {v.unlocked && (
        <SectionCard
          title={tr("Access overview")}
          description={tr(
            "How each host logs in, which VPN network and jump hosts it uses, who can see it, and setups worth a second look.",
          )}
          action={
            <Button size="small" onClick={() => setOverview(true)}>
              {tr("Open")}
            </Button>
          }
        >
          {null}
        </SectionCard>
      )}
      {overview && <PolicyViewer vault={v} team={aclTeam} onClose={() => setOverview(false)} />}
      {isTeam && aclTeam && <AclSection vault={v} team={aclTeam} />}
      {isTeam && v.unlocked && <RestrictedGroupsSection vault={v} />}
      {isTeam && (
        <SectionCard title={tr("Encryption")}>
          <Box sx={{ display: "flex", alignItems: "center", gap: 1.25 }}>
            <IconTile tone="neutral" size={32}>
              <KeyRoundedIcon />
            </IconTile>
            <Box sx={{ flex: 1, minWidth: 0 }}>
              <Typography variant="body2">
                {tr("Key version")} {v.key_version}
              </Typography>
              <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
                {tr(
                  "Sealed separately to each member's account. Rotating re-encrypts everything under a fresh key and re-seals it to the current members.",
                )}
              </Typography>
            </Box>
          </Box>
        </SectionCard>
      )}

      <ActionMenu anchor={menu} onClose={() => setMenu(null)} items={menuItems} />
      <ConfirmDialog
        open={confirm === "rotate"}
        title={tr("Rotate the key of {name}?", { name: v.name })}
        confirmLabel={tr("Rotate key")}
        busy={op.isPending}
        onCancel={() => setConfirm(null)}
        onConfirm={() =>
          op.mutate(() => ipc.teamVaultRotateKey(v.id).then(() => tr("Vault key rotated")))
        }
      >
        {tr(
          "Everything in the vault is re-encrypted with a new key on this device and re-sealed to the {count} current members. Old copies of the key stop working. Do this after removing someone by other means or if you suspect a device was compromised.",
          { count: memberList.filter((m) => !m.pending).length },
        )}
      </ConfirmDialog>
      <ConfirmDialog
        open={confirm === "delete"}
        title={tr("Delete {name}?", { name: v.name })}
        confirmLabel={tr("Delete vault")}
        danger
        busy={op.isPending}
        onCancel={() => setConfirm(null)}
        onConfirm={() =>
          op.mutate(() =>
            ipc.teamVaultDelete(v.id).then(() => {
              onClose();
              return tr("{name} deleted", { name: v.name });
            }),
          )
        }
      >
        {tr(
          "All hosts, keys, snippets and rules inside disappear for every member. This cannot be undone — export a backup first if you need one.",
        )}
      </ConfirmDialog>
    </VaultSettingsFrame>
  );
}

/**
 * The vault's own settings page (Settings → Vaults → vault): breadcrumb back to
 * the list, the vault's tile and name, then its cards in a responsive grid.
 */
function VaultSettingsFrame({
  v,
  subtitle,
  onBack,
  actions,
  children,
}: {
  v: LocalVault;
  subtitle: ReactNode;
  onBack: () => void;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Page>
      <PageBody>
        <Box
          sx={{
            maxWidth: 1400,
            mx: "auto",
            width: "100%",
            display: "flex",
            flexDirection: "column",
            gap: 2,
          }}
        >
          <Breadcrumbs aria-label={tr("Breadcrumb")} sx={{ typography: "body2" }}>
            <Link component="button" underline="hover" color="text.secondary" onClick={onBack}>
              {tr("Vaults")}
            </Link>
            <Typography variant="body2" color="text.primary">
              {vaultName(v)}
            </Typography>
          </Breadcrumbs>
          <Box sx={{ display: "flex", alignItems: "center", gap: 1.5 }}>
            <VaultTile vault={v} size={48} />
            <Box sx={{ flex: 1, minWidth: 0 }}>
              <Typography variant="h6" component="h1" noWrap>
                {vaultName(v)}
              </Typography>
              <Typography variant="body2" color="text.secondary" noWrap>
                {subtitle}
              </Typography>
            </Box>
            {v.unlocked && (
              <Button
                size="small"
                variant="outlined"
                onClick={() => {
                  selectVault(v.id);
                  closeSettings();
                }}
              >
                {tr("Open vault")}
              </Button>
            )}
            {actions}
          </Box>
          <Box
            sx={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fill, minmax(420px, 1fr))",
              gap: 1.5,
              alignItems: "start",
            }}
          >
            {children}
          </Box>
        </Box>
      </PageBody>
    </Page>
  );
}

/** Pin toggle: pinned vaults sit in the rail (desktop, Web) and the vault bar (phones). */
function PinRow({ v }: { v: LocalVault }) {
  const { isPinned } = usePinnedVaults([v]);
  const toggle = useToggleVaultPin();
  const on = isPinned(v.id);
  return (
    <FormControlLabel
      control={<Switch size="small" checked={on} onChange={() => toggle.mutate(v.id)} />}
      label={<Typography variant="body2">{tr("Pinned to the vault rail")}</Typography>}
      sx={{ mx: 0, justifyContent: "space-between" }}
      labelPlacement="start"
    />
  );
}

/** `Add members by name or email` — picks a teammate who is not in the vault yet. */
function MemberPicker({
  candidates,
  disabled,
  onPick,
}: {
  candidates: TeamMember[];
  disabled?: boolean;
  onPick: (m: TeamMember) => void;
}) {
  return (
    <Autocomplete
      size="small"
      options={candidates}
      disabled={disabled}
      getOptionLabel={(m) => m.display_name ?? m.email}
      value={null}
      blurOnSelect
      clearOnBlur
      noOptionsText={tr("Everyone is already listed")}
      onChange={(_, m) => {
        if (m) onPick(m);
      }}
      renderOption={(props, m) => {
        const { key, ...rest } = props;
        return (
          <li key={key} {...rest}>
            <Box sx={{ display: "flex", alignItems: "center", gap: 1, minWidth: 0 }}>
              <PersonAvatar
                size={24}
                seed={m.email}
                label={initialsOf(null, m.email)}
                userId={m.user_id}
                avatar={m.avatar}
              />
              <Box sx={{ minWidth: 0 }}>
                <Typography variant="body2" noWrap>
                  {m.display_name ?? m.email}
                </Typography>
                {m.display_name && (
                  <Typography variant="caption" color="text.secondary" noWrap>
                    {m.email}
                  </Typography>
                )}
              </Box>
            </Box>
          </li>
        );
      }}
      renderInput={(params) => (
        <TextField {...params} placeholder={tr("Add members by name or email")} />
      )}
    />
  );
}

/**
 * Termius-style inline role control: `can edit ▾` opening can edit / can view /
 * can manage / remove access. `removeLabel` is omitted when the row cannot be removed.
 */
function RoleMenuButton({
  value,
  onChange,
  onRemove,
  removeLabel,
  disabled,
}: {
  value: VaultRole | null;
  onChange: (r: VaultRole) => void;
  onRemove?: () => void;
  removeLabel?: string;
  disabled?: boolean;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const items: MenuAction[] = [...VAULT_ROLES]
    .sort((a, b) => (a === "editor" ? -1 : b === "editor" ? 1 : 0))
    .map((r) => ({
      label: tr(vaultRoleLabel[r]),
      icon: value === r ? <CheckRoundedIcon fontSize="small" /> : <Box sx={{ width: 20 }} />,
      onClick: () => onChange(r),
    }));
  if (onRemove) {
    items.push({
      label: removeLabel ?? tr("remove access"),
      danger: true,
      divider: true,
      onClick: onRemove,
    });
  }
  return (
    <>
      <Button
        size="small"
        color="inherit"
        disabled={disabled}
        endIcon={<ExpandMoreRoundedIcon sx={{ fontSize: 18 }} />}
        onClick={(e) => setAnchor(e.currentTarget)}
        sx={{ color: "text.secondary", minWidth: 0, px: 0.75, fontWeight: 400, flexShrink: 0 }}
      >
        {value ? tr(vaultRoleLabel[value]) : tr("no access")}
      </Button>
      <ActionMenu anchor={anchor} onClose={() => setAnchor(null)} items={items} />
    </>
  );
}

/** Small `YOU` badge and owner/manager crown, as Termius draws them next to a name. */
function YouChip() {
  return (
    <Chip
      size="small"
      label="YOU"
      color="info"
      sx={{ height: 16, fontSize: 9, fontWeight: 700, "& .MuiChip-label": { px: 0.75 } }}
    />
  );
}

function ManagerCrown({ title }: { title: string }) {
  return (
    <Tooltip title={title}>
      <WorkspacePremiumRoundedIcon sx={{ fontSize: 16, color: "info.main" }} />
    </Tooltip>
  );
}

function VaultMemberRow({
  vaultId,
  m,
  me,
  manager,
  onlyManager,
  onRole,
  onRemove,
}: {
  vaultId: Uuid;
  m: VaultMember;
  me: boolean;
  manager: boolean;
  /** The last manager cannot be demoted or removed — the vault would have nobody to run it. */
  onlyManager: boolean;
  onRole: (r: VaultRole) => void;
  onRemove: () => void;
}) {
  const [confirmRemove, setConfirmRemove] = useState(false);
  const name = m.display_name ?? m.email;
  const editable = manager && !onlyManager;
  return (
    <Box
      sx={{
        display: "flex",
        alignItems: "center",
        gap: 1,
        px: 0.5,
        minHeight: 44,
        borderRadius: 1.5,
      }}
    >
      <PersonAvatar
        size={28}
        seed={m.email}
        label={initialsOf(null, m.email)}
        userId={m.user_id}
        avatar={m.avatar}
      />
      <Box sx={{ flex: 1, minWidth: 0, display: "flex", alignItems: "center", gap: 0.75 }}>
        <Typography
          variant="body2"
          noWrap
          sx={{ minWidth: 0, color: m.pending ? "text.secondary" : "text.primary" }}
        >
          {name}
        </Typography>
        {me && <YouChip />}
        {m.role === "manager" && <ManagerCrown title={tr("Manages this vault")} />}
      </Box>
      {editable ? (
        m.pending ? (
          <Tooltip
            title={tr("Has access on paper but no key yet — seal the vault key to their account")}
          >
            <Button
              size="small"
              startIcon={<KeyRoundedIcon />}
              onClick={() => onRole(m.role)}
              sx={{ flexShrink: 0 }}
            >
              {tr("Hand over key")}
            </Button>
          </Tooltip>
        ) : (
          <RoleMenuButton
            value={m.role}
            onChange={onRole}
            onRemove={() => setConfirmRemove(true)}
            removeLabel={me ? tr("leave vault") : tr("remove access")}
          />
        )
      ) : (
        <Tooltip
          title={
            onlyManager && manager
              ? tr("The only manager — add another before changing this")
              : m.pending
                ? tr("Waiting for a manager to hand over the key")
                : tr(vaultRoleHint[m.role])
          }
        >
          <Typography variant="body2" color="text.secondary" sx={{ flexShrink: 0, px: 0.75 }}>
            {tr(vaultRoleLabel[m.role])}
          </Typography>
        </Tooltip>
      )}
      <ConfirmDialog
        open={confirmRemove}
        title={me ? tr("Leave this vault?") : tr("Remove {name}?", { name })}
        confirmLabel={me ? tr("Leave") : tr("Remove")}
        danger
        onCancel={() => setConfirmRemove(false)}
        onConfirm={() => {
          setConfirmRemove(false);
          onRemove();
        }}
      >
        {me
          ? tr("The vault disappears from your devices. Another manager can let you back in.")
          : tr(
              "They can no longer open the vault. Its key is rotated so a copy they may still hold is useless.",
            )}
        <OrphanedGroupsWarning
          vaultIds={[vaultId]}
          userId={m.user_id}
          me={me}
          open={confirmRemove}
        />
      </ConfirmDialog>
    </Box>
  );
}

/* ------------------------------------------------------------- new vault */

function NewVaultPanel({
  teams,
  initialTeamId,
  myId,
  onClose,
  onCreated,
}: {
  teams: Team[];
  initialTeamId: Uuid | null;
  myId: Uuid | null;
  onClose: () => void;
  onCreated: () => void;
}) {
  const snackbar = useSnackbar();
  const invalidate = useInvalidateTeam();
  const me = useAccount().data?.account ?? null;
  const [teamId, setTeamId] = useState<Uuid | null>(
    teams.find((t) => t.id === initialTeamId)?.id ?? teams[0]?.id ?? null,
  );
  const [name, setName] = useState("");
  const [access, setAccess] = useState<Map<Uuid, VaultRole>>(new Map());
  const members = useTeamMembers(teamId);
  const team = teams.find((t) => t.id === teamId) ?? null;

  const create = useMutation({
    mutationFn: () => {
      if (!teamId) throw new Error(tr("Pick a team"));
      const list: VaultAccess[] = [...access].map(([userId, role]) => ({ userId, role }));
      return ipc.teamVaultCreate(teamId, name.trim(), list);
    },
    onSuccess: () => {
      invalidate();
      snackbar.notify(tr("{trim} created", { trim: name.trim() }));
      onCreated();
    },
    onError: (e) => snackbar.error(errorMessage(e)),
  });

  if (teams.length === 0) {
    return (
      <SidePanel title={tr("New vault")} onClose={onClose}>
        <Alert severity="info">
          {tr("Shared vaults belong to a team. Create one under Settings → Team first.")}
        </Alert>
        <Button variant="tonal" onClick={() => goToSettings("team")}>
          {tr("Go to Team")}
        </Button>
      </SidePanel>
    );
  }

  const others: TeamMember[] = (members.data ?? []).filter((m) => m.user_id !== myId);

  return (
    <SidePanel
      title={tr("New vault")}
      subtitle={team ? tr("In {name}", { name: team.name }) : undefined}
      onClose={onClose}
      footer={
        <>
          <Button color="inherit" onClick={onClose} disabled={create.isPending}>
            {tr("Cancel")}
          </Button>
          <Button
            variant="contained"
            disabled={!name.trim() || !teamId || create.isPending}
            onClick={() => create.mutate()}
          >
            {create.isPending ? tr("Creating…") : tr("Create vault")}
          </Button>
        </>
      }
    >
      <SectionCard sx={{ flexDirection: "row", alignItems: "center", gap: 1.5 }}>
        <IconTile tone="accent" size={32}>
          <GroupsOutlinedIcon fontSize="small" />
        </IconTile>
        <TextField
          autoFocus
          fullWidth
          size="small"
          value={name}
          placeholder={tr("Vault name")}
          onChange={(e) => setName(e.target.value)}
        />
      </SectionCard>
      {teams.length > 1 && (
        <SectionCard>
          <Field label={tr("Team")}>
            <TextField
              select
              fullWidth
              value={teamId ?? ""}
              onChange={(e) => {
                setTeamId(e.target.value);
                setAccess(new Map());
              }}
            >
              {teams.map((t) => (
                <MenuItem key={t.id} value={t.id}>
                  {t.name}
                </MenuItem>
              ))}
            </TextField>
          </Field>
        </SectionCard>
      )}
      <SectionCard title={tr("People with access to this vault")}>
        {members.isPending ? (
          <Loading pt={1} />
        ) : (
          <Stack spacing={0.5}>
            {others.length === 0 ? (
              <Typography variant="caption" color="text.secondary" sx={{ px: 0.5 }}>
                {tr("Nobody else in {team} yet — invite people from the Team page.", {
                  team: team?.name ?? tr("the team"),
                })}
              </Typography>
            ) : (
              <MemberPicker
                candidates={others.filter((m) => !access.has(m.user_id))}
                onPick={(m) => {
                  const next = new Map(access);
                  next.set(m.user_id, "editor");
                  setAccess(next);
                }}
              />
            )}
            <Box sx={{ display: "flex", alignItems: "center", gap: 1, px: 0.5, minHeight: 40 }}>
              <PersonAvatar
                size={28}
                seed={me?.email}
                label={me ? initialsOf(null, me.email) : ""}
                kind={me ? "account" : "guest"}
                userId={me?.userId}
                avatar={me?.avatar}
              />
              <Box sx={{ flex: 1, minWidth: 0, display: "flex", alignItems: "center", gap: 0.75 }}>
                <Typography variant="body2" noWrap sx={{ minWidth: 0 }}>
                  {me?.displayName ?? me?.email ?? tr("You")}
                </Typography>
                <YouChip />
                <ManagerCrown title={tr("You manage this vault")} />
              </Box>
              <Typography variant="body2" color="text.secondary" sx={{ px: 0.75 }}>
                {tr("can manage")}
              </Typography>
            </Box>
            {others
              .filter((m) => access.has(m.user_id))
              .map((m) => (
                <Box
                  key={m.user_id}
                  sx={{ display: "flex", alignItems: "center", gap: 1, px: 0.5, minHeight: 40 }}
                >
                  <PersonAvatar
                    size={28}
                    seed={m.email}
                    label={initialsOf(null, m.email)}
                    userId={m.user_id}
                    avatar={m.avatar}
                  />
                  <Typography variant="body2" noWrap sx={{ flex: 1, minWidth: 0 }}>
                    {m.display_name ?? m.email}
                  </Typography>
                  <RoleMenuButton
                    value={access.get(m.user_id) ?? null}
                    onChange={(r) => {
                      const next = new Map(access);
                      next.set(m.user_id, r);
                      setAccess(next);
                    }}
                    onRemove={() => {
                      const next = new Map(access);
                      next.delete(m.user_id);
                      setAccess(next);
                    }}
                  />
                </Box>
              ))}
          </Stack>
        )}
        <Typography variant="caption" color="text.secondary">
          {tr(
            "The vault key is sealed to each listed account on this device; you can change access later.",
          )}
        </Typography>
      </SectionCard>
    </SidePanel>
  );
}
