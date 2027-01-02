// Settings > Terminal > Local shell profiles: the list behind the tab bar's
// ▾ menu, Ctrl+Shift+1…9 and "New local terminal". Detected profiles
// (PowerShell, Command Prompt, WSL distros, Git Bash, /etc/shells) come from
// this machine; custom ones are the user's. Everything here stays on this
// device.

import { useState } from "react";
import {
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import ArrowDownwardRoundedIcon from "@mui/icons-material/ArrowDownwardRounded";
import ArrowUpwardRoundedIcon from "@mui/icons-material/ArrowUpwardRounded";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import EditRoundedIcon from "@mui/icons-material/EditRounded";
import StarOutlineRoundedIcon from "@mui/icons-material/StarOutlineRounded";
import StarRoundedIcon from "@mui/icons-material/StarRounded";
import VisibilityOffRoundedIcon from "@mui/icons-material/VisibilityOffRounded";
import VisibilityRoundedIcon from "@mui/icons-material/VisibilityRounded";
import { Loading, SectionCard } from "@/components/ui";
import { IconPicker } from "@/hosts/IconPicker";
import type { LocalProfile, LocalProfiles, Settings } from "@/ipc/types";
import { errorMessage } from "@/ipc/types";
import {
  LocalProfileAvatar,
  LocalProfileGlyph,
  openLocalProfile,
  useLocalProfiles,
} from "@/terminal/localProfiles";
import { profileShortcut } from "@/terminal/LocalProfileMenu";
import { monoFontFamily } from "@/theme/theme";
import { tr } from "@/i18n";

const blankProfile = (): LocalProfile => ({
  id: crypto.randomUUID(),
  name: "",
  command: "",
  cwd: "",
  env: [],
  icon: null,
  color: null,
  hidden: false,
  detected: false,
  osHint: null,
});

// Labterm Web runs in a browser, which cannot start programs on the computer.
const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

export function LocalProfilesCard({ update }: { update: (patch: Partial<Settings>) => void }) {
  if (IS_WEB) return null;
  return <ProfilesCard update={update} />;
}

function ProfilesCard({ update }: { update: (patch: Partial<Settings>) => void }) {
  // `true`: scan the machine again, so a WSL distro installed a minute ago shows up.
  const query = useLocalProfiles(true);
  const [editing, setEditing] = useState<{ profile: LocalProfile; isNew: boolean } | null>(null);

  const save = (profiles: LocalProfile[], defaultId: string) =>
    // `localShell` was the one shell before profiles; it lives on as a profile now.
    update({ localProfiles: profiles, defaultLocalProfile: defaultId, localShell: "" });

  return (
    <SectionCard
      title={tr("Local shell profiles")}
      description={tr(
        "Shells you can open next to your host sessions: from the ▾ next to + in the tab bar, with Ctrl+Shift+1 to 9 or from the New tab page. Ctrl+L opens the default. Profiles stay on this device.",
      )}
    >
      {query.isPending && <Loading />}
      {query.error && (
        <Typography variant="body2" color="error">
          {errorMessage(query.error)}
        </Typography>
      )}
      {query.data && (
        <ProfileList
          list={query.data}
          onSave={save}
          onEdit={(profile) => setEditing({ profile, isNew: false })}
          onCopy={(profile) =>
            setEditing({
              profile: {
                ...profile,
                id: crypto.randomUUID(),
                name: tr("{name} (copy)", { name: profile.name }),
                detected: false,
                hidden: false,
              },
              isNew: true,
            })
          }
        />
      )}
      <Button
        size="small"
        startIcon={<AddRoundedIcon />}
        onClick={() => setEditing({ profile: blankProfile(), isNew: true })}
        sx={{ alignSelf: "flex-start" }}
        disabled={!query.data}
      >
        {tr("Add profile")}
      </Button>
      {editing && query.data && (
        <ProfileDialog
          initial={editing.profile}
          isNew={editing.isNew}
          onClose={() => setEditing(null)}
          onSave={(p) => {
            const list = query.data;
            const profiles = editing.isNew
              ? [...list.profiles, p]
              : list.profiles.map((x) => (x.id === p.id ? p : x));
            save(profiles, list.defaultId);
            setEditing(null);
          }}
        />
      )}
    </SectionCard>
  );
}

function ProfileList({
  list,
  onSave,
  onEdit,
  onCopy,
}: {
  list: LocalProfiles;
  onSave: (profiles: LocalProfile[], defaultId: string) => void;
  onEdit: (p: LocalProfile) => void;
  onCopy: (p: LocalProfile) => void;
}) {
  const { profiles, defaultId } = list;
  const patch = (id: string, change: Partial<LocalProfile>) =>
    onSave(
      profiles.map((p) => (p.id === id ? { ...p, ...change } : p)),
      defaultId,
    );
  const move = (i: number, by: number) => {
    const next = [...profiles];
    const [item] = next.splice(i, 1);
    if (!item) return;
    next.splice(i + by, 0, item);
    onSave(next, defaultId);
  };
  // Shortcut numbers count visible profiles only, as in the menu.
  let visibleIndex = 0;
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 0.5 }}>
      {profiles.map((p, i) => {
        const isDefault = p.id === defaultId;
        const shortcut = p.hidden ? "" : profileShortcut(++visibleIndex);
        return (
          <Box
            key={p.id}
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 1.25,
              p: 1,
              borderRadius: 2,
              bgcolor: "surface.high",
              opacity: p.hidden ? 0.6 : 1,
            }}
          >
            <LocalProfileAvatar profile={p} size={32} />
            <Box sx={{ minWidth: 0, flex: 1 }}>
              <Box sx={{ display: "flex", alignItems: "center", gap: 0.75 }}>
                <Typography variant="body2" noWrap sx={{ fontWeight: 500 }}>
                  {p.name}
                </Typography>
                {isDefault && <Chip size="small" label={tr("Default")} color="primary" />}
                {p.detected && <Chip size="small" variant="outlined" label={tr("Detected")} />}
                {p.hidden && <Chip size="small" variant="outlined" label={tr("Hidden")} />}
              </Box>
              <Typography
                variant="caption"
                noWrap
                component="div"
                sx={{ color: "text.secondary", fontFamily: monoFontFamily }}
              >
                {p.command || tr("default shell")}
              </Typography>
            </Box>
            {shortcut && (
              <Typography variant="caption" color="text.secondary" sx={{ mr: 0.5 }}>
                {shortcut}
              </Typography>
            )}
            <Tooltip title={tr("Open")}>
              <IconButton size="small" onClick={() => openLocalProfile(p.id)}>
                <LocalProfileGlyph profile={p} fontSize="small" />
              </IconButton>
            </Tooltip>
            <Tooltip title={isDefault ? tr("Default profile") : tr("Make default")}>
              <span>
                <IconButton
                  size="small"
                  disabled={isDefault}
                  onClick={() => onSave(profiles, p.id)}
                  aria-label={tr("Make default")}
                >
                  {isDefault ? (
                    <StarRoundedIcon fontSize="small" />
                  ) : (
                    <StarOutlineRoundedIcon fontSize="small" />
                  )}
                </IconButton>
              </span>
            </Tooltip>
            <Tooltip title={p.hidden ? tr("Show in menus") : tr("Hide from menus")}>
              <IconButton size="small" onClick={() => patch(p.id, { hidden: !p.hidden })}>
                {p.hidden ? (
                  <VisibilityRoundedIcon fontSize="small" />
                ) : (
                  <VisibilityOffRoundedIcon fontSize="small" />
                )}
              </IconButton>
            </Tooltip>
            <Tooltip title={tr("Move up")}>
              <span>
                <IconButton size="small" disabled={i === 0} onClick={() => move(i, -1)}>
                  <ArrowUpwardRoundedIcon fontSize="small" />
                </IconButton>
              </span>
            </Tooltip>
            <Tooltip title={tr("Move down")}>
              <span>
                <IconButton
                  size="small"
                  disabled={i === profiles.length - 1}
                  onClick={() => move(i, 1)}
                >
                  <ArrowDownwardRoundedIcon fontSize="small" />
                </IconButton>
              </span>
            </Tooltip>
            <Tooltip title={tr("Edit")}>
              <IconButton size="small" onClick={() => onEdit(p)}>
                <EditRoundedIcon fontSize="small" />
              </IconButton>
            </Tooltip>
            <Tooltip title={tr("Copy as a new profile")}>
              <IconButton size="small" onClick={() => onCopy(p)}>
                <ContentCopyRoundedIcon fontSize="small" />
              </IconButton>
            </Tooltip>
            <Tooltip
              title={
                p.detected ? tr("Found on this computer: hide it instead") : tr("Delete profile")
              }
            >
              <span>
                <IconButton
                  size="small"
                  disabled={p.detected}
                  onClick={() =>
                    onSave(
                      profiles.filter((x) => x.id !== p.id),
                      isDefault ? "" : defaultId,
                    )
                  }
                >
                  <DeleteOutlineRoundedIcon fontSize="small" />
                </IconButton>
              </span>
            </Tooltip>
          </Box>
        );
      })}
    </Box>
  );
}

function ProfileDialog({
  initial,
  isNew,
  onClose,
  onSave,
}: {
  initial: LocalProfile;
  isNew: boolean;
  onClose: () => void;
  onSave: (p: LocalProfile) => void;
}) {
  const [p, setP] = useState(initial);
  const [envText, setEnvText] = useState(initial.env.join("\n"));
  const env = envText
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
  const badEnv = env.find((l) => !/^[^=\s][^=]*=/.test(l));
  const canSave = p.name.trim() !== "" && !badEnv;
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{isNew ? tr("New shell profile") : tr("Edit shell profile")}</DialogTitle>
      <DialogContent
        sx={{ display: "flex", flexDirection: "column", gap: 2, pt: "8px !important" }}
      >
        <Box sx={{ display: "flex", gap: 1.5, alignItems: "center" }}>
          <IconPicker
            value={p.icon}
            onChange={(icon) => setP({ ...p, icon })}
            color={p.color}
            onColorChange={(color) => setP({ ...p, color })}
            fallback={<LocalProfileGlyph profile={{ icon: null, osHint: p.osHint }} />}
            autoLabel={tr("Automatic")}
          />
          <TextField
            autoFocus
            label={tr("Name")}
            value={p.name}
            onChange={(e) => setP({ ...p, name: e.target.value })}
            sx={{ flex: 1 }}
          />
        </Box>
        <TextField
          label={tr("Command")}
          value={p.command}
          disabled={p.detected}
          onChange={(e) => setP({ ...p, command: e.target.value })}
          placeholder="wsl.exe -d Ubuntu --cd ~"
          helperText={
            p.detected
              ? tr(
                  "Found on this computer, so the command stays as detected. Copy the profile to change it.",
                )
              : tr(
                  'Program and arguments. Quote a path with spaces: "C:\\Program Files\\PowerShell\\7\\pwsh.exe" -NoLogo. Empty = the default shell.',
                )
          }
          slotProps={{ input: { sx: { fontFamily: monoFontFamily } } }}
        />
        <TextField
          label={tr("Starting directory")}
          value={p.cwd}
          onChange={(e) => setP({ ...p, cwd: e.target.value })}
          placeholder="~"
          helperText={tr("Empty = your home folder. ~, %USERPROFILE% and $HOME work.")}
          slotProps={{ input: { sx: { fontFamily: monoFontFamily } } }}
        />
        <TextField
          label={tr("Environment")}
          value={envText}
          onChange={(e) => setEnvText(e.target.value)}
          multiline
          minRows={2}
          placeholder="LANG=en_US.UTF-8"
          error={!!badEnv}
          helperText={
            badEnv
              ? tr("“{line}” is not KEY=value", { line: badEnv })
              : tr("One KEY=value per line, added for this shell only.")
          }
          slotProps={{ input: { sx: { fontFamily: monoFontFamily } } }}
        />
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{tr("Cancel")}</Button>
        <Button
          variant="contained"
          disabled={!canSave}
          onClick={() => onSave({ ...p, name: p.name.trim(), command: p.command.trim(), env })}
        >
          {tr("Save")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
