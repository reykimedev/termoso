// The ▾ next to the tab bar's + button: a menu of local shell profiles, like
// Windows Terminal's. Hidden when there are no profiles (Labterm Web).

import { useState } from "react";
import {
  Divider,
  IconButton,
  ListItemIcon,
  ListItemText,
  Menu,
  MenuItem,
  Tooltip,
  Typography,
} from "@mui/material";
import ExpandMoreRoundedIcon from "@mui/icons-material/ExpandMoreRounded";
import SettingsRoundedIcon from "@mui/icons-material/SettingsRounded";
import { goToSettings } from "@/app/navigation";
import { formatChord } from "@/app/keymap";
import { tr } from "@/i18n";
import {
  LocalProfileAvatar,
  openLocalProfile,
  useLocalProfiles,
  visibleProfiles,
} from "./localProfiles";

/** `Ctrl+Shift+3` (⌘⇧3 on macOS) for the n-th profile, 1 … 9. */
export const profileShortcut = (n: number) =>
  n >= 1 && n <= 9 ? formatChord(`ctrl+shift+${n}`) : "";

export function LocalProfileMenuButton() {
  const profiles = useLocalProfiles();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const visible = visibleProfiles(profiles.data);
  if (visible.length === 0) return null;
  const close = () => setAnchor(null);
  return (
    <>
      <Tooltip title={tr("New local terminal with…")}>
        <IconButton
          onClick={(e) => setAnchor(e.currentTarget)}
          sx={{ width: 20, height: 28, borderRadius: 1, ml: -0.5 }}
          aria-label={tr("New local terminal with…")}
          aria-haspopup="menu"
        >
          <ExpandMoreRoundedIcon sx={{ fontSize: 16 }} />
        </IconButton>
      </Tooltip>
      <Menu
        open={!!anchor}
        anchorEl={anchor}
        onClose={close}
        slotProps={{ paper: { sx: { minWidth: 240 } } }}
      >
        {visible.map((p, i) => (
          <MenuItem
            key={p.id}
            onClick={() => {
              close();
              openLocalProfile(p.id);
            }}
          >
            <ListItemIcon>
              <LocalProfileAvatar profile={p} size={22} />
            </ListItemIcon>
            <ListItemText
              primary={p.name}
              secondary={p.id === profiles.data?.defaultId ? tr("Default") : undefined}
            />
            <Typography variant="caption" color="text.secondary" sx={{ ml: 2 }}>
              {profileShortcut(i + 1)}
            </Typography>
          </MenuItem>
        ))}
        <Divider />
        <MenuItem
          onClick={() => {
            close();
            goToSettings("terminal");
          }}
        >
          <ListItemIcon>
            <SettingsRoundedIcon fontSize="small" />
          </ListItemIcon>
          <ListItemText primary={tr("Shell profiles…")} />
        </MenuItem>
      </Menu>
    </>
  );
}
