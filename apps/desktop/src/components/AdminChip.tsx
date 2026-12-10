import { Chip } from "@mui/material";
import AdminPanelSettingsRoundedIcon from "@mui/icons-material/AdminPanelSettingsRounded";
import type { OpenTarget } from "@/ipc/types";
import { tr } from "@/i18n";

/** The session logs in with the host's admin credential ("Connect as admin"). */
export function isAdminTarget(t: OpenTarget | null | undefined): boolean {
  return t?.kind === "host" && t.admin === true;
}

/** Red "Admin" chip on admin sessions (tabs, tiles, the Sessions list) and admin credentials. */
export function AdminChip() {
  return (
    <Chip
      size="small"
      color="error"
      icon={<AdminPanelSettingsRoundedIcon />}
      label={tr("Admin")}
      sx={{
        height: 18,
        fontSize: 11,
        fontWeight: 600,
        flexShrink: 0,
        "& .MuiChip-icon": { fontSize: 13, ml: 0.5 },
      }}
    />
  );
}
