// Local shell profiles (Command Prompt, PowerShell, WSL distros, your own):
// the list every menu shows and the helpers that open one. The profiles are
// built in Rust (`labterm_core::local_profiles`) and kept per device in the
// settings. Labterm Web has no local shells: its list is empty, so every
// profile menu and tile disappears there.

import { useQuery } from "@tanstack/react-query";
import type { SxProps, Theme } from "@mui/material";
import type { SvgIconProps } from "@mui/material/SvgIcon";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import * as ipc from "@/ipc/commands";
import type { LocalProfile, LocalProfiles, OpenTarget } from "@/ipc/types";
import { IconTile } from "@/components/ui";
import { HostGlyph, hasHostLook, hostIcon } from "@/hosts/HostAvatar";
import { openTerminal, type OpenOptions } from "./store";
import { setCachedLocalProfiles } from "./localProfileCache";
import { sizes } from "@/theme/theme";

export const LOCAL_PROFILES_KEY = ["localProfiles"] as const;

/** Fetch the profiles (and remember them for code outside React). */
export async function loadLocalProfiles(refresh = false): Promise<LocalProfiles> {
  const list = await ipc.localProfiles(refresh);
  setCachedLocalProfiles(list);
  return list;
}

/** Profiles for menus; `refresh` scans the machine again (settings page). */
export function useLocalProfiles(refresh = false) {
  return useQuery({
    queryKey: [...LOCAL_PROFILES_KEY, refresh],
    queryFn: () => loadLocalProfiles(refresh),
    staleTime: refresh ? 0 : 60_000,
  });
}

/** Profiles shown in menus, in order. Hidden ones are left out. */
export const visibleProfiles = (list: LocalProfiles | null | undefined): LocalProfile[] =>
  list?.profiles.filter((p) => !p.hidden) ?? [];

/** The profile a local session was opened with (the default one when it named none). */
export function useProfileOf(target: OpenTarget | null | undefined): LocalProfile | undefined {
  const list = useLocalProfiles().data;
  if (target?.kind !== "local" || !list) return undefined;
  const id = target.profile ?? list.defaultId;
  return list.profiles.find((p) => p.id === id);
}

/** Open a local terminal with a profile; `null` = the default profile. */
export function openLocalProfile(profile: string | null = null, opts: OpenOptions = {}) {
  return openTerminal({ kind: "local", profile }, opts);
}

/** Open the n-th visible profile (1-based), as Ctrl+Shift+1…9 do. */
export async function openLocalProfileAt(n: number) {
  const visible = visibleProfiles(await loadLocalProfiles());
  const profile = visible[n - 1];
  if (profile) openLocalProfile(profile.id);
}

/** Find a profile by id or by name (case does not matter), as `labterm local --profile` does. */
export function findLocalProfile(list: LocalProfiles, idOrName: string): LocalProfile | undefined {
  const want = idOrName.trim().toLowerCase();
  return (
    list.profiles.find((p) => p.id === idOrName.trim()) ??
    list.profiles.find((p) => p.name.trim().toLowerCase() === want)
  );
}

/** A profile's glyph: the picked icon, else the one its OS hint names, else a terminal. */
export function LocalProfileGlyph({
  profile,
  ...props
}: { profile: Pick<LocalProfile, "icon" | "osHint"> | null | undefined } & SvgIconProps) {
  return (
    <HostGlyph
      osName={profile?.osHint ?? null}
      icon={profile?.icon ?? null}
      protocol="local"
      {...props}
    />
  );
}

/** A profile's tile, coloured like a host tile. */
export function LocalProfileAvatar({
  profile,
  size = sizes.tile,
  sx,
}: {
  profile: Pick<LocalProfile, "icon" | "osHint" | "color"> | null | undefined;
  size?: number;
  sx?: SxProps<Theme>;
}) {
  const icon = profile ? hostIcon({ icon: profile.icon, osName: profile.osHint }) : null;
  return (
    <IconTile size={size} color={profile?.color ?? icon?.color} sx={sx}>
      <LocalProfileGlyph profile={profile} sx={{ fontSize: Math.round(size * 0.6) }} />
    </IconTile>
  );
}

/** Small icon for a local session's tab: the profile's tile when it has a look, else a terminal. */
export function LocalTabIcon({
  profile,
  size = 18,
}: {
  profile: LocalProfile | undefined;
  size?: number;
}) {
  const look =
    profile && hasHostLook({ icon: profile.icon, osName: profile.osHint, color: profile.color });
  if (!look) return <TerminalRoundedIcon sx={{ fontSize: size - 2 }} />;
  return <LocalProfileAvatar profile={profile} size={size} sx={{ borderRadius: "5px" }} />;
}
