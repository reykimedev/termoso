// The local shell profiles as last loaded, for code that runs outside React
// (tab titles before a session starts). Kept apart from `localProfiles.tsx` so
// the terminal store can read it without importing the store back.

import type { LocalProfiles } from "@/ipc/types";

let cached: LocalProfiles | null = null;

export const cachedLocalProfiles = (): LocalProfiles | null => cached;

export function setCachedLocalProfiles(list: LocalProfiles) {
  cached = list;
}
