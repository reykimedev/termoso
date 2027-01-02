# Local shell profiles

Labterm opens local shells next to host sessions, so it can replace Windows Terminal: Command
Prompt, PowerShell, every WSL distro and Git Bash, each as a **profile** (issue #581).

## Clients

| Client | Local shell profiles |
| --- | --- |
| Desktop (Windows, Linux, macOS) | Yes (step 1) |
| Android | Next step: the Android shell, the Linux environments, custom commands |
| Labterm Web | No: a browser cannot start programs on the computer (Mike, 2026-12-21) |
| iOS | No: iOS apps may not start other processes (Mike, 2026-12-21) |

## Where the code is

| Part | File |
| --- | --- |
| Profile type, detection, merge, validation | `crates/labterm-core/src/local_profiles.rs` |
| PTY (unchanged) | `crates/labterm-core/src/pty.rs` |
| Detection cache, `local_profiles` command, starting directory expansion | `apps/desktop/src-tauri/src/local_profiles.rs` |
| Stored settings `localProfiles`, `defaultLocalProfile` | `apps/desktop/src-tauri/src/state.rs` |
| Opening a profile: `OpenTarget::Local { profile }` | `apps/desktop/src-tauri/src/sessions.rs` |
| `labterm local --profile NAME` | `apps/desktop/src-tauri/src/cli.rs`, `apps/desktop/src/app/deepLinks.ts` |
| Hooks, icons, open helpers | `apps/desktop/src/terminal/localProfiles.tsx` |
| ▾ menu next to + | `apps/desktop/src/terminal/LocalProfileMenu.tsx` |
| Settings list and editor | `apps/desktop/src/settings/LocalProfilesCard.tsx` |
| Ctrl+Shift+1 … 9 | `profileDigit` in `apps/desktop/src/app/shortcuts.ts` |

## Rules

- **Detected** profiles (`detected:<what>` ids) are found on every scan: `powershell`, `pwsh`,
  `cmd`, `wsl:<distro>`, `git-bash` on Windows, `shell:<path>` elsewhere. The user can rename,
  restyle, hide and reorder them and set a starting directory and environment; the command always
  comes from detection, and they cannot be deleted. A detected profile that is gone from the
  machine drops out of the list.
- **Custom** profiles have a UUID id and are the user's own.
- The stored list keeps the user's order. `merge` adds newly detected profiles at the end.
- The **default** is `defaultLocalProfile`; when empty or gone, the first visible profile.
- **Per device**: profiles live in the desktop settings (the local database) and are never synced,
  because program paths and WSL distros differ between computers (Mike, 2026-12-21).
- **Old setting**: the single `localShell` command from before profiles shows up as the custom
  profile `custom:local-shell`, the default until the user picks another. Saving profiles in
  Settings clears `localShell`.
- A tab, a split or a saved workspace stores the profile id in its target. If that profile is
  gone, the default opens.
- Scanning runs `wsl.exe -l -q`, which can take seconds while WSL starts. The result is cached;
  only the settings page asks for a fresh scan.

## Later steps

Per-profile theme, font and size (Mike, 2026-12-21: later); PowerShell prompt marks (OSC 133) for
autocomplete; a bundled newer ConPTY; making Labterm the Windows default terminal; an Explorer
"Open in Labterm" entry.
