# Install Labterm Web as an app

Labterm Web can be installed like an app: it gets its own window and icon, and the
browser's own tab bar and many of its shortcuts are out of the terminal's way.

- **Chrome and Edge (desktop):** open Labterm Web, then the install icon at the right of
  the address bar, or the menu → *Cast, save and share* → *Install page as app* (Chrome) or
  *Apps* → *Install this site as an app* (Edge).
- **Chrome on Android:** menu → *Add to home screen* → *Install*.
- **Safari on iPhone and iPad:** the Share button → *Add to Home Screen*.

## What installing changes, and what it doesn't

The installed app is the same page: the same service worker loads the same signed release,
checks the manifest's signature and every file's hash on every start, and refuses a tampered
build exactly as in a tab. Installing keeps no copy of its own. The web app manifest
(`app.webmanifest`) and the icons are part of the signed release, so they are checked and
served like every other file.

Keyboard shortcuts that the browser keeps for itself in any window (for example closing the
window) still go to the browser. Removing the app keeps the encrypted vault in the
browser's storage for this site unless you choose to clear the site's data too.
