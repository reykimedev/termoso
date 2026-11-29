# Embedded VPN client

`build.sh` puts the embedded NetBird client (`crates/labterm-netbird/go`, a Go
c-shared library) here before the desktop app is bundled:

- Linux: `liblabterm_netbird.so`, bundled as a resource (`tauri.linux.conf.json`).
- macOS: `liblabterm_netbird.dylib`, bundled into `Contents/Frameworks` and
  signed with the app (`tauri.macos.conf.json`).
- Windows: `labterm_netbird.dll`, bundled as a resource
  (`tauri.windows.conf.json`). Go's cgo needs a MinGW-w64 gcc: it is on the
  PATH of GitHub's Windows runners; elsewhere install it (MSYS2, or
  `gcc-mingw-w64-x86-64` to cross-build from Linux). Windows on Arm has no
  build yet.

The app loads it (`dlopen`, on Windows `LoadLibraryExW`) the first time a host
uses a VPN network, so the Go runtime only starts when it is needed. Without
it, the VPN Networks page says they are not available in this build.

For `npm run tauri dev`, run `./build.sh` once; or point
`LABTERM_VPN_LIBRARY` at a library built elsewhere.
