#!/usr/bin/env bash
# Builds the embedded VPN client for the desktop app into this directory.
#   vpn/build.sh                         this machine
#   vpn/build.sh x86_64-apple-darwin     a Rust target (macOS cross-arch)
#   vpn/build.sh x86_64-pc-windows-msvc  Windows (on Windows, or from Linux
#                                        with gcc-mingw-w64-x86-64)
# Needs Go (version from crates/labterm-netbird/go/go.mod) and a C compiler
# (on Windows a MinGW-w64 gcc: cgo cannot use MSVC).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
go_dir="$(cd "$here/../../../../crates/labterm-netbird/go" && pwd)"
target="${1:-}"

case "$(uname -s)" in
  Linux) lib=liblabterm_netbird.so ;;
  Darwin) lib=liblabterm_netbird.dylib ;;
  MINGW* | MSYS* | CYGWIN*) lib=labterm_netbird.dll ;;
  *) echo "no VPN client build for $(uname -s) yet" >&2; exit 1 ;;
esac

case "$target" in
  "") ;;
  x86_64-pc-windows-msvc | x86_64-pc-windows-gnu)
    lib=labterm_netbird.dll
    export GOOS=windows GOARCH=amd64
    # Cross-building from Linux needs the MinGW compiler by its full name.
    [ "$(uname -s)" = Linux ] && export CC="${CC:-x86_64-w64-mingw32-gcc}"
    ;;
  x86_64-apple-darwin) export GOARCH=amd64 CC="clang -arch x86_64" ;;
  aarch64-apple-darwin) export GOARCH=arm64 CC="clang -arch arm64" ;;
  x86_64-unknown-linux-gnu) export GOARCH=amd64 ;;
  aarch64-unknown-linux-gnu) export GOARCH=arm64 ;;
  *) echo "unsupported target $target" >&2; exit 1 ;;
esac

export CGO_ENABLED=1
if [ "$lib" = labterm_netbird.dll ] && ! command -v "${CC:-gcc}" >/dev/null; then
  echo "cgo needs a MinGW-w64 gcc (${CC:-gcc}) on the PATH" >&2
  exit 1
fi
# The same minimum as the app (tauri.macos.conf.json), so the linker does not warn.
[ "$(uname -s)" = Darwin ] && export MACOSX_DEPLOYMENT_TARGET=11.0

cd "$go_dir"
# ts_omit_logtail: Tailscale (tsnet) without its log uploader.
go build -buildmode=c-shared -trimpath -tags ts_omit_logtail -ldflags="-s -w" -o "$here/$lib" .
rm -f "$here/${lib%.*}.h"
if [ "$(uname -s)" = Darwin ]; then
  # Loaded by path; the install name only has to be relative to the app.
  install_name_tool -id "@rpath/$lib" "$here/$lib"
fi
echo "$here/$lib"
