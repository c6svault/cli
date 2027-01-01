#!/bin/sh
set -eu

repository_root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
install_directory=${C6S_INSTALL_DIR:-"${HOME:?}/.local/bin"}
case "$install_directory" in
  /*) ;;
  *) echo "error: development install directory must be absolute" >&2; exit 1 ;;
esac
version="dev+$(git -C "$repository_root" rev-parse --short=12 HEAD)"
if [ -n "$(git -C "$repository_root" status --porcelain)" ]; then
  version="$version.dirty"
fi
host_os=$(go env GOHOSTOS)
host_arch=$(go env GOHOSTARCH)
case "$host_os/$host_arch" in
  linux/amd64|linux/arm64) cgo_enabled=0 ;;
  darwin/amd64|darwin/arm64) cgo_enabled=1 ;;
  *) echo "error: unsupported development host $host_os/$host_arch" >&2; exit 1 ;;
esac
temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/c6s-dev.XXXXXX")
temporary_binary=""
trap 'rm -rf "$temporary_directory"; if [ -n "$temporary_binary" ]; then rm -f "$temporary_binary"; fi' EXIT INT TERM HUP

(
  cd "$repository_root"
  CGO_ENABLED="$cgo_enabled" GOOS="$host_os" GOARCH="$host_arch" go build \
    -trimpath \
    -ldflags "-X main.version=$version -X main.channel=dev" \
    -o "$temporary_directory/c6s-dev" \
    ./cmd/c6s
)
chmod 0755 "$temporary_directory/c6s-dev"
"$temporary_directory/c6s-dev" channel | grep -qx dev
if [ -L "$install_directory" ] || [ -L "$install_directory/c6s-dev" ] ||
   { [ -e "$install_directory/c6s-dev" ] && [ ! -f "$install_directory/c6s-dev" ]; }; then
  echo "error: development install destination must be a regular file in a directory" >&2
  exit 1
fi
mkdir -p "$install_directory"
license_directory="${XDG_DATA_HOME:-${HOME:?}/.local/share}/c6s/c6s-dev"
if [ -L "$license_directory" ]; then
  echo "error: development notice directory must not be a symlink" >&2
  exit 1
fi
mkdir -p "$license_directory"
for notice in LICENSE THIRD_PARTY_NOTICES.md; do
  if [ -L "$license_directory/$notice" ]; then
    echo "error: development notice destination must not be a symlink" >&2
    exit 1
  fi
  cp "$repository_root/$notice" "$license_directory/$notice"
done
temporary_binary=$(mktemp "$install_directory/.c6s-dev.XXXXXXXX")
install -m 0755 "$temporary_directory/c6s-dev" "$temporary_binary"
mv -f "$temporary_binary" "$install_directory/c6s-dev"
temporary_binary=""
"$install_directory/c6s-dev" channel | grep -qx dev

echo "Installed c6s-dev $version ($host_os/$host_arch) to $install_directory/c6s-dev"
echo "License notices: $license_directory"
