#!/bin/sh
# c6s installer — checksum-verified Apple Silicon macOS installation.
#
#   curl -fsSL https://c6svault.com/install.sh | sh
#
# Re-running this command replaces the local binary with the latest release.
#
# Configuration:
#   C6S_VERSION           Pin a tag such as v0.1.1 instead of latest.
#   C6S_CHANNEL           Install stable (default) or beta.
#   C6S_INSTALL_DIR       Destination directory; defaults to $HOME/.local/bin.
#   C6S_RELEASE_BASE_URL  Release repository base; tests may use a local fixture.

set -eu

C6S_VERSION="${C6S_VERSION:-}"
C6S_CHANNEL="${C6S_CHANNEL:-stable}"
C6S_INSTALL_DIR="${C6S_INSTALL_DIR:-${HOME:?}/.local/bin}"
C6S_RELEASE_BASE_URL="${C6S_RELEASE_BASE_URL:-https://github.com/c6svault/cli}"

fail() {
    echo "error: $*" >&2
    exit 1
}

case "$C6S_CHANNEL" in
    stable) binary_name=c6s ;;
    beta) binary_name=c6s-beta ;;
    *) fail "C6S_CHANNEL must be stable or beta" ;;
esac

if [ "$C6S_CHANNEL" = beta ] && [ -z "$C6S_VERSION" ]; then
    fail "C6S_VERSION is required for beta installations"
fi
if [ "$C6S_CHANNEL" = beta ]; then
    case "$C6S_VERSION" in *-beta.*) ;; *) fail "beta versions must look like v0.2.0-beta.1" ;; esac
fi

[ "$(uname -s)" = "Darwin" ] || \
    fail "c6s currently publishes only an Apple Silicon macOS build"
[ "$(uname -m)" = "arm64" ] || \
    fail "c6s currently publishes only an Apple Silicon macOS build"

download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$1" -o "$2" || fail "failed to download $1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1" || fail "failed to download $1"
    else
        fail "curl or wget is required"
    fi
}

if [ -z "$C6S_VERSION" ]; then
    release_url="$C6S_RELEASE_BASE_URL/releases/latest/download"
elif printf '%s\n' "$C6S_VERSION" | \
    grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z][0-9A-Za-z.-]*)?$'; then
    release_url="$C6S_RELEASE_BASE_URL/releases/download/$C6S_VERSION"
else
    fail "C6S_VERSION must look like v0.1.1"
fi

temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/c6s-install.XXXXXX")
temporary_binary=""
trap 'rm -rf "$temporary_directory" "$temporary_binary"' EXIT INT TERM HUP

download "$release_url/checksums.txt" "$temporary_directory/checksums.txt"

if [ -n "$C6S_VERSION" ]; then
    archive_name="${binary_name}_${C6S_VERSION}_darwin_arm64.tar.gz"
    checksum_line=$(grep -F "  $archive_name" "$temporary_directory/checksums.txt" || true)
else
    checksum_line=$(grep -E "  ${binary_name}_v[0-9]+\\.[0-9]+\\.[0-9]+[^ ]*_darwin_arm64\\.tar\\.gz$" \
        "$temporary_directory/checksums.txt" || true)
    [ "$(printf '%s\n' "$checksum_line" | grep -c .)" -eq 1 ] || \
        fail "the latest release must contain exactly one Apple Silicon archive"
    archive_name=$(printf '%s\n' "$checksum_line" | awk '{print $2}')
fi

[ -n "$checksum_line" ] || fail "checksum entry for the c6s archive is missing"
expected_checksum=$(printf '%s\n' "$checksum_line" | awk '{print $1}')
case "$expected_checksum" in
    *[!0-9a-fA-F]* | "") fail "the c6s archive checksum is malformed" ;;
esac
[ "${#expected_checksum}" -eq 64 ] || fail "the c6s archive checksum is malformed"

download "$release_url/$archive_name" "$temporary_directory/$archive_name"
printf '%s  %s\n' "$expected_checksum" "$archive_name" >"$temporary_directory/target.sha256"
if command -v shasum >/dev/null 2>&1; then
    (cd "$temporary_directory" && shasum -a 256 -c target.sha256 >/dev/null) || \
        fail "checksum verification failed for $archive_name"
elif command -v sha256sum >/dev/null 2>&1; then
    (cd "$temporary_directory" && sha256sum -c target.sha256 >/dev/null) || \
        fail "checksum verification failed for $archive_name"
else
    fail "shasum or sha256sum is required"
fi

[ "$(tar -tzf "$temporary_directory/$archive_name" | LC_ALL=C sort | tr '\n' ' ')" = \
    "LICENSE THIRD_PARTY_NOTICES.md $binary_name " ] || \
    fail "the c6s archive has an unexpected layout"
tar -xzf "$temporary_directory/$archive_name" -C "$temporary_directory" || \
    fail "failed to extract $archive_name"
[ -f "$temporary_directory/$binary_name" ] && [ ! -L "$temporary_directory/$binary_name" ] || \
    fail "the c6s archive does not contain a regular executable"

mkdir -p "$C6S_INSTALL_DIR" || fail "cannot create $C6S_INSTALL_DIR"
[ -w "$C6S_INSTALL_DIR" ] || fail "$C6S_INSTALL_DIR is not writable"
install_path="$C6S_INSTALL_DIR/$binary_name"
temporary_binary="$C6S_INSTALL_DIR/.$binary_name.$$.tmp"
cp "$temporary_directory/$binary_name" "$temporary_binary" || fail "cannot write to $C6S_INSTALL_DIR"
chmod 0755 "$temporary_binary"
mv -f "$temporary_binary" "$install_path" || fail "cannot replace $install_path"
temporary_binary=""

license_directory="${XDG_DATA_HOME:-${HOME:?}/.local/share}/c6s/$binary_name"
mkdir -p "$license_directory" || fail "cannot create $license_directory"
cp "$temporary_directory/LICENSE" "$temporary_directory/THIRD_PARTY_NOTICES.md" \
    "$license_directory/" || fail "cannot install c6s license notices"

installed_version=$($install_path version) || fail "the installed c6s binary cannot run"
echo "Installed $installed_version to $install_path"
echo "License notices: $license_directory"

case ":${PATH:-}:" in
    *":$C6S_INSTALL_DIR:"*) ;;
    *) echo "Add $C6S_INSTALL_DIR to PATH: export PATH=\"$C6S_INSTALL_DIR:\$PATH\"" >&2 ;;
esac
