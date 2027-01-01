#!/bin/sh
set -eu

repository_root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT INT TERM HUP

release_root="$test_root/public/releases/download/v0.0.0-test"
latest_root="$test_root/public/releases/latest/download"
mkdir -p "$release_root" "$latest_root" "$test_root/home"

C6S_ALLOW_UNSIGNED_TEST_RELEASE=1 \
  "$repository_root/scripts/package-release.sh" v0.0.0-test "$release_root"
cp "$release_root"/* "$latest_root/"

HOME="$test_root/home" \
C6S_VERSION=v0.0.0-test \
C6S_RELEASE_BASE_URL="file://$test_root/public" \
sh "$repository_root/install.sh"

test "$("$test_root/home/.local/bin/c6s" version)" = "c6s v0.0.0-test"
test -f "$test_root/home/.local/share/c6s/c6s/LICENSE"
test -f "$test_root/home/.local/share/c6s/c6s/THIRD_PARTY_NOTICES.md"

custom_bin="$test_root/custom-bin"
HOME="$test_root/home" \
C6S_INSTALL_DIR="$custom_bin" \
C6S_RELEASE_BASE_URL="file://$test_root/public" \
sh "$repository_root/install.sh"

test "$("$custom_bin/c6s" version)" = "c6s v0.0.0-test"

beta_root="$test_root/public/releases/download/v0.0.0-beta.1"
mkdir -p "$beta_root"
C6S_ALLOW_UNSIGNED_TEST_RELEASE=1 \
  "$repository_root/scripts/package-release.sh" v0.0.0-beta.1 "$beta_root"
HOME="$test_root/home" \
C6S_CHANNEL=beta \
C6S_VERSION=v0.0.0-beta.1 \
C6S_RELEASE_BASE_URL="file://$test_root/public" \
sh "$repository_root/install.sh"
test "$("$test_root/home/.local/bin/c6s-beta" channel)" = "beta"
test -f "$test_root/home/.local/share/c6s/c6s-beta/LICENSE"
test -f "$test_root/home/.local/share/c6s/c6s-beta/THIRD_PARTY_NOTICES.md"
echo "c6s installer contract passed"
