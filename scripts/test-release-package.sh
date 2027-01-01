#!/bin/sh
set -eu

test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT INT TERM

C6S_ALLOW_UNSIGNED_TEST_RELEASE=1 \
  scripts/package-release.sh v0.0.0-test "$test_root/release"
(
  cd "$test_root/release"
  shasum -a 256 -c checksums.txt
)
mkdir "$test_root/unpacked"
tar -C "$test_root/unpacked" -xzf "$test_root/release/c6s_v0.0.0-test_darwin_arm64.tar.gz"
test -x "$test_root/unpacked/c6s"
test -f "$test_root/unpacked/LICENSE"
test -f "$test_root/unpacked/THIRD_PARTY_NOTICES.md"
test "$("$test_root/unpacked/c6s" version)" = "c6s v0.0.0-test"
test "$(tar -tzf "$test_root/release/c6s_v0.0.0-test_darwin_arm64.tar.gz" | LC_ALL=C sort | tr '\n' ' ')" = "LICENSE THIRD_PARTY_NOTICES.md c6s "
test -f "$test_root/release/install.sh"
sh -n "$test_root/release/install.sh"
mkdir "$test_root/universal unpacked"
tar -C "$test_root/universal unpacked" -xzf "$test_root/release/c6s_v0.0.0-test_darwin_universal.tar.gz"
sh scripts/check-universal-architectures.sh "$test_root/universal unpacked/c6s"
if sh scripts/check-universal-architectures.sh "$test_root/unpacked/c6s" 2>/dev/null; then
  echo "thin CLI unexpectedly passed universal architecture validation" >&2
  exit 1
fi
test -s "$test_root/release/c6s_v0.0.0-test_darwin_arm64.cdx.json"
test -s "$test_root/release/c6s_v0.0.0-test_darwin_amd64.cdx.json"
jq -e '._type == "https://in-toto.io/Statement/v1" and
  .predicateType == "https://slsa.dev/provenance/v1" and
  (.subject | length == 6)' "$test_root/release/provenance.intoto.json" >/dev/null

C6S_ALLOW_UNSIGNED_TEST_RELEASE=1 \
  scripts/package-release.sh v0.0.0-beta.1 "$test_root/beta"
test "$("$test_root/beta/../unpacked/c6s" channel)" = "stable"
mkdir "$test_root/beta-unpacked"
tar -C "$test_root/beta-unpacked" -xzf "$test_root/beta/c6s-beta_v0.0.0-beta.1_darwin_arm64.tar.gz"
test -x "$test_root/beta-unpacked/c6s-beta"
test -f "$test_root/beta-unpacked/LICENSE"
test -f "$test_root/beta-unpacked/THIRD_PARTY_NOTICES.md"
test "$("$test_root/beta-unpacked/c6s-beta" version)" = "c6s-beta v0.0.0-beta.1 (beta)"
test "$("$test_root/beta-unpacked/c6s-beta" channel)" = "beta"
test "$(tar -tzf "$test_root/beta/c6s-beta_v0.0.0-beta.1_darwin_arm64.tar.gz" | LC_ALL=C sort | tr '\n' ' ')" = "LICENSE THIRD_PARTY_NOTICES.md c6s-beta "
(
  cd "$test_root/beta"
  shasum -a 256 -c checksums.txt
)

# Reusing a populated directory must fail before rebuilding or signing.
if C6S_ALLOW_UNSIGNED_TEST_RELEASE=1 \
  scripts/package-release.sh v0.0.0-test "$test_root/release" >/dev/null 2>&1; then
  echo "populated release directory unexpectedly accepted" >&2
  exit 1
fi
# The generator already runs this gate; exercise its standalone trusted-input API.
go run ./cmd/verify-release-evidence -version v0.0.0-test \
  -commit "$(git rev-parse HEAD)" "$test_root/release"
go run ./cmd/verify-release-evidence -version v0.0.0-beta.1 \
  -commit "$(git rev-parse HEAD)" "$test_root/beta"

echo "c6s CLI release package contract passed"
