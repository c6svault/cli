#!/bin/sh
set -eu

[ "$#" -eq 1 ] || { echo "usage: check-release-hardening.sh <c6s-binary>" >&2; exit 2; }
binary_path=$1

[ -x "$binary_path" ] || { echo "release executable is missing" >&2; exit 1; }
file "$binary_path" | grep -q 'Mach-O' || { echo "release executable is not a Darwin Mach-O" >&2; exit 1; }
sh "$(dirname "$0")/check-macos-target.sh" "$binary_path"

if strings "$binary_path" | grep -F '/Users/' >/dev/null; then
  echo "release executable contains a local user path" >&2
  exit 1
fi
if otool -l "$binary_path" | grep -Eq '__debug_|__DWARF'; then
  echo "release executable contains embedded DWARF sections" >&2
  exit 1
fi
symbols=$(mktemp "${TMPDIR:-/tmp}/c6s-go-symbols.XXXXXX")
trap 'rm -f "$symbols"' EXIT HUP INT TERM
go tool nm "$binary_path" >"$symbols" 2>/dev/null || true
if grep -Eq ' (runtime\.|main\.|github\.com/c6svault/)' "$symbols"; then
  echo "release executable still exposes Go package symbols" >&2
  exit 1
fi
go version -m "$binary_path" | grep -Fq "build	-trimpath=true" || {
  echo "release executable is missing the trimpath build marker" >&2
  exit 1
}

if [ "${C6S_REQUIRE_DEVELOPER_ID:-0}" = 1 ]; then
  signing_identifier=${C6S_SIGNING_IDENTIFIER:?}
  signature_details=$(codesign --display --verbose=4 "$binary_path" 2>&1)
  printf '%s\n' "$signature_details" | grep -Fq "Identifier=$signing_identifier" || {
    echo "release executable has the wrong signing identifier" >&2
    exit 1
  }
  printf '%s\n' "$signature_details" | grep -Fq 'TeamIdentifier=4H4Z446LHS' || {
    echo "release executable is not signed by the c6s Developer ID team" >&2
    exit 1
  }
  if printf '%s\n' "$signature_details" | grep -Fq 'Signature=adhoc'; then
    echo "release executable is ad-hoc signed" >&2
    exit 1
  fi
  codesign --verify --strict --verbose=2 "$binary_path"
  C6S_SIGNING_IDENTIFIER="$signing_identifier" sh "$(dirname "$0")/check-keychain-identity.sh" "$binary_path"
fi

echo "c6s CLI release hardening checks passed"
