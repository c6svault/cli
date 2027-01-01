#!/usr/bin/env bash
# Sign the Linux checksums and provenance with the publisher key that install-linux.sh pins.
set -euo pipefail
[[ $# == 1 && -d $1 ]] || { echo 'usage: sign-linux-release.sh <release-directory>' >&2; exit 64; }
: "${LINUX_PUBLISHER_KEY:?}"
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$LINUX_PUBLISHER_KEY" >"$work/key"
printf 'c6s-release %s\n' "$(cat "$(dirname "$0")/linux-publisher.pub")" >"$work/allowed_signers"
for name in checksums-linux.txt provenance-linux.intoto.json; do
  ssh-keygen -q -Y sign -f "$work/key" -n file "$1/$name"
  # A key other than the pinned one fails here, before anything is published.
  ssh-keygen -q -Y verify -f "$work/allowed_signers" -I c6s-release -n file -s "$1/$name.sig" <"$1/$name"
done
