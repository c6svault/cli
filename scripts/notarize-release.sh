#!/usr/bin/env bash
# Ask Apple to notarize the executables of a macOS release directory. A bare
# executable can't carry a stapled ticket, so macOS looks the ticket up online.
set -euo pipefail
[[ $# == 1 && -d $1 ]] || { echo 'usage: notarize-release.sh <release-directory>' >&2; exit 64; }
: "${NOTARY_KEY_P8:?}" "${NOTARY_KEY_ID:?}" "${NOTARY_ISSUER_ID:?}"
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$NOTARY_KEY_P8" >"$work/key.p8"

executables=()
for archive in "$1"/*_darwin_*.tar.gz; do
  folder="$work/files/$(basename "$archive" .tar.gz)"
  mkdir -p "$folder"
  tar -xzf "$archive" -C "$folder"
  for name in c6s c6s-beta; do
    [[ ! -f $folder/$name ]] || executables+=("$folder/$name")
  done
done
[[ ${#executables[@]} == 2 ]] || { echo 'expected two macOS executables' >&2; exit 1; }

ditto -c -k "$work/files" "$work/upload.zip"
credentials=(--key "$work/key.p8" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID")
xcrun notarytool submit "$work/upload.zip" "${credentials[@]}" --wait --timeout 30m --output-format json >"$work/result.json" || true
if [[ $(jq -r .status "$work/result.json") != Accepted ]]; then
  cat "$work/result.json" >&2
  id=$(jq -r '.id // empty' "$work/result.json")
  [[ -z $id ]] || xcrun notarytool log "$id" "${credentials[@]}" >&2
  echo 'Apple did not notarize the release' >&2
  exit 1
fi
echo 'c6s CLI executables are notarized'
