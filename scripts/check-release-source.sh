#!/bin/sh
# GitHub's build-provenance predicate records the triggering ref and SHA.
set -eu

if [ "$#" -ne 1 ] || ! printf '%s\n' "$1" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$'; then
  echo 'invalid release source input' >&2
  exit 64
fi
[ "${#1}" -le 128 ] || { echo 'invalid release source input' >&2; exit 64; }

checkout_sha=$(git rev-parse --verify HEAD)
tag_sha=$(git rev-parse --verify "refs/tags/$1^{commit}" 2>/dev/null) || {
  echo 'release tag does not resolve to a commit' >&2
  exit 65
}
if [ "$checkout_sha" != "$tag_sha" ] || [ "$checkout_sha" != "${GITHUB_SHA:-}" ]; then
  echo 'release source identity does not match the workflow source' >&2
  exit 65
fi
