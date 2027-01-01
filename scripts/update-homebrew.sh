#!/usr/bin/env bash
# Commit the new version to the Homebrew tap with a deploy key that can write only there.
set -euo pipefail
[[ $# == 2 && -f $2 ]] || { echo 'usage: update-homebrew.sh <version> <checksums.txt>' >&2; exit 64; }
: "${HOMEBREW_TAP_DEPLOY_KEY:?}" "${HOMEBREW_TAP:?}"
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$HOMEBREW_TAP_DEPLOY_KEY" >"$work/key"
# GitHub's published host key: https://api.github.com/meta
echo 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' >"$work/known_hosts"
export GIT_SSH_COMMAND="ssh -i $work/key -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$work/known_hosts"
umask 022
git clone -q --depth 1 "git@github.com:$HOMEBREW_TAP.git" "$work/tap"
formula=$(python3 -B "$(dirname "$0")/update_homebrew.py" "$work/tap" "$1" "$2")
cd "$work/tap"
if git diff --quiet; then
  echo "$formula already has $1"
  exit 0
fi
git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
  commit -qam "release: update $formula to $1"
git push -q origin HEAD
echo "updated $formula to $1"
