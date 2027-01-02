#!/usr/bin/env bash
# Push the new version to a branch of the Homebrew tap with a deploy key that can write only
# there. The tap's own workflow opens the pull request and merges it after its check.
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
branch="cli-release/${formula%.rb}-$1"
# A second run of the release replaces its own branch.
git push -q --force origin "HEAD:refs/heads/$branch"
echo "pushed $branch, waiting for the tap to merge it"
for _ in $(seq 60); do
  sleep 15
  git fetch -q --depth 1 origin main
  if git diff --quiet HEAD FETCH_HEAD -- "Formula/$formula"; then
    echo "updated $formula to $1"
    exit 0
  fi
done
echo "the tap did not merge $branch: see https://github.com/$HOMEBREW_TAP/actions" >&2
exit 1
