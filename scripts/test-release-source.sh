#!/bin/sh
# Exercise real lightweight/annotated tags and dispatch source mismatches offline.
set -eu
validator=$(cd "$(dirname "$0")" && pwd)/check-release-source.sh
test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT INT TERM
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q "$test_root/source"
cd "$test_root/source"
git config user.name 'Release source fixture'
git config user.email fixture@example.invalid
git -c commit.gpgsign=false commit -q --allow-empty -m 'test: Create release source fixture'
first_sha=$(git rev-parse HEAD)
git -c tag.gpgsign=false tag v1.2.3
git -c tag.gpgsign=false tag -a v1.2.3-beta.1 -m 'Annotated release fixture'
git -c tag.gpgsign=false tag v01.2.3
long_version=$(printf 'v1.2.3-%0200d' 0)
git -c tag.gpgsign=false tag "$long_version"

reject() {
  if GITHUB_SHA="$1" sh "$validator" "$2" >/dev/null 2>&1; then
    echo 'release source validator accepted an invalid identity or input' >&2
    exit 1
  fi
}

# A dispatch using a tag on the triggering commit is valid for both channels.
GITHUB_SHA="$first_sha" sh "$validator" v1.2.3
GITHUB_SHA="$first_sha" sh "$validator" v1.2.3-beta.1
reject '' v1.2.3
reject "$first_sha" v1.2.4
reject "$first_sha" 'main;exit 0'
reject "$first_sha" v01.2.3
reject "$first_sha" "$long_version"

git -c commit.gpgsign=false commit -q --allow-empty -m 'test: Advance dispatch source'
second_sha=$(git rev-parse HEAD)
reject "$second_sha" v1.2.3
git checkout -q --detach "$first_sha"
reject "$second_sha" v1.2.3
echo 'release source identity regression checks passed'
