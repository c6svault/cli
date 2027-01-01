#!/bin/sh
set -eu

release_version=${1:-}
release_output=${2:-release}

printf '%s\n' "$release_version" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$' || {
  echo "usage: package-release.sh v<major>.<minor>.<patch> [output-directory]" >&2; exit 64
}
[ "${#release_version}" -le 128 ] || { echo "invalid release version" >&2; exit 64; }
# A reused output directory can silently mix builds, manifests or signatures.
[ ! -L "$release_output" ] || { echo "release output must not be a symlink" >&2; exit 1; }
if [ -e "$release_output" ]; then
  [ -d "$release_output" ] && [ -z "$(find "$release_output" -mindepth 1 -maxdepth 1 -print -quit)" ] || {
    echo "release output must be empty" >&2; exit 1
  }
fi
[ -z "$(git status --porcelain)" ] || { echo "release source must be clean" >&2; exit 1; }

release_channel=stable
binary_name=c6s
signing_identifier=link.whitekiwi.c6s.cli
case "$release_version" in
  *-beta.*)
    release_channel=beta
    binary_name=c6s-beta
    signing_identifier=link.whitekiwi.c6s.cli.beta
    ;;
esac

developer_id_identity=${C6S_DEVELOPER_IDENTITY:-}
if [ -z "$developer_id_identity" ]; then
  case "${C6S_ALLOW_UNSIGNED_TEST_RELEASE:-0}:$release_version" in
    1:v0.0.0-*) ;;
    *)
      echo "C6S_DEVELOPER_IDENTITY is required for a distributable release" >&2
      exit 1
      ;;
  esac
fi

release_root=$(mktemp -d)
universal_root=$(mktemp -d)
trap 'rm -rf "$release_root" "$universal_root"' EXIT INT TERM
mkdir -p "$release_output"

# Pin both compile and link flags: changing only the deployment-target environment
# can reuse CGO objects cached for the build host's newer macOS version.
export MACOSX_DEPLOYMENT_TARGET=14.0
export CGO_CFLAGS='-O2 -g -mmacosx-version-min=14.0'
export CGO_LDFLAGS='-O2 -g -mmacosx-version-min=14.0'

CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build \
  -buildvcs=true -trimpath \
  -ldflags "-s -w -X main.version=$release_version -X main.channel=$release_channel" \
  -o "$release_root/$binary_name" \
  ./cmd/c6s
CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 CC='clang -arch x86_64' go build \
  -buildvcs=true -trimpath \
  -ldflags "-s -w -X main.version=$release_version -X main.channel=$release_channel" \
  -o "$universal_root/$binary_name-amd64" \
  ./cmd/c6s
lipo -create \
  "$release_root/$binary_name" \
  "$universal_root/$binary_name-amd64" \
  -output "$universal_root/$binary_name"
chmod 0755 "$release_root/$binary_name"
chmod 0755 "$universal_root/$binary_name"
if [ -n "$developer_id_identity" ]; then
  security find-identity -v -p codesigning | grep -F "$developer_id_identity" >/dev/null || {
    echo "the requested Developer ID Application identity is unavailable" >&2
    exit 1
  }
  codesign --force \
    --sign "$developer_id_identity" \
    --identifier "$signing_identifier" \
    --options runtime \
    --timestamp \
    "$release_root/$binary_name"
  codesign --verify --strict --verbose=2 "$release_root/$binary_name"
  codesign --force \
    --sign "$developer_id_identity" \
    --identifier "$signing_identifier" \
    --options runtime \
    --timestamp \
    "$universal_root/$binary_name"
  codesign --verify --strict --verbose=2 "$universal_root/$binary_name"
fi
cp LICENSE THIRD_PARTY_NOTICES.md "$release_root/"
cp LICENSE THIRD_PARTY_NOTICES.md "$universal_root/"
C6S_REQUIRE_DEVELOPER_ID=$([ -n "$developer_id_identity" ] && echo 1 || echo 0) \
  C6S_SIGNING_IDENTIFIER="$signing_identifier" \
  "$(dirname "$0")/check-release-hardening.sh" "$release_root/$binary_name"
C6S_REQUIRE_DEVELOPER_ID=$([ -n "$developer_id_identity" ] && echo 1 || echo 0) \
  C6S_SIGNING_IDENTIFIER="$signing_identifier" \
  "$(dirname "$0")/check-release-hardening.sh" "$universal_root/$binary_name"
sh "$(dirname "$0")/check-universal-architectures.sh" "$universal_root/$binary_name"

archive_name="${binary_name}_${release_version}_darwin_arm64.tar.gz"
universal_archive_name="${binary_name}_${release_version}_darwin_universal.tar.gz"
# USTAR omits PAX timestamps; COPYFILE_DISABLE suppresses macOS AppleDouble and
# extended attributes. Keep the verifier's exact-member/metadata checks strict.
COPYFILE_DISABLE=1 tar --format=ustar -C "$release_root" -czf "$release_output/$archive_name" \
  "$binary_name" LICENSE THIRD_PARTY_NOTICES.md
COPYFILE_DISABLE=1 tar --format=ustar -C "$universal_root" -czf "$release_output/$universal_archive_name" \
  "$binary_name" LICENSE THIRD_PARTY_NOTICES.md
cp "$(dirname "$0")/../install.sh" "$release_output/install.sh"
"$(dirname "$0")/generate-release-evidence.sh" "$release_version" "$release_output"
