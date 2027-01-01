#!/bin/sh
set -eu

[ "$#" -eq 2 ] || {
  echo "usage: generate-release-evidence.sh <version> <release-directory>" >&2
  exit 64
}

version=$1
release_directory=$2
printf '%s\n' "$version" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$' || {
  echo "invalid release version" >&2; exit 64
}
[ "${#version}" -le 128 ] || { echo "invalid release version" >&2; exit 64; }
[ -d "$release_directory" ] && [ ! -L "$release_directory" ] || {
  echo "release directory not found" >&2; exit 66
}
commit=$(git rev-parse HEAD)
binary_name=c6s
case "$version" in *-beta.*) binary_name=c6s-beta ;; esac
arm64_archive="${binary_name}_${version}_darwin_arm64.tar.gz"
universal_archive="${binary_name}_${version}_darwin_universal.tar.gz"
# Never turn arbitrary files or a previous signature into current release evidence.
[ "$(find "$release_directory" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" -eq 3 ] || {
  echo "release directory must contain only the fresh archives and installer" >&2; exit 1
}
for name in "$arm64_archive" "$universal_archive" install.sh; do
  [ -f "$release_directory/$name" ] && [ ! -L "$release_directory/$name" ] || {
    echo "release input missing or not a regular file" >&2; exit 1
  }
done

sbom_tool=github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0
# Build the scanner for the host once. GOOS/GOARCH below describe the scanned
# application, not an executable that go run should cross-build and then run.
tool_dir=$(mktemp -d)
trap 'rm -rf "$tool_dir"' EXIT INT TERM
CGO_ENABLED=0 GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" \
  GOBIN="$tool_dir" go install "$sbom_tool"
arm64_sbom="$release_directory/c6s_${version}_darwin_arm64.cdx.json"
amd64_sbom="$release_directory/c6s_${version}_darwin_amd64.cdx.json"
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 \
  "$tool_dir/cyclonedx-gomod" app -json -output-version 1.6 -notimestamp -noserial \
  -licenses -main cmd/c6s -output "$arm64_sbom" .
CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 \
  "$tool_dir/cyclonedx-gomod" app -json -output-version 1.6 -notimestamp -noserial \
  -licenses -main cmd/c6s -output "$amd64_sbom" .

# Bind each target SBOM to the exact packaged bytes and source commit. Preserve
# CycloneDX's dependency inventory while updating root release-version references.
arm64_digest=$(shasum -a 256 "$release_directory/$arm64_archive" | awk '{print $1}')
universal_digest=$(shasum -a 256 "$release_directory/$universal_archive" | awk '{print $1}')
for arch in arm64 amd64; do
  sbom="$release_directory/c6s_${version}_darwin_${arch}.cdx.json"
  jq --arg version "$version" --arg commit "$commit" --arg arch "$arch" \
    --arg arm64 "$arm64_archive" --arg arm64_digest "$arm64_digest" \
    --arg universal "$universal_archive" --arg universal_digest "$universal_digest" '
      .metadata.component["bom-ref"] as $old_ref |
      ("pkg:golang/github.com/c6svault/cli@" + $version + "?type=module#cmd/c6s") as $new_ref |
      walk(if type == "string" and . == $old_ref then $new_ref else . end) |
      .metadata.component.version = $version |
      .metadata.component.purl = ("pkg:golang/github.com/c6svault/cli@" + $version +
        "?goarch=" + $arch + "&goos=darwin&type=module#cmd/c6s") |
      .metadata.properties = [
        {name:"c6s:release:version", value:$version},
        {name:"c6s:release:commit", value:$commit},
        {name:"c6s:release:goos", value:"darwin"},
        {name:"c6s:release:goarch", value:$arch},
        {name:("c6s:release:artifact:" + $universal), value:$universal_digest}
      ] + (if $arch == "arm64" then
        [{name:("c6s:release:artifact:" + $arm64), value:$arm64_digest}] else [] end)
    ' "$sbom" >"$sbom.tmp"
  mv "$sbom.tmp" "$sbom"
done

checksums="$release_directory/checksums.txt"
(
  cd "$release_directory"
  shasum -a 256 "$arm64_archive" "$universal_archive" \
    "c6s_${version}_darwin_arm64.cdx.json" "c6s_${version}_darwin_amd64.cdx.json" install.sh
) >"$checksums"

subjects=$(
  cd "$release_directory"
  for name in "$arm64_archive" "$universal_archive" \
    "c6s_${version}_darwin_arm64.cdx.json" "c6s_${version}_darwin_amd64.cdx.json" install.sh checksums.txt; do
    digest=$(shasum -a 256 "$name" | awk '{print $1}')
    jq -n --arg name "$name" --arg digest "$digest" \
      '{name: $name, digest: {sha256: $digest}}'
  done
)

repository=c6svault/cli
source_uri="https://github.com/$repository"
ref=$version
builder="https://github.com/$repository/actions/workflows/release.yml"
go_toolchain=$(go version | awk '{print $3}')

printf '%s\n' "$subjects" | jq -s \
  --arg source "$source_uri" \
  --arg commit "$commit" \
  --arg ref "$ref" \
  --arg version "$version" \
  --arg builder "$builder" \
  --arg go "$go_toolchain" \
  '{
    _type: "https://in-toto.io/Statement/v1",
    subject: ., 
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: {
        buildType: "https://c6s.whitekiwi.link/build-types/go-cli-release/v1",
        externalParameters: {version: $version, ref: $ref},
        internalParameters: {goToolchain: $go},
        resolvedDependencies: [{uri: ($source + "@" + $commit), digest: {gitCommit: $commit}}]
      },
      runDetails: {builder: {id: $builder}}
    }
  }' >"$release_directory/provenance.intoto.json"

go run ./cmd/verify-release-evidence -version "$version" -commit "$commit" "$release_directory"

if [ -n "${C6S_DEVELOPER_IDENTITY:-}" ]; then
  signature="$release_directory/provenance.intoto.json.sig"
  signed=0
  attempts=0
  while [ "$attempts" -lt 3 ]; do
    attempts=$((attempts + 1))
    rm -f "$signature"
    if codesign --sign "$C6S_DEVELOPER_IDENTITY" \
      --detached "$signature" \
      "$release_directory/provenance.intoto.json"; then
      signed=1
      break
    fi
  done
  [ "$signed" -eq 1 ] || {
    echo "provenance signing failed after $attempts attempts" >&2
    exit 1
  }
  codesign --verify \
    --detached "$signature" \
    "$release_directory/provenance.intoto.json"
fi

echo "c6s CLI release evidence generated"
