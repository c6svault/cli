#!/usr/bin/env bash
# Hold the Developer ID certificate in a temporary keychain of a disposable CI machine.
set -euo pipefail
: "${GITHUB_ACTIONS:?runs only on a disposable GitHub-hosted machine}" "${RUNNER_TEMP:?}"
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || { echo 'a GitHub-hosted machine is required' >&2; exit 1; }
keychain="$RUNNER_TEMP/c6s-release.keychain-db"

case ${1:-} in
  create)
    : "${DEVELOPER_ID_P12_BASE64:?}" "${DEVELOPER_ID_P12_PASSWORD:?}"
    umask 077
    certificate="$RUNNER_TEMP/developer-id.p12"
    trap 'rm -f "$certificate"' EXIT
    printf '%s' "$DEVELOPER_ID_P12_BASE64" | base64 -D >"$certificate"
    password=$(openssl rand -hex 32)
    security create-keychain -p "$password" "$keychain"
    security set-keychain-settings -lut 3600 "$keychain"
    security unlock-keychain -p "$password" "$keychain"
    security import "$certificate" -k "$keychain" -f pkcs12 -P "$DEVELOPER_ID_P12_PASSWORD" \
      -T /usr/bin/codesign >/dev/null
    security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" >/dev/null
    # codesign searches the user's keychain list.
    security list-keychains -d user -s "$keychain" login.keychain-db
    ;;
  delete)
    [[ ! -e $keychain ]] || security delete-keychain "$keychain"
    ;;
  *) echo 'usage: ci-signing-keychain.sh create|delete' >&2; exit 64 ;;
esac
