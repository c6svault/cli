#!/bin/sh
# Keep the designated requirement compatible with existing Keychain item ACLs.
set -eu
[ "$#" -eq 1 ] || { echo 'usage: check-keychain-identity.sh <signed-binary>' >&2; exit 2; }
case "${C6S_SIGNING_IDENTIFIER:-}" in
  link.whitekiwi.c6s.cli|link.whitekiwi.c6s.cli.beta) ;;
  *) echo 'unsupported CLI signing identity' >&2; exit 2 ;;
esac
expected="identifier \"${C6S_SIGNING_IDENTIFIER}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"4H4Z446LHS\""
# Inline -R= prevents requirement text from being interpreted as a file path.
/usr/bin/codesign --verify --strict "-R=$expected" "$1"
actual=$(/usr/bin/codesign -d -r- "$1" 2>&1 | sed -n 's/^designated => //p' | sed 's@/\* exists \*/@exists@g')
if [ "$actual" != "$expected" ]; then
  echo 'CLI designated requirement changed; review Keychain access continuity before release' >&2
  exit 1
fi
echo 'c6s CLI Keychain signing identity is stable'
