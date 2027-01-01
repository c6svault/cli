#!/bin/sh
set -eu

[ "$#" -eq 1 ] || { echo "usage: check-universal-architectures.sh <binary>" >&2; exit 2; }
# Some Apple lipo versions reject the documented -verify_arch invocation. Inspect
# the architecture set instead; unlike verify_arch this also rejects extra slices.
architectures=$(lipo -archs "$1")
case "$architectures" in
  'arm64 x86_64'|'x86_64 arm64') ;;
  *) echo "universal CLI must contain exactly arm64 and x86_64" >&2; exit 1 ;;
esac
