#!/bin/sh
set -eu

[ "$#" -eq 1 ] || { echo "usage: check-macos-target.sh <binary>" >&2; exit 2; }
architectures=$(lipo -archs "$1")
count=$(printf '%s\n' "$architectures" | awk '{ print NF }')
build=$(xcrun vtool -show-build "$1")
printf '%s\n' "$build" | awk -v expected="$count" '
  $1 == "minos" { count++; if ($2 != "14.0") invalid=1 }
  END { exit (expected < 1 || count != expected || invalid) }
' || { echo "every CLI Mach-O slice must target macOS 14.0" >&2; exit 1; }
