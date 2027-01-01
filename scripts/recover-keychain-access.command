#!/bin/bash
# Owner-run recovery only. Password entry belongs exclusively to Apple's tool.
set +x
set -euo pipefail

if (($# != 0)); then
  echo 'Usage: /bin/bash scripts/recover-keychain-access.command (no arguments)' >&2
  exit 2
fi
if [[ ! -t 0 ]]; then
  echo 'Run this script yourself in a visible terminal. It will not unlock Keychain non-interactively.' >&2
  exit 2
fi
if [[ "$EUID" == 0 ]]; then
  echo 'Run as your normal Mac user, without sudo.' >&2
  exit 2
fi

# Output wrappers may buffer stdout/stderr and hide Apple's password prompt.
# Display directly in the owner's controlling terminal; never collect a password.
exec 1>/dev/tty 2>/dev/tty

cli=/opt/homebrew/bin/c6s
if [[ ! -x "$cli" ]]; then
  echo 'The expected Homebrew c6s executable is missing. Stop and verify the installation.' >&2
  exit 1
fi
requirement='anchor apple generic and identifier "link.whitekiwi.c6s.cli" and certificate leaf[subject.OU] = "4H4Z446LHS"'
if ! /usr/bin/codesign --verify --strict -R="$requirement" "$cli"; then
  echo 'CLI signature verification failed. No Keychain operation was attempted.' >&2
  exit 1
fi

echo 'c6s owner recovery — no account or vault data will be reset.'
"$cli" version
echo
echo 'Enter the login Keychain password only at the Apple prompt below.'
echo 'Usually this is your Mac login password. Nothing appears while typing.'
echo 'Do not paste the password into chat. Press Control-C to cancel.'
if ! /usr/bin/security unlock-keychain; then
  echo 'Apple did not unlock the default Keychain. No reset, login or retry was attempted.' >&2
  exit 1
fi

echo
echo 'Checking the existing c6s sign-in in THIS execution session…'
if ! "$cli" whoami --json; then
  echo 'Sign-in verification still failed. Stop here; share only the error text, not a password or token.' >&2
  exit 1
fi
echo
echo 'This terminal can access the existing sign-in.'
echo 'No background process or extra terminal is required. Retry your c6s command here.'
echo 'A different SSH security context must be checked separately; this did not change its permissions.'
