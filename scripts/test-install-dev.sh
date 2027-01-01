#!/bin/sh
# Verify an actual native build and preserve the previous binary on failure.
set -eu
repository_root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
fixture_root=$(mktemp -d "${TMPDIR:-/tmp}/c6s-dev-install-test.XXXXXX")
trap 'rm -rf "$fixture_root"' EXIT INT TERM HUP
export C6S_INSTALL_DIR="$fixture_root/bin" XDG_DATA_HOME="$fixture_root/notices"
sh "$repository_root/scripts/install-dev.sh" >"$fixture_root/install.log"
test "$("$C6S_INSTALL_DIR/c6s-dev" channel)" = dev
"$C6S_INSTALL_DIR/c6s-dev" protocol verify >"$fixture_root/protocol.log"
test -f "$XDG_DATA_HOME/c6s/c6s-dev/LICENSE"
test -f "$XDG_DATA_HOME/c6s/c6s-dev/THIRD_PARTY_NOTICES.md"
cp "$C6S_INSTALL_DIR/c6s-dev" "$fixture_root/previous"

# A mistakenly linked stable binary must fail validation before publication.
mkdir "$fixture_root/fake-go"
cat >"$fixture_root/fake-go/go" <<'EOF'
#!/bin/sh
case "$1/$2" in
  env/GOHOSTOS) echo linux ;;
  env/GOHOSTARCH) echo amd64 ;;
  build/*)
    while [ "$1" != -o ]; do shift; done
    shift
    printf '#!/bin/sh\nprintf "stable\\n"\n' >"$1"
    chmod 0755 "$1"
    ;;
  *) exit 1 ;;
esac
EOF
chmod 0755 "$fixture_root/fake-go/go"
if PATH="$fixture_root/fake-go:$PATH" sh "$repository_root/scripts/install-dev.sh" >"$fixture_root/failure.log" 2>&1; then
  echo 'development installer accepted the wrong channel' >&2; exit 1
fi
cmp "$fixture_root/previous" "$C6S_INSTALL_DIR/c6s-dev"

# An explicit symlink destination must never overwrite its unrelated target.
mkdir "$fixture_root/linked"
ln -s "$fixture_root/previous" "$fixture_root/linked/c6s-dev"
if C6S_INSTALL_DIR="$fixture_root/linked" sh "$repository_root/scripts/install-dev.sh" >"$fixture_root/symlink.log" 2>&1; then
  echo 'development installer accepted a symlink destination' >&2; exit 1
fi
cmp "$fixture_root/previous" "$C6S_INSTALL_DIR/c6s-dev"
test -L "$fixture_root/linked/c6s-dev"
echo 'native development installer and failure preservation passed'
