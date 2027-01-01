#!/bin/sh
# c6s Ubuntu x86_64 preview installer. Verifies the publisher-signed checksums.
# Source/account/vault state and shell startup files are never changed.
set -eu

fail() { echo "error: $*" >&2; exit 1; }
[ "$(uname -s)/$(uname -m)" = 'Linux/x86_64' ] || fail 'this installer requires Ubuntu x86_64'
for tool in curl python3 ssh-keygen; do
    command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

version=${C6S_VERSION:-}
base=${C6S_RELEASE_BASE_URL:-https://github.com/c6svault/cli}
case "$version" in
    '') release_url="$base/releases/latest/download" ;;
    *) printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-test)?$' || fail 'invalid C6S_VERSION'
       release_url="$base/releases/download/$version" ;;
esac
temporary=$(mktemp -d "${TMPDIR:-/tmp}/c6s-linux-install.XXXXXXXX")
trap 'rm -rf "$temporary"' EXIT HUP INT TERM
curl -fsSL --max-filesize 65536 "$release_url/checksums-linux.txt" -o "$temporary/checksums-linux.txt" || fail 'checksum download failed'
curl -fsSL --max-filesize 65536 "$release_url/checksums-linux.txt.sig" -o "$temporary/checksums-linux.txt.sig" || fail 'signature download failed'
printf '%s\n' 'c6s-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICMKwkSnTepBwFAOuqy3rDg0XJBUCSUKAW9tc73+d8Lr' > "$temporary/allowed_signers"
ssh-keygen -Y verify -f "$temporary/allowed_signers" -I c6s-release -n file \
    -s "$temporary/checksums-linux.txt.sig" < "$temporary/checksums-linux.txt" >/dev/null 2>&1 || fail 'publisher signature verification failed'

python3 - "$temporary" "$release_url" "$version" "${C6S_INSTALL_DIR:-${HOME:?}/.local/bin}" \
    "${XDG_DATA_HOME:-${HOME:?}/.local/share}/c6s/c6s" <<'PY'
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

def require(condition, code):
    if not condition:
        raise ValueError(code)

def regular_or_absent(path):
    if path.exists() or path.is_symlink():
        require(stat.S_ISREG(path.lstat().st_mode), 'destination-is-not-regular')

def safe_directory(path):
    require(path.is_absolute(), 'destination-must-be-absolute')
    for part in [path] + list(path.parents):
        if part.exists() or part.is_symlink():
            require(part.is_dir() and not part.is_symlink(), 'destination-contains-symlink')

def install():
    temporary, release_url, pinned, install_directory, notice_directory = sys.argv[1:]
    root, target, notices = Path(temporary), Path(install_directory), Path(notice_directory)
    entries = {}
    for line in (root / 'checksums-linux.txt').read_text('ascii').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9_.-]{1,128})', line)
        require(match is not None and match[2] not in entries, 'invalid-checksum-manifest')
        entries[match[2]] = match[1]
    selected = [name for name in entries if re.fullmatch(r'c6s_v[0-9]+\.[0-9]+\.[0-9]+(?:-test)?_linux_amd64\.tar\.gz', name)]
    require(len(selected) == 1, 'expected-one-linux-amd64-archive')
    archive_name = selected[0]
    version = archive_name[len('c6s_'):-len('_linux_amd64.tar.gz')]
    require(not pinned or pinned == version, 'pinned-version-mismatch')
    require(set(entries) == {archive_name, 'c6s_' + version + '_linux_amd64.cdx.json', 'install-linux.sh', 'publisher.pub'},
            'unexpected-checksum-members')
    archive_path = root / archive_name
    q = subprocess.run(['curl', '-fsSL', '--max-filesize', str(80 * 1024 * 1024),
                        release_url + '/' + archive_name, '-o', str(archive_path)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
    require(q.returncode == 0, 'archive-download-failed')
    data = archive_path.read_bytes()
    require(len(data) <= 80 * 1024 * 1024 and hashlib.sha256(data).hexdigest() == entries[archive_name],
            'archive-checksum-mismatch')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        members = archive.getmembers()
        require(len(members) == 3 and {x.name for x in members} == {'c6s', 'LICENSE', 'THIRD_PARTY_NOTICES.md'},
                'archive-layout-invalid')
        require(all(x.isfile() and not x.pax_headers and 0 < x.size <= 80 * 1024 * 1024 for x in members),
                'archive-member-type-invalid')
        contents = {x.name: archive.extractfile(x).read() for x in members}
    binary = contents['c6s']
    require(len(binary) >= 64 and binary[:6] == b'\x7fELF\x02\x01'
            and int.from_bytes(binary[18:20], 'little') == 62, 'binary-is-not-linux-amd64')
    staged = root / 'c6s'
    staged.write_bytes(binary)
    staged.chmod(0o755)
    for arg, expected in [('version', 'c6s ' + version), ('channel', 'stable')]:
        q = subprocess.run([str(staged), arg], capture_output=True, timeout=10)
        require(q.returncode == 0 and q.stdout.decode().strip() == expected, 'binary-identity-mismatch')
    safe_directory(target)
    safe_directory(notices)
    regular_or_absent(target / 'c6s')
    for name in ('LICENSE', 'THIRD_PARTY_NOTICES.md'):
        regular_or_absent(notices / name)
    target.mkdir(parents=True, exist_ok=True)
    notices.mkdir(parents=True, exist_ok=True)
    for name in ('LICENSE', 'THIRD_PARTY_NOTICES.md'):
        fd, tempname = tempfile.mkstemp(prefix='.' + name + '.', dir=notices)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(contents[name])
                os.fchmod(f.fileno(), 0o644)
            regular_or_absent(notices / name)
            os.replace(tempname, notices / name)
        finally:
            if os.path.exists(tempname):
                os.unlink(tempname)
    fd, tempname = tempfile.mkstemp(prefix='.c6s.', dir=target)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(binary)
            os.fchmod(f.fileno(), 0o755)
        regular_or_absent(target / 'c6s')
        os.replace(tempname, target / 'c6s')
    finally:
        if os.path.exists(tempname):
            os.unlink(tempname)
    print('Installed c6s ' + version + ' (Ubuntu x86_64 preview) to ' + str(target / 'c6s'))
    print('License notices: ' + str(notices))
    if str(target) not in os.environ.get('PATH', '').split(':'):
        print('Add ' + str(target) + ' to PATH using your shell configuration.', file=sys.stderr)

try:
    install()
except Exception:
    print('error: Linux installation validation failed; account and vault state were not changed', file=sys.stderr)
    sys.exit(1)
PY
