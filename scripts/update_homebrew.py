#!/usr/bin/env python3
"""Point a Homebrew formula at a release of this repository."""
import re
import sys
from pathlib import Path

RELEASES = 'https://github.com/c6svault/cli/releases/download'


def formula_name(version):
    return 'c6s-beta.rb' if '-beta.' in version else 'c6s-cli.rb'


def update(text, version, checksums):
    if not re.fullmatch(r'v\d+\.\d+\.\d+(-beta\.\d+)?', version):
        raise ValueError('invalid version')
    binary = 'c6s-beta' if '-beta.' in version else 'c6s'
    archive = f'{binary}_{version}_darwin_arm64.tar.gz'
    digests = [line.split('  ')[0] for line in checksums.splitlines() if line.endswith('  ' + archive)]
    if len(digests) != 1 or not re.fullmatch(r'[0-9a-f]{64}', digests[0]):
        raise ValueError('the checksum of the macOS archive is missing')
    values = {'url': f'{RELEASES}/{version}/{archive}', 'sha256': digests[0]}
    if re.search(r'^  version "', text, re.M):
        values['version'] = version[1:]
    for key, value in values.items():
        text, count = re.subn(rf'^  {key} "[^"]*"$', f'  {key} "{value}"', text, flags=re.M)
        if count != 1:
            raise ValueError(f'expected one {key} line in the formula')
    return text


if __name__ == '__main__':
    tap, release, checksum_file = sys.argv[1:]
    formula = Path(tap) / 'Formula' / formula_name(release)
    formula.write_text(update(formula.read_text(), release, Path(checksum_file).read_text()))
    print(formula.name)
