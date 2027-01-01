#!/usr/bin/env python3
"""Exercise authenticated Linux installation with disposable local fixtures."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('linux_release', SOURCE / 'scripts/linux_release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
VERSION = 'v0.0.0-test'


def command(arguments, cwd=None, env=None):
    return subprocess.run([str(x) for x in arguments], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=240)


class Portable(unittest.TestCase):
    def test_versions_cannot_select_paths_or_unknown_channels(self):
        for value in ('../v1.2.3', 'v01.2.3', 'v1.2.3-beta', 'v1.2.3\n', 'v1.2'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                release.names(value)

    def test_wrong_elf_is_rejected_without_execution(self):
        for binary in (b'#!/bin/sh\nexit 0\n', b'\x7fELF\x02\x01' + b'\0' * 100):
            with self.assertRaisesRegex(ValueError, 'wrong-elf-target'):
                release.build_info(binary, SOURCE)

    def test_archive_links_and_parent_paths_are_rejected(self):
        for unsafe in ('../c6s', 'c6s'):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode='w:gz', format=tarfile.USTAR_FORMAT) as archive:
                for name in (unsafe, 'LICENSE', 'THIRD_PARTY_NOTICES.md'):
                    member = tarfile.TarInfo(name)
                    member.size = 1
                    if unsafe == 'c6s' and name == 'c6s':
                        member.type, member.linkname, member.size = tarfile.SYMTYPE, '/bin/sh', 0
                    archive.addfile(member, io.BytesIO(b'x') if member.size else None)
            with self.assertRaises(ValueError):
                release.archive_members(output.getvalue())


@unittest.skipUnless(platform.system() == 'Linux' and platform.machine() in ('x86_64', 'amd64'),
                     'requires a native Linux x86_64 build and executable')
class Native(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='c6s-linux-release-test-')
        cls.root = Path(cls.temporary.name)
        cls.fixture = cls.root / 'source'
        def ignored(directory, names):
            return [name for name in names if name in ('.git', '__pycache__', 'bin', 'release')
                    or (name == 'c6s' and Path(directory) == SOURCE)]
        shutil.copytree(SOURCE, cls.fixture, ignore=ignored)
        cls.key = cls.root / 'synthetic-publisher'
        result = command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', cls.key])
        if result.returncode:
            raise RuntimeError(result.stderr)
        synthetic = ' '.join(Path(str(cls.key) + '.pub').read_text().split()[:2])
        for name in ('install-linux.sh', 'scripts/linux_release.py', 'scripts/linux-publisher.pub'):
            path = cls.fixture / name
            data = path.read_text()
            if release.PUBLISHER.strip() not in data:
                raise RuntimeError('fixture publisher binding missing')
            path.write_text(data.replace(release.PUBLISHER.strip(), synthetic))
        for arguments in ([ 'git', 'init', '-q'], ['git', 'config', 'user.name', 'Synthetic release fixture'],
                          ['git', 'config', 'user.email', 'fixture@example.invalid'], ['git', 'add', '.'],
                          ['git', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'test: create disposable release fixture'],
                          ['git', '-c', 'tag.gpgsign=false', 'tag', VERSION]):
            result = command(arguments, cls.fixture)
            if result.returncode:
                raise RuntimeError(result.stderr)
        cls.commit = command(['git', 'rev-parse', 'HEAD'], cls.fixture).stdout.strip()
        cls.candidate = cls.root / 'candidate'
        result = command(['python3', cls.fixture / 'scripts/linux_release.py', 'package', '--fixture',
                          '--version', VERSION, cls.candidate], cls.fixture)
        if result.returncode:
            raise RuntimeError(result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.case = Path(tempfile.mkdtemp(prefix='case-', dir=self.root))
        self.public = self.case / 'public'
        self.assets = self.public / 'releases/latest/download'
        shutil.copytree(self.candidate, self.assets)
        self.target = self.case / 'bin'
        self.target.mkdir()
        self.old = b'previous executable must survive rejected installation\n'
        (self.target / 'c6s').write_bytes(self.old)
        self.data = self.case / 'data'
        self.config = self.case / 'config'
        self.config.mkdir()
        self.profiles = self.config / 'profiles.json'
        self.profiles.write_bytes(b'{"synthetic_owner_state":"preserve"}\n')
        self.profile_bytes = self.profiles.read_bytes()
        self.env = dict(os.environ, C6S_RELEASE_BASE_URL=self.public.as_uri(),
                        C6S_INSTALL_DIR=str(self.target), XDG_DATA_HOME=str(self.data),
                        XDG_CONFIG_HOME=str(self.config), C6S_VERSION='')
        self.sign()

    def sign(self):
        signature = self.assets / 'checksums-linux.txt.sig'
        signature.unlink(missing_ok=True)
        result = command(['ssh-keygen', '-Y', 'sign', '-f', self.key, '-n', 'file', self.assets / 'checksums-linux.txt'])
        self.assertEqual(result.returncode, 0, result.stderr)

    def install(self, version=''):
        return command(['sh', self.fixture / 'install-linux.sh'], env=dict(self.env, C6S_VERSION=version))

    def preserve(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.target / 'c6s').read_bytes(), self.old)
        self.assertEqual(self.profiles.read_bytes(), self.profile_bytes)

    def rehash(self):
        selected = release.names(VERSION)
        (self.assets / 'checksums-linux.txt').write_text(''.join(
            hashlib.sha256((self.assets / name).read_bytes()).hexdigest() + '  ' + name + '\n'
            for name in selected))
        document = json.loads((self.assets / 'provenance-linux.intoto.json').read_text())
        for subject in document['subject']:
            subject['digest']['sha256'] = hashlib.sha256((self.assets / subject['name']).read_bytes()).hexdigest()
        (self.assets / 'provenance-linux.intoto.json').write_bytes(release.encode(document))

    def test_exact_source_verification_and_latest_and_pinned_installation(self):
        result = command(['python3', self.fixture / 'scripts/linux_release.py', 'verify',
                          '--version', VERSION, '--commit', self.commit, self.candidate], self.fixture)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.install().returncode, 0)
        self.assertEqual(command([self.target / 'c6s', 'version']).stdout.strip(), 'c6s ' + VERSION)
        self.assertEqual(command([self.target / 'c6s', 'channel']).stdout.strip(), 'stable')
        shutil.copytree(self.assets, self.public / 'releases/download' / VERSION)
        self.assertEqual(self.install(VERSION).returncode, 0)
        self.assertEqual((self.data / 'c6s/c6s/LICENSE').read_bytes(), (self.fixture / 'LICENSE').read_bytes())
        self.assertEqual(self.profiles.read_bytes(), self.profile_bytes)

    def reproduce(self, archive):
        return command(['python3', self.fixture / 'scripts/linux_release.py', 'reproduce',
                        '--version', VERSION, archive], self.fixture)

    def test_published_binary_is_reproduced_from_its_tag(self):
        archive = self.candidate / release.names(VERSION)[0]
        self.assertEqual(archive.read_bytes()[3:8], b'\0' * 5)
        result = self.reproduce(archive)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['commit'], self.commit)

    def test_modified_binary_is_not_reproduced(self):
        path = self.case / 'modified.tar.gz'
        members = release.archive_members((self.candidate / release.names(VERSION)[0]).read_bytes())
        members['c6s'] += b'appended'
        with tarfile.open(path, 'w:gz', format=tarfile.USTAR_FORMAT) as archive:
            for name, data in members.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        result = self.reproduce(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rebuilt-binary-differs', result.stderr)

    def test_unsigned_checksum_change_preserves_existing_binary(self):
        with (self.assets / 'checksums-linux.txt').open('a') as output:
            output.write('0' * 64 + '  substituted.tar.gz\n')
        self.preserve(self.install())

    def test_corrupted_archive_preserves_existing_binary(self):
        with (self.assets / release.names(VERSION)[0]).open('ab') as output:
            output.write(b'corrupt')
        self.preserve(self.install())

    def test_symlink_destination_is_refused(self):
        original = self.case / 'original'
        original.write_bytes(self.old)
        (self.target / 'c6s').unlink()
        (self.target / 'c6s').symlink_to(original)
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.target / 'c6s').is_symlink())
        self.assertEqual(original.read_bytes(), self.old)

    def test_wrong_independent_source_commit_is_rejected(self):
        result = command(['python3', self.fixture / 'scripts/linux_release.py', 'verify',
                          '--version', VERSION, '--commit', '0' * 40, self.candidate], self.fixture)
        self.assertNotEqual(result.returncode, 0)

    def test_rehashed_sbom_metadata_is_still_rejected(self):
        path = self.assets / release.names(VERSION)[1]
        document = json.loads(path.read_text())
        next(p for p in document['metadata']['properties'] if p['name'] == 'c6s:release:goos')['value'] = 'windows'
        path.write_bytes(release.encode(document))
        self.rehash()
        (self.assets / 'checksums-linux.txt.sig').unlink()
        result = command(['python3', self.fixture / 'scripts/linux_release.py', 'verify',
                          '--version', VERSION, '--commit', self.commit, self.assets], self.fixture)
        self.assertNotEqual(result.returncode, 0)

    def test_signed_archive_parent_path_is_rejected(self):
        archive_path = self.assets / release.names(VERSION)[0]
        members = release.archive_members(archive_path.read_bytes())
        with tarfile.open(archive_path, 'w:gz', format=tarfile.USTAR_FORMAT) as archive:
            for name, data in members.items():
                member = tarfile.TarInfo('../c6s' if name == 'c6s' else name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        self.rehash()
        self.sign()
        self.preserve(self.install())


if __name__ == '__main__':
    unittest.main()
