#!/usr/bin/env python3
"""Build, independently verify or reproduce the Ubuntu x86_64 preview release.

Verification reads ELF/Go metadata without running the downloaded executable.
Publisher authentication is the separate OpenSSH signature verification step.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

SOURCE_URI = 'https://github.com/c6svault/cli'
BUILDER = SOURCE_URI + '/actions/workflows/release.yml'
PUBLISHER = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICMKwkSnTepBwFAOuqy3rDg0XJBUCSUKAW9tc73+d8Lr\n'
MAX_FILE = 80 * 1024 * 1024


def require(value, code):
    if not value:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, source, env=None):
    return subprocess.check_output(args, cwd=source, env=env, stderr=subprocess.DEVNULL).decode().strip()


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def names(version):
    require(re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-test)?', version),
            'invalid-version')
    require(len(version) <= 64, 'invalid-version')
    return ['c6s_' + version + '_linux_amd64.tar.gz',
            'c6s_' + version + '_linux_amd64.cdx.json', 'install-linux.sh', 'publisher.pub']


def build_info(binary, source):
    require(len(binary) >= 64 and binary[:6] == b'\x7fELF\x02\x01'
            and int.from_bytes(binary[18:20], 'little') == 62, 'wrong-elf-target')
    with tempfile.TemporaryDirectory(prefix='c6s-linux-info-') as temp:
        executable = Path(temp) / 'c6s'
        executable.write_bytes(binary)
        info = run(['go', 'version', '-m', str(executable)], source)
    lines = info.splitlines()
    toolchain = lines[0].rsplit(': ', 1)[-1]
    require(re.fullmatch(r'go1\.27\.[0-9]+', toolchain), 'wrong-go-toolchain')
    settings = {}
    modules = []
    for line in lines[1:]:
        fields = line.strip().split('\t')
        if fields[0] == 'build' and len(fields) == 2 and '=' in fields[1]:
            key, val = fields[1].split('=', 1)
            settings[key] = val
        elif fields[0] == 'dep' and len(fields) >= 3:
            modules.append({'path': fields[1], 'version': fields[2]})
        elif fields[0] == '=>':
            raise ValueError('replacement-module-not-admitted')
    require(settings.get('GOOS') == 'linux' and settings.get('GOARCH') == 'amd64'
            and settings.get('CGO_ENABLED') == '0' and settings.get('-trimpath') == 'true'
            and settings.get('vcs.modified') == 'false', 'wrong-build-settings')
    return toolchain, settings, sorted(modules, key=lambda x: x['path'])


def archive_members(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        members = archive.getmembers()
        require(len(members) == 3 and {x.name for x in members} ==
                {'c6s', 'LICENSE', 'THIRD_PARTY_NOTICES.md'}, 'archive-members')
        require(all(x.isfile() and not x.pax_headers and 0 < x.size <= MAX_FILE for x in members),
                'archive-member-type')
        return {x.name: archive.extractfile(x).read() for x in members}


def sbom(version, commit, toolchain, modules, archive_name, archive_digest):
    root = 'pkg:golang/github.com/c6svault/cli@' + version + '?goarch=amd64&goos=linux#cmd/c6s'
    components = [{'type': 'library', 'name': m['path'], 'version': m['version'],
                   'purl': 'pkg:golang/' + m['path'] + '@' + m['version'],
                   'bom-ref': 'pkg:golang/' + m['path'] + '@' + m['version']} for m in modules]
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
            'metadata': {'component': {'type': 'application', 'name': 'c6s', 'version': version,
                                      'purl': root, 'bom-ref': root},
                         'tools': {'components': [{'type': 'application', 'name': 'Go', 'version': toolchain}]},
                         'properties': [{'name': 'c6s:release:' + k, 'value': v} for k, v in
                                        [('commit', commit), ('version', version), ('goos', 'linux'),
                                         ('goarch', 'amd64'), ('cgo', '0'),
                                         ('artifact:' + archive_name, archive_digest)]]},
            'components': components,
            'dependencies': [{'ref': root, 'dependsOn': [x['bom-ref'] for x in components]}]}


def provenance(files, version, commit, toolchain, invocation):
    require(re.fullmatch(r'https://github\.com/c6svault/cli/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*|local-fixture', invocation),
            'invalid-builder-invocation')
    require(invocation != 'local-fixture' or version == 'v0.0.0-test', 'fixture-not-a-release')
    return {'_type': 'https://in-toto.io/Statement/v1',
            'subject': [{'name': name, 'digest': {'sha256': sha(files[name])}} for name in sorted(files)],
            'predicateType': 'https://slsa.dev/provenance/v1',
            'predicate': {'buildDefinition': {
                'buildType': 'https://c6s.whitekiwi.link/build-types/linux-cli-preview/v1',
                'externalParameters': {'version': version, 'ref': version, 'goos': 'linux', 'goarch': 'amd64'},
                'internalParameters': {'goToolchain': toolchain, 'cgo': '0'},
                'resolvedDependencies': [{'uri': SOURCE_URI + '@' + commit, 'digest': {'gitCommit': commit}}]},
                'runDetails': {'builder': {'id': BUILDER}, 'metadata': {'invocationId': invocation}}}}


def verify(directory, source, version, commit):
    require(re.fullmatch(r'[a-f0-9]{40}', commit), 'invalid-commit')
    selected = names(version)
    expected = set(selected + ['checksums-linux.txt', 'provenance-linux.intoto.json'])
    require(directory.is_dir() and not directory.is_symlink()
            and {x.name for x in directory.iterdir()} == expected, 'release-file-set')
    files = {}
    for name in expected:
        path = directory / name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_FILE,
                'release-file-type')
        files[name] = path.read_bytes()
    checksum = ''.join(sha(files[n]) + '  ' + n + '\n' for n in selected).encode()
    require(files['checksums-linux.txt'] == checksum, 'checksum-manifest-mismatch')
    require(files['publisher.pub'] == PUBLISHER.encode(), 'publisher-key-mismatch')
    require(files['install-linux.sh'] == (source / 'install-linux.sh').read_bytes(), 'installer-source-mismatch')
    members = archive_members(files[selected[0]])
    for name in ('LICENSE', 'THIRD_PARTY_NOTICES.md'):
        require(members[name] == (source / name).read_bytes(), 'notice-source-mismatch')
    toolchain, settings, modules = build_info(members['c6s'], source)
    require(settings.get('vcs.revision') == commit, 'binary-source-mismatch')
    require(json.loads(files[selected[1]]) == sbom(version, commit, toolchain, modules, selected[0],
                                                 sha(files[selected[0]])), 'sbom-mismatch')
    document = json.loads(files['provenance-linux.intoto.json'])
    invocation = document['predicate']['runDetails']['metadata']['invocationId']
    require(document == provenance({k: v for k, v in files.items() if k != 'provenance-linux.intoto.json'},
                                   version, commit, toolchain, invocation), 'provenance-mismatch')
    return {'version': version, 'commit': commit, 'goos': 'linux', 'goarch': 'amd64',
            'go_toolchain': toolchain, 'invocation': invocation,
            'digests': {k: sha(v) for k, v in files.items()}, 'publisher_signature_checked': False}


def build(source, version, output, toolchain=None):
    env = dict(os.environ, CGO_ENABLED='0', GOOS='linux', GOARCH='amd64')
    if toolchain:
        # A caller's own Go settings must not change the rebuilt bytes.
        for name in ('GOFLAGS', 'GOAMD64', 'GOEXPERIMENT', 'GOFIPS140'):
            env.pop(name, None)
        env.update(GOTOOLCHAIN=toolchain, GOWORK='off', GOENV='off')
    run(['go', 'build', '-buildvcs=true', '-trimpath', '-ldflags',
         '-s -w -X main.version=' + version + ' -X main.channel=stable', '-o', str(output), './cmd/c6s'], source, env)


def reproduce(archive, source, version):
    """Rebuild a published tag and compare it with the downloaded archive.

    The archive's executable is only read. The rebuild uses a private clone, so the
    caller's checkout and uncommitted files are neither used nor changed.
    """
    names(version)
    members = archive_members(archive.read_bytes())
    with tempfile.TemporaryDirectory(prefix='c6s-linux-reproduce-') as temporary:
        clone = Path(temporary) / 'source'
        run(['git', 'clone', '--quiet', '--no-checkout', str(source), str(clone)], source)
        run(['git', '-c', 'advice.detachedHead=false', 'checkout', '--quiet', 'refs/tags/' + version], clone)
        commit = run(['git', 'rev-parse', 'HEAD'], clone)
        toolchain, settings, _ = build_info(members['c6s'], clone)
        require(settings.get('vcs.revision') == commit, 'binary-source-mismatch')
        rebuilt = Path(temporary) / 'c6s'
        build(clone, version, rebuilt, toolchain)
        require(rebuilt.read_bytes() == members['c6s'], 'rebuilt-binary-differs')
        for name in ('LICENSE', 'THIRD_PARTY_NOTICES.md'):
            require(members[name] == (clone / name).read_bytes(), 'notice-source-mismatch')
    return {'version': version, 'commit': commit, 'go_toolchain': toolchain, 'reproduced': True,
            'binary_sha256': sha(members['c6s']), 'archive_sha256': sha(archive.read_bytes()),
            'publisher_signature_checked': False}


def package(directory, source, version, fixture=False):
    selected = names(version)
    require(platform.system() == 'Linux' and platform.machine() in ('x86_64', 'amd64'), 'native-linux-amd64-required')
    require(not directory.exists() and not directory.is_symlink(), 'output-already-exists')
    require(not run(['git', 'status', '--porcelain'], source), 'source-not-clean')
    commit = run(['git', 'rev-parse', 'HEAD'], source)
    require(run(['git', 'rev-parse', '--verify', 'refs/tags/' + version + '^{commit}'], source) == commit,
            'source-tag-mismatch')
    if fixture:
        require(version == 'v0.0.0-test', 'fixture-not-a-release')
        invocation = 'local-fixture'
    else:
        require(os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('GITHUB_REPOSITORY') == 'c6svault/cli'
                and os.environ.get('GITHUB_SHA') == commit and os.environ.get('GITHUB_REF_NAME') == version,
                'workflow-source-mismatch')
        invocation = SOURCE_URI + '/actions/runs/' + os.environ['GITHUB_RUN_ID'] + '/attempts/' + os.environ['GITHUB_RUN_ATTEMPT']
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='c6s-linux-package-', dir=directory.parent) as temporary:
        staging = Path(temporary)
        binary = staging / 'c6s'
        build(source, version, binary)
        require(run([str(binary), 'version'], source) == 'c6s ' + version
                and run([str(binary), 'channel'], source) == 'stable', 'runtime-version-channel-mismatch')
        run([str(binary), 'protocol', 'verify'], source)
        toolchain, settings, modules = build_info(binary.read_bytes(), source)
        require(settings.get('vcs.revision') == commit, 'binary-source-mismatch')
        output = staging / 'output'
        output.mkdir()
        # A fixed gzip header keeps repeated packaging of one commit byte-identical.
        with open(output / selected[0], 'wb') as raw, \
                gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as packed, \
                tarfile.open(fileobj=packed, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            for name, data, mode in [('c6s', binary.read_bytes(), 0o755), ('LICENSE', (source / 'LICENSE').read_bytes(), 0o644),
                                     ('THIRD_PARTY_NOTICES.md', (source / 'THIRD_PARTY_NOTICES.md').read_bytes(), 0o644)]:
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime, info.uid, info.gid = len(data), mode, 0, 0, 0
                archive.addfile(info, io.BytesIO(data))
        (output / selected[1]).write_bytes(encode(sbom(version, commit, toolchain, modules, selected[0], sha((output / selected[0]).read_bytes()))))
        shutil.copyfile(source / 'install-linux.sh', output / 'install-linux.sh')
        (output / 'publisher.pub').write_text(PUBLISHER)
        files = {name: (output / name).read_bytes() for name in selected}
        files['checksums-linux.txt'] = ''.join(sha(files[n]) + '  ' + n + '\n' for n in selected).encode()
        (output / 'checksums-linux.txt').write_bytes(files['checksums-linux.txt'])
        (output / 'provenance-linux.intoto.json').write_bytes(encode(provenance(files, version, commit, toolchain, invocation)))
        verify(output, source, version, commit)
        os.rename(output, directory)
    return verify(directory, source, version, commit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['package', 'verify', 'reproduce'])
    parser.add_argument('--version', required=True)
    parser.add_argument('--commit')
    parser.add_argument('--source-dir', type=Path, default=Path.cwd())
    parser.add_argument('--fixture', action='store_true')
    parser.add_argument('directory', type=Path, help='release directory, or the archive to reproduce')
    args = parser.parse_args()
    if args.mode == 'package':
        result = package(args.directory.resolve(), args.source_dir.resolve(), args.version, args.fixture)
    elif args.mode == 'reproduce':
        require(not args.fixture and args.commit is None, 'reproduce-takes-the-tag-commit')
        result = reproduce(args.directory.resolve(), args.source_dir.resolve(), args.version)
    else:
        require(not args.fixture and args.commit is not None, 'verification-requires-independent-commit')
        result = verify(args.directory, args.source_dir, args.version, args.commit)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Only this file's fixed codes are shown; other errors can hold paths or environment.
        code = str(error) if type(error) is ValueError and re.fullmatch(r'[a-z0-9-]+', str(error)) else 'unexpected-error'
        print('error: Linux release validation failed: ' + code, file=sys.stderr)
        sys.exit(1)
