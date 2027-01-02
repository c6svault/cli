#!/usr/bin/env python3
"""Decides for CI whether a change can affect the program, its packages or their tests.

usage: ci_changes.py BEFORE    prints code=true or code=false for the change from BEFORE to HEAD

After a merge, main is compared with the commit that the pull request checked, so that only
what it did not check runs again. Without a clear answer everything runs.
"""
import json
import os
import subprocess
import sys

# Only people and GitHub use these. THIRD_PARTY_NOTICES.md is not here, because packages contain it.
NO_CODE_FILES = {'.gitignore', '.gitleaks.toml', '.gitleaksignore', '.github/CODEOWNERS', '.github/dependabot.yml',
                 'AGENTS.md', 'CODE_OF_CONDUCT.md', 'CONTRIBUTING.md', 'NOTICE', 'README.md', 'SECURITY.md'}
NO_CODE_FOLDERS = ('docs/', '.github/ISSUE_TEMPLATE/')
# The build caches are named after these. Only a run on main can save a cache for everyone.
CACHE_FILES = {'go.mod', 'go.sum', 'mise.toml'}


def output(*command):
    run = subprocess.run(command, capture_output=True, text=True)
    return run.stdout if run.returncode == 0 else None


def files(base):
    """The changed files, both names of a moved one, or None where git can't compare."""
    if not base.strip('0'):
        return None
    names = output('git', 'diff', '--name-only', '--no-renames', '-z', base, 'HEAD', '--')
    return None if names is None else [name for name in names.split('\0') if name]


def affects_code(names):
    return names is None or any(
        name not in NO_CODE_FILES and not name.startswith(NO_CODE_FOLDERS)
        and not (name.startswith('internal/') and name.endswith('/README.md')) for name in names)


def checked_commit(api, commit):
    """The last commit of the pull request that became this commit, if its CI run passed."""
    pulls = [pull for pull in api(f'commits/{commit}/pulls') or [] if pull['merge_commit_sha'] == commit]
    if not pulls:
        return None
    head = pulls[0]['head']['sha']
    runs = api(f'actions/workflows/ci.yml/runs?event=pull_request&head_sha={head}&status=success&per_page=1')
    return head if runs and runs['total_count'] else None


def github(path):
    answer = output('gh', 'api', f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}")
    return None if answer is None else json.loads(answer)


def needed(before, event, commit, api=github, compare=files, fetch=output):
    names = compare(before)
    if event == 'push' and affects_code(names) and names is not None and not CACHE_FILES.intersection(names):
        head = checked_commit(api, commit)
        if head and fetch('git', 'fetch', '--quiet', 'origin', head) is not None:
            names = compare(head)
    return affects_code(names)


if __name__ == '__main__':
    line = f"code={str(needed(sys.argv[1], os.environ['GITHUB_EVENT_NAME'], os.environ['GITHUB_SHA'])).lower()}"
    print(line)
    with open(os.environ['GITHUB_OUTPUT'], 'a') as result:
        result.write(line + '\n')
