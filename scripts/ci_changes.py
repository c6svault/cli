#!/usr/bin/env python3
"""Decides for CI whether a change can affect the program, its packages or their tests.

usage: ci_changes.py BEFORE    prints code=true or code=false for the change from BEFORE to HEAD

After a merge, only the commits of main that the pull request's branch did not have count, because
the pull request checked the rest. Without a clear answer everything runs.
"""
import json
import os
import subprocess
import sys

# Only people and GitHub use these. THIRD_PARTY_NOTICES.md is not here, because packages contain it.
NO_CODE_FILES = {'.gitleaks.toml', '.gitleaksignore', '.github/CODEOWNERS', '.github/dependabot.yml',
                 'AGENTS.md', 'CODE_OF_CONDUCT.md', 'CONTRIBUTING.md', 'NOTICE', 'README.md', 'SECURITY.md'}
NO_CODE_FOLDER = '.github/ISSUE_TEMPLATE/'
# The build caches are named after these. Only a run on main can save a cache for everyone.
CACHE_FILES = {'go.mod', 'go.sum', 'mise.toml'}


def output(*command):
    run = subprocess.run(command, capture_output=True)
    return os.fsdecode(run.stdout) if run.returncode == 0 else None


def names(*command):
    """The files that a git command lists, both names of a moved one, or None where it fails."""
    listed = output('git', *command, '--name-only', '--no-renames', '-z')
    return None if listed is None else [name for name in listed.split('\0') if name]


def files(base):
    return names('diff', base, 'HEAD') if base.strip('0') else None


def files_of_other_commits(head):
    """Each commit counts, so that a change and its later removal don't cancel each other out."""
    return names('log', '--format=', f'{head}..HEAD^1')


def affects_code(changed):
    return changed is None or any(
        name not in NO_CODE_FILES and not name.startswith(NO_CODE_FOLDER)
        and not (name.startswith('docs/') and name.endswith('.md'))
        and not (name.startswith('internal/') and name.endswith('/README.md')) for name in changed)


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


def needed(before, event, commit, api=github, compare=files, others=files_of_other_commits, fetch=output):
    changed = compare(before)
    if event == 'push' and changed is not None and not CACHE_FILES.intersection(changed):
        head = checked_commit(api, commit)
        if head and fetch('git', 'fetch', '--quiet', 'origin', head) is not None:
            changed = others(head)
    return affects_code(changed)


if __name__ == '__main__':
    line = f"code={str(needed(sys.argv[1], os.environ['GITHUB_EVENT_NAME'], os.environ['GITHUB_SHA'])).lower()}"
    print(line)
    with open(os.environ['GITHUB_OUTPUT'], 'a') as result:
        result.write(line + '\n')
