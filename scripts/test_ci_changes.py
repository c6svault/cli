#!/usr/bin/env python3
import os
import subprocess
import tempfile
import unittest

import ci_changes as ci

HEAD, MERGED, BEFORE = 'a' * 40, 'b' * 40, 'c' * 40


class Changes(unittest.TestCase):
    def test_only_text_needs_no_build(self):
        self.assertFalse(ci.affects_code(['README.md', 'docs/LINUX.md', '.github/dependabot.yml', 'internal/teamrequest/README.md']))
        self.assertFalse(ci.affects_code([]))

    def test_everything_else_is_code(self):
        for name in ('cmd/c6s/main.go', 'go.sum', 'install.sh', '.gitignore', 'Makefile', 'LICENSE', 'THIRD_PARTY_NOTICES.md',
                     '.github/workflows/ci.yml', 'internal/teamrequest/testdata/a.md', 'docs/example_test.go', 'new.txt'):
            with self.subTest(name=name):
                self.assertTrue(ci.affects_code(['README.md', name]))

    def test_an_unknown_base_is_code(self):
        self.assertIsNone(ci.files('0' * 40))
        self.assertIsNone(ci.files('f' * 40))
        self.assertTrue(ci.affects_code(None))


class AfterMerge(unittest.TestCase):
    def needed(self, changed, others=(), event='push', passed=1, merged=MERGED, fetched=''):
        def api(path):
            if path.startswith('commits/'):
                return [{'merge_commit_sha': merged, 'head': {'sha': HEAD}}]
            self.assertIn(f'head_sha={HEAD}&status=success', path)
            return {'total_count': passed}
        return ci.needed(BEFORE, event, MERGED, api, lambda base: changed, lambda head: others, lambda *command: fetched)

    def test_what_the_pull_request_checked_is_not_repeated(self):
        self.assertFalse(self.needed(['install.sh']))
        self.assertFalse(self.needed(['install.sh'], ['README.md']))

    def test_code_that_reached_main_meanwhile_is_checked(self):
        self.assertTrue(self.needed(['install.sh'], ['cmd/c6s/main.go']))

    def test_without_a_clear_answer_it_runs(self):
        for case in ({'passed': 0}, {'merged': HEAD}, {'fetched': None}, {'event': 'pull_request'}, {'others': None}):
            with self.subTest(case=case):
                self.assertTrue(self.needed(['install.sh'], **case))
        self.assertTrue(self.needed(None))

    def test_a_new_build_cache_is_saved_on_main(self):
        self.assertTrue(self.needed(['go.sum']))


class Git(unittest.TestCase):
    """The same commands in a repository of their own."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)
        self.git('init', '-q', '-b', 'main')
        self.commit('start.txt', 'a')

    def git(self, *command):
        subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false',
                        *command], check=True, capture_output=True)

    def commit(self, name, text):
        with open(name, 'w') as file:
            file.write(text)
        self.git('add', '.')
        self.git('commit', '-qm', 'change')

    def test_a_change_that_was_taken_back_counts(self):
        self.git('branch', 'pull')
        self.commit('start.txt', 'b')
        self.commit('start.txt', 'a')
        self.commit('pulled.txt', 'squashed')
        self.assertEqual(set(ci.files_of_other_commits('pull')), {'start.txt'})
        self.assertEqual(ci.files('pull'), ['pulled.txt'])

    def test_any_file_name(self):
        self.commit(os.fsdecode(b'\xff\n.txt'), 'x')
        self.assertEqual(ci.files('HEAD^1'), [os.fsdecode(b'\xff\n.txt')])


if __name__ == '__main__':
    unittest.main()
