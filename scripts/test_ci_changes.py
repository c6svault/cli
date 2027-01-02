#!/usr/bin/env python3
import unittest

import ci_changes as ci

HEAD, MERGED, BEFORE = 'a' * 40, 'b' * 40, 'c' * 40


class Changes(unittest.TestCase):
    def test_only_text_needs_no_build(self):
        self.assertFalse(ci.affects_code(['README.md', 'docs/LINUX.md', '.github/dependabot.yml', 'internal/teamrequest/README.md']))
        self.assertFalse(ci.affects_code([]))

    def test_everything_else_is_code(self):
        for name in ('cmd/c6s/main.go', 'go.sum', 'install.sh', 'Makefile', 'LICENSE', 'THIRD_PARTY_NOTICES.md',
                     '.github/workflows/ci.yml', 'internal/teamrequest/testdata/a.md', 'new.txt'):
            with self.subTest(name=name):
                self.assertTrue(ci.affects_code(['README.md', name]))

    def test_an_unknown_base_is_code(self):
        self.assertIsNone(ci.files('0' * 40))
        self.assertIsNone(ci.files('f' * 40))
        self.assertTrue(ci.affects_code(None))


class AfterMerge(unittest.TestCase):
    def needed(self, changed, event='push', passed=1, merged=MERGED, fetched=''):
        def api(path):
            if path.startswith('commits/'):
                return [{'merge_commit_sha': merged, 'head': {'sha': HEAD}}]
            self.assertIn(f'head_sha={HEAD}&status=success', path)
            return {'total_count': passed}
        return ci.needed(BEFORE, event, MERGED, api, changed.get, lambda *command: fetched)

    def test_what_the_pull_request_checked_is_not_repeated(self):
        self.assertFalse(self.needed({BEFORE: ['install.sh'], HEAD: []}))
        self.assertFalse(self.needed({BEFORE: ['install.sh'], HEAD: ['README.md']}))

    def test_code_that_reached_main_meanwhile_is_checked(self):
        self.assertTrue(self.needed({BEFORE: ['install.sh'], HEAD: ['cmd/c6s/main.go']}))

    def test_without_a_clear_answer_it_runs(self):
        changed = {BEFORE: ['install.sh'], HEAD: []}
        self.assertTrue(self.needed(changed, passed=0))
        self.assertTrue(self.needed(changed, merged=HEAD))
        self.assertTrue(self.needed(changed, fetched=None))
        self.assertTrue(self.needed(changed, event='pull_request'))
        self.assertTrue(self.needed({HEAD: []}))

    def test_a_new_build_cache_is_saved_on_main(self):
        self.assertTrue(self.needed({BEFORE: ['go.sum'], HEAD: []}))


if __name__ == '__main__':
    unittest.main()
