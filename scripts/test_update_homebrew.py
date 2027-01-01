#!/usr/bin/env python3
import unittest

import update_homebrew as homebrew

FORMULA = '''class C6sCli < Formula
  url "https://example.invalid/old.tar.gz"
  version "0.1.0"
  sha256 "%s"
  license "GPL-3.0-only"
end
''' % ('0' * 64)
SUMS = '%s  c6s_v1.2.3_darwin_arm64.tar.gz\n%s  c6s_v1.2.3_darwin_universal.tar.gz\n' % ('a' * 64, 'b' * 64)


class Update(unittest.TestCase):
    def test_points_at_the_release(self):
        text = homebrew.update(FORMULA, 'v1.2.3', SUMS)
        self.assertIn('url "https://github.com/c6svault/cli/releases/download/v1.2.3/c6s_v1.2.3_darwin_arm64.tar.gz"', text)
        self.assertIn('version "1.2.3"', text)
        self.assertIn('sha256 "' + 'a' * 64 + '"', text)
        self.assertIn('license "GPL-3.0-only"', text)

    def test_formula_without_a_version_line(self):
        text = homebrew.update(FORMULA.replace('  version "0.1.0"\n', ''), 'v1.2.3', SUMS)
        self.assertNotIn('version', text)

    def test_refuses_a_wrong_version_or_checksum_list(self):
        for version, sums in (('v1.2', SUMS), ('v1.2.3"', SUMS), ('v1.2.4', SUMS), ('v1.2.3', SUMS + SUMS)):
            with self.subTest(version=version), self.assertRaises(ValueError):
                homebrew.update(FORMULA, version, sums)

    def test_beta_has_its_own_formula(self):
        self.assertEqual(homebrew.formula_name('v1.2.3-beta.1'), 'c6s-beta.rb')
        self.assertEqual(homebrew.formula_name('v1.2.3'), 'c6s-cli.rb')


if __name__ == '__main__':
    unittest.main()
