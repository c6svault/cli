#!/usr/bin/env python3
"""Stdlib-only reporter tests; fake Go never accesses credentials or services."""

import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "security_campaign", Path(__file__).with_name("security-campaign.py"))
campaign = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(campaign)
PRIVATE = "synthetic-private-output-never-report"
CLEAN = {"head": "a" * 40, "tree": "b" * 40, "clean": True}
GO = {"version": "go1.27.0", "os": "linux", "arch": "amd64"}


def options(rounds=2):
    return argparse.Namespace(seed=20261001, rounds=rounds, timeout_seconds=2)


def event_stream(rounds=2, subtests=True):
    events = []
    for package, tests in campaign.EXPECTED.items():
        events.append({"Action": "start", "Package": package})
        for _ in range(rounds):
            for test in tests:
                events.append({"Action": "run", "Package": package, "Test": test})
                if subtests:
                    child = test + "/" + PRIVATE
                    events.extend([
                        {"Action": "run", "Package": package, "Test": child},
                        {"Action": "output", "Package": package, "Test": child, "Output": PRIVATE},
                        {"Action": "pass", "Package": package, "Test": child},
                    ])
                events.append({"Action": "pass", "Package": package, "Test": test})
        events.append({"Action": "pass", "Package": package})
    return events


def feed(collector, stream):
    for event in stream:
        collector.consume(json.dumps(event).encode())


class ParserTests(unittest.TestCase):
    def test_defaults_and_limits(self):
        result = campaign.arguments(["--output", "/tmp/unused"])
        self.assertEqual((result.seed, result.rounds, result.timeout_seconds), (20261001, 5, 600))
        result = campaign.arguments(["--output", "/tmp/unused", "--seed", str(2**63 - 1),
                                     "--rounds", "100", "--timeout-seconds", "1"])
        self.assertEqual(result.seed, 2**63 - 1)
        self.assertEqual(campaign.arguments(["--output", "/tmp/x", "--seed", "0"]).seed, 0)

    def test_invalid_arguments_never_echo_input(self):
        for flag, raw in (("--seed", "-1"), ("--seed", str(2**63)), ("--seed", PRIVATE),
                          ("--rounds", "0"), ("--rounds", "101"), ("--rounds", "1.5"),
                          ("--timeout-seconds", "0"), ("--timeout-seconds", "601"),
                          ("--" + PRIVATE, PRIVATE)):
            with self.subTest(flag=flag, raw=raw), contextlib.redirect_stderr(io.StringIO()) as error:
                with self.assertRaises(SystemExit) as caught:
                    campaign.arguments(["--output", "/tmp/unused", flag, raw])
                self.assertEqual(caught.exception.code, 2)
                self.assertEqual(error.getvalue(), "security campaign: invalid arguments\n")


class EventTests(unittest.TestCase):
    def test_pass_counts_and_output_redaction(self):
        collector = campaign.Events(2)
        feed(collector, event_stream())
        self.assertEqual(collector.finish(), [])
        summary = json.dumps(collector.summary())
        self.assertNotIn(PRIVATE, summary)
        self.assertTrue(all(row["runs"] == 2 and row["passes"] == 2
                            and row["subtest_passes"] == 2 and row["status"] == "passed"
                            for row in collector.summary()))

    def test_no_tests_missing_group_and_wrong_rounds(self):
        for stream in ([], event_stream(1), event_stream(3),
                       [event for event in event_stream()
                        if not event.get("Test", "").startswith(next(iter(campaign.EXPECTED.values()))[0])]):
            with self.subTest(size=len(stream)):
                collector = campaign.Events(2)
                feed(collector, stream)
                self.assertIn("wrong_test_count", collector.finish())

    def test_skip_or_fail_any_test_fails_campaign(self):
        for action, code in (("skip", "test_skipped"), ("fail", "test_failed")):
            for subtest in (False, True):
                stream = event_stream()
                selected = next(event for event in stream if event["Action"] == "pass"
                                and bool("/" in event.get("Test", "")) == subtest and "Test" in event)
                selected["Action"] = action
                collector = campaign.Events(2)
                feed(collector, stream)
                self.assertIn(code, collector.finish())
                self.assertTrue(any(row["status"] == "failed" for row in collector.summary()))

    def test_package_failure_skip_and_missing_terminal(self):
        for action in ("fail", "skip", None):
            stream = event_stream()
            if action is None:
                stream.pop()
            else:
                stream[-1]["Action"] = action
            collector = campaign.Events(2)
            feed(collector, stream)
            self.assertIn("incomplete_package_events", collector.finish())

    def test_malformed_json_and_invalid_schema(self):
        samples = [b"", b"{", b"[]", b"null", b"\xff", b'{"Action":"run","Action":"pass"}',
                   b'{"Action":NaN}', json.dumps({"Action": "output", "Package": PRIVATE}).encode(),
                   json.dumps({"Action": "output", "Package": next(iter(campaign.EXPECTED)),
                               "Output": 1}).encode()]
        for sample in samples:
            with self.subTest(sample=sample), self.assertRaises(campaign.CampaignError):
                campaign.Events(2).consume(sample)

    def test_unexpected_and_out_of_order_events(self):
        package = next(iter(campaign.EXPECTED))
        test = campaign.EXPECTED[package][0]
        for events in ([{"Action": "run", "Package": package, "Test": test}],
                       [{"Action": "start", "Package": package},
                        {"Action": "pass", "Package": package, "Test": test}],
                       [{"Action": "start", "Package": package},
                        {"Action": "run", "Package": package, "Test": PRIVATE}],
                       [{"Action": "start", "Package": package},
                        {"Action": "run", "Package": package, "Test": test},
                        {"Action": "run", "Package": package, "Test": test}],
                       [{"Action": "start", "Package": package},
                        {"Action": "pass", "Package": package},
                        {"Action": "pass", "Package": package}]):
            with self.subTest(events=events), self.assertRaises(campaign.CampaignError):
                feed(campaign.Events(2), events)

    def test_parallel_pause_continue_is_supported(self):
        stream = event_stream()
        stream.insert(2, {**stream[1], "Action": "pause"})
        stream.insert(3, {**stream[1], "Action": "cont"})
        collector = campaign.Events(2)
        feed(collector, stream)
        self.assertEqual(collector.finish(), [])


class ExecutionTests(unittest.TestCase):
    def simulate(self, identities=None, failure=None):
        def fake_tests(root, seed, rounds, timeout, events):
            if failure:
                raise failure
            feed(events, event_stream(rounds))
        with mock.patch.object(campaign, "source_identity", side_effect=identities or [CLEAN, CLEAN]), \
                mock.patch.object(campaign, "go_toolchain", return_value=GO), \
                mock.patch.object(campaign, "run_tests", side_effect=fake_tests) as run:
            report = campaign.execute(Path("/unused"), options())
        return report, run

    def test_success_has_exact_source_and_toolchain(self):
        report, run = self.simulate()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["source"], {"initial": CLEAN, "final": CLEAN})
        self.assertEqual(report["go"], GO)
        self.assertEqual(report["seed"], 20261001)
        self.assertEqual(report["rounds"], 2)
        self.assertEqual(run.call_count, 1)
        self.assertNotIn(PRIVATE, json.dumps(report))

    def test_initial_dirty_is_rejected_before_go(self):
        dirty = {**CLEAN, "clean": False}
        report, run = self.simulate([dirty, dirty])
        self.assertEqual(report["status"], "failed")
        self.assertIn("source_dirty", report["errors"])
        run.assert_not_called()

    def test_changed_head_tree_or_worktree_never_passes(self):
        for final in ({**CLEAN, "head": "c" * 40}, {**CLEAN, "tree": "d" * 40},
                      {**CLEAN, "clean": False}):
            report, _ = self.simulate([CLEAN, final])
            self.assertIn("source_changed", report["errors"])
            self.assertEqual(report["status"], "failed")

    def test_exceptions_do_not_expose_values(self):
        for failure in (RuntimeError(PRIVATE), OSError(PRIVATE), KeyboardInterrupt()):
            report, _ = self.simulate(failure=failure)
            self.assertEqual(report["status"], "failed")
            self.assertNotIn(PRIVATE, json.dumps(report))

    def test_final_source_read_failure_never_passes(self):
        report, _ = self.simulate([CLEAN, OSError(PRIVATE)])
        self.assertIn("source_unavailable", report["errors"])
        self.assertEqual(report["status"], "failed")


class FileAndSourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.root = self.directory / "repo"
        self.root.mkdir()

    def test_fresh_output_is_private_and_never_overwritten(self):
        path = self.directory / "report.json"
        with campaign.reserve_report(path, self.root) as output:
            output.write("original")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with self.assertRaises(campaign.CampaignError):
            campaign.reserve_report(path, self.root)
        self.assertEqual(path.read_text(), "original")

    def test_repository_and_symlink_outputs_rejected(self):
        for path in (self.root / "report.json", self.root / ".ignored-report"):
            with self.assertRaises(campaign.CampaignError):
                campaign.reserve_report(path, self.root)
            self.assertFalse(path.exists())
        alias = self.directory / "repo-link"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(campaign.CampaignError):
            campaign.reserve_report(alias / "report.json", self.root)
        target = self.directory / "uncreated"
        link = self.directory / "report-link"
        link.symlink_to(target)
        with self.assertRaises(campaign.CampaignError):
            campaign.reserve_report(link, self.root)
        self.assertFalse(target.exists())

    def test_root_alias_is_normalized_before_containment_check(self):
        alias = self.directory / "root-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(campaign.CampaignError):
            with campaign.reserve_report(alias / "report.json", alias):
                pass
        self.assertFalse((self.root / "report.json").exists())

    def test_real_git_dirty_tracked_untracked_and_ignored(self):
        def git(*args):
            return subprocess.run(["git", *args], cwd=self.root, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, check=True).stdout.decode().strip()
        git("init", "-q")
        source = self.root / "source.txt"
        source.write_text("original\n")
        (self.root / ".gitignore").write_text("ignored\n")
        git("add", "source.txt", ".gitignore")
        git("-c", "user.name=Reporter Test", "-c", "user.email=reporter@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "test: Create fixture")
        clean = campaign.source_identity(self.root)
        self.assertTrue(clean["clean"])
        self.assertEqual(clean["head"], git("rev-parse", "HEAD"))
        self.assertEqual(clean["tree"], git("rev-parse", "HEAD^{tree}"))
        (self.root / "ignored").write_text(PRIVATE)
        self.assertEqual(campaign.source_identity(self.root), clean)
        source.write_text("changed\n")
        self.assertFalse(campaign.source_identity(self.root)["clean"])
        source.write_text("original\n")
        git("update-index", "--assume-unchanged", "source.txt")
        source.write_text("hidden change\n")
        self.assertFalse(campaign.source_identity(self.root)["clean"])
        git("update-index", "--no-assume-unchanged", "source.txt")
        source.write_text("original\n")
        git("update-index", "--skip-worktree", "source.txt")
        source.write_text("hidden change\n")
        self.assertFalse(campaign.source_identity(self.root)["clean"])
        git("update-index", "--no-skip-worktree", "source.txt")
        source.write_text("original\n")
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.directory / "unrelated")}):
            self.assertEqual(campaign.source_identity(self.root), clean)
        untracked = self.root / PRIVATE
        untracked.write_text(PRIVATE)
        self.assertFalse(campaign.source_identity(self.root)["clean"])
        untracked.unlink()
        source.write_text("staged\n")
        git("add", "source.txt")
        self.assertFalse(campaign.source_identity(self.root)["clean"])


class CleanupTests(unittest.TestCase):
    def child(self, state=0):
        child = mock.Mock()
        child.pid = 42424
        child.poll.return_value = state
        child.wait.return_value = 0
        return child

    def test_reap_before_signal_still_cleans_surviving_group_members(self):
        child = self.child()
        order = []
        child.poll.side_effect = lambda: order.append("poll") or 0
        child.wait.side_effect = lambda **kwargs: order.append("wait") or 0
        with mock.patch.object(campaign.os, "killpg", side_effect=lambda *args: order.append("signal")) as kill:
            campaign.kill_group(child)
        self.assertEqual(order, ["poll", "signal", "wait"])
        kill.assert_called_once_with(child.pid, signal.SIGKILL)
        child.wait.assert_called_once_with(timeout=5)

    def test_permission_race_reaps_and_retries_the_same_group(self):
        child = self.child()
        child.poll.side_effect = [None, 0]
        with mock.patch.object(campaign.os, "killpg", side_effect=[PermissionError(PRIVATE), ProcessLookupError()]) as kill:
            campaign.kill_group(child)
        self.assertEqual(kill.call_args_list, [mock.call(child.pid, signal.SIGKILL)] * 2)
        child.wait.assert_called_once_with(timeout=5)

    def test_live_permission_denial_is_a_value_free_failure(self):
        child = self.child(None)
        with mock.patch.object(campaign.os, "killpg", side_effect=PermissionError(PRIVATE)), \
                self.assertRaises(campaign.CampaignError) as caught:
            campaign.kill_group(child)
        self.assertEqual(caught.exception.args, ("test_cleanup_failed",))
        child.wait.assert_not_called()

    def test_stdout_is_closed_when_group_cleanup_fails(self):
        child = self.child()
        selector = mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.get_map.return_value = {}
        with mock.patch.object(campaign.subprocess, "Popen", return_value=child), \
                mock.patch.object(campaign.selectors, "DefaultSelector", return_value=selector), \
                mock.patch.object(campaign, "kill_group", side_effect=campaign.CampaignError("test_cleanup_failed")), \
                self.assertRaises(campaign.CampaignError):
            campaign.run_tests(Path("/unused"), 0, 1, 1, campaign.Events(1))
        child.stdout.close.assert_called_once_with()


class FakeToolTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.go = self.directory / "go"

    def fake(self, body):
        self.go.write_text("#!" + sys.executable + "\nimport json, os, subprocess, sys, time\n" + body)
        self.go.chmod(0o700)
        patcher = mock.patch.dict(os.environ, {"PATH": str(self.directory) + os.pathsep + os.environ["PATH"]})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_real_stream_and_exact_command_seed(self):
        expected_args = ["test", "-json", "-race", "-p", "1", "-parallel", "1", "-count", "2", "-shuffle", "20261001",
                         "-run", "^TestSecurityCampaign", "./internal/account", "./internal/command"]
        self.fake("assert sys.argv[1:] == " + repr(expected_args) + "\n"
                  "assert os.environ['C6S_CAMPAIGN_SEED'] == '20261001'\n"
                  "assert os.environ['GOFLAGS'] == '' and os.environ['GOENV'] == 'off'\n"
                  "assert os.environ['GOWORK'] == 'off'\n"
                  "assert os.environ['GORACE'] == 'halt_on_error=1'\n"
                  "sys.stderr.write(" + repr(PRIVATE) + ")\n"
                  "for event in " + repr(event_stream()) + ": print(json.dumps(event), flush=True)\n")
        collector = campaign.Events(2)
        campaign.run_tests(self.directory, 20261001, 2, 2, collector)
        self.assertEqual(collector.finish(), [])
        self.assertNotIn(PRIVATE, json.dumps(collector.summary()))

    def test_tool_failure_malformed_and_truncated_stream(self):
        for body, code in (("print(" + repr(PRIVATE) + ")\n", "malformed_json"),
                           ("sys.stdout.write('{')\n", "truncated_json"),
                           ("sys.stderr.write(" + repr(PRIVATE) + "); sys.exit(3)\n", "test_tool_failed")):
            self.fake(body)
            with self.subTest(code=code), self.assertRaises(campaign.CampaignError) as caught:
                campaign.run_tests(self.directory, 20261001, 2, 2, campaign.Events(2))
            self.assertEqual(caught.exception.args, (code,))

    def test_timeout_kills_descendants(self):
        heartbeat = self.directory / "heartbeat"
        child = "import time\nwhile True:\n with open(" + repr(str(heartbeat)) + ", 'a') as f: f.write('x')\n time.sleep(0.03)\n"
        self.fake("subprocess.Popen([sys.executable, '-c', " + repr(child) + "])\n"
                  "time.sleep(30)\n")
        with self.assertRaises(campaign.CampaignError) as caught:
            campaign.run_tests(self.directory, 0, 1, 1, campaign.Events(1))
        self.assertEqual(caught.exception.args, ("test_timeout",))
        self.assertTrue(heartbeat.exists())
        size = heartbeat.stat().st_size
        time.sleep(0.15)
        self.assertEqual(heartbeat.stat().st_size, size)

    def test_timeout_cleans_descendants_after_parent_exit(self):
        heartbeat = self.directory / "orphan-heartbeat"
        child = "import time\nwhile True:\n with open(" + repr(str(heartbeat)) + ", 'a') as f: f.write('x')\n time.sleep(0.03)\n"
        self.fake("subprocess.Popen([sys.executable, '-c', " + repr(child) + "])\n"
                  "sys.exit(0)\n")
        with self.assertRaises(campaign.CampaignError) as caught:
            campaign.run_tests(self.directory, 0, 1, 1, campaign.Events(1))
        self.assertEqual(caught.exception.args, ("test_timeout",))
        self.assertTrue(heartbeat.exists())
        size = heartbeat.stat().st_size
        time.sleep(0.15)
        self.assertEqual(heartbeat.stat().st_size, size)

    def test_go_version_is_validated(self):
        for raw, valid in (("go version go1.27.0 linux/amd64", True),
                           ("go version go1.26.0 linux/amd64", False),
                           (PRIVATE, False)):
            self.fake("print(" + repr(raw) + ")\n")
            if valid:
                self.assertEqual(campaign.go_toolchain(self.directory, 0), GO)
            else:
                with self.assertRaises(campaign.CampaignError):
                    campaign.go_toolchain(self.directory, 0)

    def test_main_success_failure_and_no_overwrite(self):
        for status, expected_code in (("passed", 0), ("failed", 1)):
            path = self.directory / (status + ".json")
            with mock.patch.object(campaign, "execute", return_value={"status": status}), \
                    contextlib.redirect_stdout(io.StringIO()) as output, \
                    contextlib.redirect_stderr(io.StringIO()) as error:
                code = campaign.main(["--output", str(path)])
            self.assertEqual(code, expected_code)
            self.assertEqual(json.loads(path.read_text()), {"status": status})
            self.assertNotIn(PRIVATE, output.getvalue() + error.getvalue())
            with mock.patch.object(campaign, "execute") as execute, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(campaign.main(["--output", str(path)]), 2)
            execute.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
