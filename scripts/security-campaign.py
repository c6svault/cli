#!/usr/bin/env python3
"""Run the deterministic local security scenarios without retaining test output."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time


MODULE = "github.com/c6svault/cli"
EXPECTED = {
    MODULE + "/internal/account": (
        "TestSecurityCampaignRefreshClockBoundaries",
        "TestSecurityCampaignRefreshResponseClockSkew",
        "TestSecurityCampaignRefreshMetadataInterruption",
        "TestSecurityCampaignRefreshIndependentStores",
    ),
    MODULE + "/internal/command": (
        "TestSecurityCampaignApprovalClock",
        "TestSecurityCampaignApprovalCancellation",
        "TestSecurityCampaignInterruptedExecution",
    ),
}
MAX_LINE_BYTES = 1024 * 1024
MAX_STREAM_BYTES = 256 * 1024 * 1024
MAX_ACTIVE_TESTS = 10000


class CampaignError(Exception):
    """Only fixed, value-free failure codes may cross the reporting boundary."""


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "security campaign: invalid arguments\n")


def bounded_integer(lower, upper):
    def parse(raw):
        if not re.fullmatch(r"[0-9]{1,19}", raw):
            raise argparse.ArgumentTypeError("invalid integer")
        value = int(raw)
        if not lower <= value <= upper:
            raise argparse.ArgumentTypeError("integer outside allowed range")
        return value
    return parse


def arguments(argv):
    parser = SafeParser(description=__doc__)
    parser.add_argument("--seed", type=bounded_integer(0, 2**63 - 1), default=20261001)
    parser.add_argument("--rounds", type=bounded_integer(1, 100), default=5)
    parser.add_argument("--timeout-seconds", type=bounded_integer(1, 600), default=600)
    parser.add_argument("--output", required=True, help="fresh report file outside the repository")
    return parser.parse_args(argv)


def metadata_command(command, root, code, environment=None):
    try:
        result = subprocess.run(command, cwd=root, env=environment, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        raise CampaignError(code) from None
    if result.returncode != 0:
        raise CampaignError(code)
    return result.stdout


def source_identity(root):
    # An inherited alternate index/worktree must not bind evidence to other files.
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}

    def git(*args):
        return metadata_command(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c",
             "core.untrackedCache=false", *args], root, "source_unavailable", environment)

    top = git("rev-parse", "--show-toplevel").rstrip(b"\n")
    if Path(os.fsdecode(top)).resolve() != root.resolve():
        raise CampaignError("source_unavailable")
    identity = {}
    for key, revision in (("head", "HEAD"), ("tree", "HEAD^{tree}")):
        raw = git("rev-parse", "--verify", revision).strip()
        if not re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})", raw):
            raise CampaignError("source_unavailable")
        identity[key] = raw.decode("ascii")
    status = git("status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none")
    # Git status can hide edits marked assume-unchanged or skip-worktree.
    flags = git("ls-files", "-v", "-z")
    hidden = any(entry[:1].islower() or entry[:1] == b"S" for entry in flags.split(b"\0") if entry)
    identity["clean"] = not status and not hidden
    return identity


def test_environment(seed):
    environment = os.environ.copy()
    environment.update({"C6S_CAMPAIGN_SEED": str(seed), "GOENV": "off", "GOFLAGS": "",
                        "GOWORK": "off", "GORACE": "halt_on_error=1"})
    return environment


def go_toolchain(root, seed):
    raw = metadata_command(["go", "version"], root, "toolchain_unavailable", test_environment(seed))
    match = re.fullmatch(
        rb"go version (go([0-9]+)\.([0-9]+)(?:\.[0-9]+)?(?:beta[0-9]+|rc[0-9]+)?) "
        rb"([a-z0-9]+)/([a-z0-9]+)\s*", raw)
    if not match or (int(match[2]), int(match[3])) < (1, 27):
        raise CampaignError("unsupported_toolchain")
    return {"version": match[1].decode("ascii"), "os": match[4].decode("ascii"),
            "arch": match[5].decode("ascii")}


def reserve_report(raw_path, root):
    """Resolve the directory only: existing files and symlinks must fail O_EXCL."""
    try:
        root = root.resolve(strict=True)
        requested = Path(raw_path).absolute()
        parent = requested.parent.resolve(strict=True)
        path = parent / requested.name
        if path == root or root in path.parents:
            raise CampaignError("output_inside_repository")
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(requested.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
        finally:
            os.close(directory)
        try:
            os.fchmod(fd, 0o600)
            return os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
    except CampaignError:
        raise
    except (OSError, ValueError):
        raise CampaignError("output_unavailable") from None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("nonstandard JSON constant")


class Events:
    """Keep only fixed test names, aggregate counts and ephemeral hashed IDs."""

    def __init__(self, rounds):
        self.rounds = rounds
        self.errors = set()
        self.packages = {package: {"starts": 0, "passes": 0, "failures": 0, "skips": 0}
                         for package in EXPECTED}
        self.groups = {
            (package, test): {"runs": 0, "passes": 0, "failures": 0, "skips": 0,
                              "subtest_runs": 0, "subtest_passes": 0,
                              "subtest_failures": 0, "subtest_skips": 0}
            for package, tests in EXPECTED.items() for test in tests
        }
        self.active = {}

    def consume(self, line):
        try:
            event = json.loads(line.decode("utf-8"), object_pairs_hook=unique_object,
                               parse_constant=reject_constant)
        except (ValueError, UnicodeError, RecursionError):
            raise CampaignError("malformed_json") from None
        if not isinstance(event, dict):
            raise CampaignError("invalid_event")
        action = event.get("Action")
        package = event.get("Package")
        test = event.get("Test")
        if not isinstance(action, str) or not isinstance(package, str):
            raise CampaignError("invalid_event")
        if package not in EXPECTED:
            raise CampaignError("unexpected_package")
        if test is not None and (not isinstance(test, str) or not test):
            raise CampaignError("invalid_event")
        # Output is never emitted or persisted, including on parser errors.
        if action == "output":
            if not isinstance(event.get("Output"), str):
                raise CampaignError("invalid_event")
            return
        if action not in ("start", "run", "pause", "cont", "pass", "fail", "skip"):
            raise CampaignError("invalid_event")
        stats = self.packages[package]
        if test is None:
            if action == "start" and stats["starts"] == 0:
                stats["starts"] += 1
                return
            if (action not in ("pass", "fail", "skip") or stats["starts"] != 1
                    or sum(stats[key] for key in ("passes", "failures", "skips")) != 0
                    or any(key[0] == package for key in self.active)):
                raise CampaignError("invalid_package_sequence")
            stats[{"pass": "passes", "fail": "failures", "skip": "skips"}[action]] += 1
            if action != "pass":
                self.errors.add("package_failed" if action == "fail" else "test_skipped")
            return
        if (stats["starts"] != 1
                or sum(stats[key] for key in ("passes", "failures", "skips")) != 0):
            raise CampaignError("invalid_package_sequence")
        root = test.split("/", 1)[0]
        if root not in EXPECTED[package]:
            raise CampaignError("unexpected_test")
        counters = self.groups[(package, root)]
        prefix = "" if test == root else "subtest_"
        key = (package, hashlib.sha256(test.encode("utf-8")).digest())
        root_key = (package, hashlib.sha256(root.encode("utf-8")).digest())
        if prefix and root_key not in self.active:
            raise CampaignError("invalid_test_sequence")
        if action == "run":
            if key in self.active or len(self.active) >= MAX_ACTIVE_TESTS:
                raise CampaignError("invalid_test_sequence")
            self.active[key] = "running"
            counters[prefix + "runs"] += 1
        elif action in ("pause", "cont"):
            previous, following = ("running", "paused") if action == "pause" else ("paused", "running")
            if self.active.get(key) != previous:
                raise CampaignError("invalid_test_sequence")
            self.active[key] = following
        elif action in ("pass", "fail", "skip"):
            if self.active.get(key) != "running":
                raise CampaignError("invalid_test_sequence")
            del self.active[key]
            counters[prefix + {"pass": "passes", "fail": "failures", "skip": "skips"}[action]] += 1
            if action != "pass":
                self.errors.add("test_failed" if action == "fail" else "test_skipped")
        else:
            raise CampaignError("invalid_test_sequence")

    def finish(self):
        if self.active:
            self.errors.add("incomplete_test_events")
        for stats in self.packages.values():
            if stats != {"starts": 1, "passes": 1, "failures": 0, "skips": 0}:
                self.errors.add("incomplete_package_events")
        for stats in self.groups.values():
            if stats["runs"] != self.rounds or stats["passes"] != self.rounds:
                self.errors.add("wrong_test_count")
            if stats["subtest_runs"] != stats["subtest_passes"]:
                self.errors.add("incomplete_test_events")
        return sorted(self.errors)

    def summary(self):
        return [{"package": package, "test": test, **stats,
                 "status": "passed" if stats["runs"] == self.rounds
                 and stats["passes"] == self.rounds and not stats["failures"]
                 and not stats["skips"] and not stats["subtest_failures"]
                 and not stats["subtest_skips"]
                 and stats["subtest_runs"] == stats["subtest_passes"] else "failed"}
                for (package, test), stats in self.groups.items()]


def kill_group(process):
    # Darwin can report EPERM for a group containing only an unreaped zombie.
    # Reap completed parents, but still signal any surviving group members.
    process.poll()
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # The parent may have exited between poll and killpg. Retry only after
        # observing/reaping that exit; live permission failures must fail closed.
        if process.poll() is None:
            raise CampaignError("test_cleanup_failed") from None
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            raise CampaignError("test_cleanup_failed") from None
    except OSError:
        raise CampaignError("test_cleanup_failed") from None
    try:
        process.wait(timeout=5)
    except (OSError, subprocess.SubprocessError):
        raise CampaignError("test_cleanup_failed") from None


def run_tests(root, seed, rounds, timeout, events):
    command = ["go", "test", "-json", "-race", "-p", "1", "-parallel", "1", "-count", str(rounds), "-shuffle", str(seed),
               "-run", "^TestSecurityCampaign", "./internal/account", "./internal/command"]
    # Do not let ambient Go flags suppress tests or route raw build/test logs to files.
    environment = test_environment(seed)
    try:
        process = subprocess.Popen(command, cwd=root, env=environment,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
    except OSError:
        raise CampaignError("test_tool_failed") from None
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            pending = b""
            total = 0
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CampaignError("test_timeout")
                ready = selector.select(remaining)
                if not ready:
                    raise CampaignError("test_timeout")
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    selector.unregister(process.stdout)
                    if pending:
                        raise CampaignError("truncated_json")
                    break
                total += len(chunk)
                if total > MAX_STREAM_BYTES:
                    raise CampaignError("test_output_limit")
                pending += chunk
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    if len(line) > MAX_LINE_BYTES:
                        raise CampaignError("test_output_limit")
                    events.consume(line)
                if len(pending) > MAX_LINE_BYTES:
                    raise CampaignError("test_output_limit")
            try:
                returncode = process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise CampaignError("test_timeout") from None
            if returncode != 0:
                raise CampaignError("test_tool_failed")
    finally:
        # Kill descendants even if the go parent exited but left a pipe open.
        try:
            kill_group(process)
        finally:
            process.stdout.close()


def execute(root, options):
    events = Events(options.rounds)
    report = {"schema_version": 1, "status": "failed", "seed": options.seed,
              "rounds": options.rounds, "timeout_seconds": options.timeout_seconds,
              "source": {"initial": None, "final": None}, "go": None, "errors": []}
    errors = set()
    try:
        report["source"]["initial"] = source_identity(root)
        if not report["source"]["initial"]["clean"]:
            raise CampaignError("source_dirty")
        report["go"] = go_toolchain(root, options.seed)
        run_tests(root, options.seed, options.rounds, options.timeout_seconds, events)
    except CampaignError as error:
        errors.add(error.args[0])
    except KeyboardInterrupt:
        errors.add("interrupted")
    except Exception:
        errors.add("runner_failed")
    finally:
        try:
            report["source"]["final"] = source_identity(root)
            if not report["source"]["final"]["clean"]:
                errors.add("source_dirty")
            if report["source"]["initial"] != report["source"]["final"]:
                errors.add("source_changed")
        except Exception:
            errors.add("source_unavailable")
    errors.update(events.finish())
    report["errors"] = sorted(errors)
    report["groups"] = events.summary()
    report["packages"] = [{"package": package, **stats} for package, stats in events.packages.items()]
    if not errors:
        report["status"] = "passed"
    return report


def main(argv=None):
    options = arguments(argv)
    root = Path(__file__).resolve().parents[1]
    if os.name != "posix":
        print("security campaign: unsupported platform", file=sys.stderr)
        return 2
    try:
        with reserve_report(options.output, root) as destination:
            report = execute(root, options)
            json.dump(report, destination, sort_keys=True, indent=2)
            destination.write("\n")
            destination.flush()
            os.fsync(destination.fileno())
    except CampaignError as error:
        print("security campaign: " + error.args[0], file=sys.stderr)
        return 2
    except (Exception, KeyboardInterrupt):
        print("security campaign: report_failed", file=sys.stderr)
        return 2
    if report["status"] == "passed":
        print("security campaign passed")
        return 0
    print("security campaign failed; see value-free report", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
