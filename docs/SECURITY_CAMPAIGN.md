# Local security scenario campaign

This campaign exercises the CLI's refresh and approval/execution boundaries with
synthetic credentials, injected clocks, local HTTP fixtures, temporary stores,
and a real cancelable child process. It is a deterministic regression check, not
a production-security certification or acceptance of the parent security ticket.

## Run and replay

Use Python 3.9+ and Go 1.27+ on a POSIX host with race-detector support. Start from
a clean checkout containing the campaign implementation. Both tracked changes
and nonignored untracked files prevent execution; ignored files are permitted.
Assume-unchanged and skip-worktree index flags are rejected because they can hide
tracked edits. Inherited Git index/worktree overrides are not used.
Keep the output outside the checkout and choose a new filename for every run:

```sh
python3 scripts/test-security-campaign.py
python3 scripts/security-campaign.py \
  --seed 20261001 --rounds 5 --timeout-seconds 600 \
  --output /tmp/c6s-security-campaign-run-001.json
```

The default seed is `20261001`, rounds default to `5`, and the wall-clock test
timeout defaults to 600 seconds. Accepted seeds are decimal integers from zero
through `9223372036854775807`; rounds are 1–100; timeout is 1–600 seconds. No
random seed is chosen implicitly. To replay, check out the report's initial HEAD,
verify its tree, use the recorded Go version/platform, and run with the recorded
seed and rounds. A seed fixes generated fixtures and Go's test shuffle; it cannot
make OS scheduling or all race interleavings deterministic.

The runner executes:

```sh
C6S_CAMPAIGN_SEED=20261001 go test -json -race -count 5 -shuffle 20261001 \
  -run '^TestSecurityCampaign' ./internal/account ./internal/command
```

Prefer the Python runner for evidence. The direct Go command can expose raw test
diagnostics and does not enforce the source, completeness, timeout, or output
controls. The runner supplies the seed, disables ambient `GOFLAGS`, `GOENV`, and
workspace overrides, and fixes `GORACE=halt_on_error=1` so an inherited race-log
path cannot persist diagnostics. `PATH` selects Go; an external `GOCACHE` can be
used normally. It does not install or modify the toolchain.

## Required scenario groups

Every root below must run and pass exactly the requested number of rounds:

- `internal/account/TestSecurityCampaignRefreshClockBoundaries`: access-refresh
  threshold and refresh-expiry boundaries under injected clock offsets
- `internal/account/TestSecurityCampaignRefreshResponseClockSkew`: expiry
  validation of refresh responses under differing client clock offsets
- `internal/account/TestSecurityCampaignRefreshMetadataInterruption`: injected
  profile-metadata persistence failure, subsequent reload, and retry behavior
- `internal/account/TestSecurityCampaignRefreshIndependentStores`: independent
  store instances, refresh coordination, and persisted rotation
- `internal/command/TestSecurityCampaignApprovalClock`: approval wait expiry
  boundaries without local-clock authority escalation
- `internal/command/TestSecurityCampaignApprovalCancellation`: bounded transient
  retry and cancellation without unintended grant consumption or execution
- `internal/command/TestSecurityCampaignInterruptedExecution`: cancel a real
  child after a readiness handshake, both output streams, and synthetic
  attachment access; verify exit 130, consumed approval, no replay, attachment
  cleanup, and success of a new separately approved request

Adding or renaming a root requires updating the runner's fixed allowlist. Test
names nested below these roots are not included in the report.

## Evidence and fail-closed behavior

The versioned JSON report contains the initial and final Git HEAD/tree identities,
cleanliness flags, seed, rounds, timeout, validated Go version/OS/architecture,
allowlisted root/package counts, aggregate subtest counts, pass/fail status, and
fixed failure codes. It does not contain test `Output`, raw stdout/stderr,
arbitrary test names, commands from test fixtures, credentials, or exception
values. Test JSON is parsed in memory and discarded; stderr is discarded. Do not
enable shell tracing or bypass the runner to collect raw logs as CI artifacts.

Success requires a clean source identity before and after execution, unchanged
HEAD/tree, successful Go exit, complete package lifecycle events, and exact root
run/pass counts. Any skipped or failed root/subtest, missing root, malformed or
truncated JSON, unexpected package/root, invalid lifecycle sequence, excessive
output, timeout, tool failure, or changed source makes the report fail. Each JSON
line is limited to 1 MiB and the stream to 256 MiB. The wall-clock timeout kills
the inherited Go process group. The approved-execution fixture runs in its own
process group and uses a parent-death watchdog plus a one-minute lifetime bound;
the runner does not claim to kill arbitrary detached descendants. Source/toolchain
metadata commands have separate 15-second timeouts.

On POSIX, cleanup reaps an already completed parent before signalling its owned
process group, but still signals surviving members of that group. A signal that
races with parent exit is retried once after reaping; a permission denial while
the parent remains live is a failed cleanup, never ignored. The final parent wait
is bounded to five seconds. Cleanup failures use `test_cleanup_failed`, and the
captured stdout pipe is closed even when cleanup fails.

Output creation is exclusive and mode `0600`: existing files and symlinks are
rejected, never overwritten. Resolved output directories inside the repository
are rejected after canonicalizing both the output parent and repository root,
including macOS `/var` versus `/private/var` aliases. A startup/write failure
returns exit 2; completed failed evidence
returns exit 1; only completed passing evidence returns exit 0. A forcibly
interrupted report can be empty or incomplete, so consumers must require valid
JSON with `status: passed` and a successful runner exit. Never treat an older
report as evidence for a new invocation.

The stdlib test suite uses fake Go programs and temporary repositories to verify
redaction, missing/extra rounds, skips/failures, malformed/truncated streams,
source changes, output permissions/exclusivity, and descendant timeout cleanup.

## Limits and remaining acceptance

- No deployed server/database transaction, native application, signing or
  notarization, real keychain, real account, or production state is exercised
- Refresh metadata interruption is an injected store failure. Child cancellation
  does not simulate SIGKILL of the CLI itself, OS crash, or power loss
- Pre/post Git checks detect changes visible at those boundaries; they are not a
  filesystem snapshot and cannot detect a modification restored between checks.
  Use an isolated clean CI checkout and a trusted Git/Go/Python toolchain
- Passing scenarios do not prove server-side one-time consumption, cross-device
  approval consistency, deployed session security, or native lifecycle behavior
- This narrowly scoped CLI evidence does not close the broader paid/native or
  security campaign parent. That acceptance requires its remaining independently
  verified evidence
