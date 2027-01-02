# CLI Development

The local-vault tests use an injected credential store, clock, random source, and
temporary path. They verify ciphertext-only disk state, `0600` file permissions,
metadata redaction, explicit reveal, revision increments, tombstones, and tamper
failure. Command tests verify that values enter only through stdin and that errors
never echo backend text.

Action-request tests keep the durable decision separate from the value-free grant
lifecycle. Execution requires `state: approved` and `grantState: available`, then
reports `consumed`/`executed` after a successful atomic consume. Tests explicitly
cover the boundary where the five-minute review window has ended but the separately
issued two-minute grant remains valid.

Short-input correction (2026-09-26): creation preflight and execution both check
the exact item revision, field use and policy. Nonempty one-to-three-byte ordinary
values are supported without padding or mutation; empty/NUL values and raw TOTP
seeds still fail before request creation/consumption. `actionintent.InputError`
defines a closed value-free diagnostic contract for CLI stderr and MCP errors.
It reports the reference/operation and false grant/process markers, never the
protected value, its length, item title or arbitrary backend diagnostics.

Any short protected input switches both child writers to discard mode before
launch, including output from a failing/cancelled process. JSON reports empty
stdout/stderr, `outputSuppressed: true`, `outputSuppressionReason:
short_protected_input`, and the actual exit/grant state. No output bytes are
retained even temporarily by those writers. This does not contain files, network
activity or a malicious executable. Synthetic regressions cover byte boundaries,
UTF-8, exact-value preservation, transformed/oversized output, policy/type/NUL/empty
errors, no-post/no-consume failure, execution revalidation, replay refusal and MCP
diagnostic filtering. No real card or payment is a test fixture.

CI scans the complete history of the checked change, each branch in its own pull request. A local
`gitleaks git .` visits every branch that you have. The public device-wrap
interoperability vector uses small fixed private scalars (1, 2, 3), not account
credentials. Its `.gitleaksignore` entries are restricted to exact introduction
commit, fixture path, rule and line fingerprints; new changes and other files
remain scanned. Do not add a second broader file-level exception for this vector.

MCP exposes request list, inspect, create, and approved execution through the same
CLI command engine. Structured tool arguments are translated to an explicit argv
without shell evaluation. Tool calls never approve a request: the trusted-device
signature remains mandatory. Create and execute are non-idempotent, execution is
marked destructive, and errors never forward raw subprocess diagnostics into the
model context. Tests inject a runner and verify the exact argv and annotations.

Request command contexts are phase-specific. Create, list, and inspect keep bounded
network contexts; manual execution uses a signal-aware root context, and
wait-and-execute starts from that root after cancelling the local wait timer. The
approved-process runner has no implicit wall-clock deadline. On supported Unix
platforms it owns a process group, forwards cancellation, applies a five-second
grace period, force-stops an unresponsive group, reaps the leader, and only then lets
deferred secret-file cleanup run.

`internal/totp` is a pure cryptographic boundary. It consumes the shared RFC 6238
fixture and accepts only bounded unambiguous `otpauth://totp` profiles. The command
layer may call it only for an Action Intent V2 `totp` reference after exact field
eligibility checks and one-time grant consumption. It has no network, command-output,
or MCP path, and failed derivation never silently retries the process.

Initial hosted upload plans include active encrypted items and tombstones. A
matching tombstone blocks the complete batch before any PUT. Recovery requires the
operator to bind the local item ID and currently observed tombstone revision, then
creates a deterministic replacement ID at hosted revision 1 without changing or
reviving the deleted row. Regression coverage exercises tombstone discovery,
revision mismatch, value-redacted remap, and idempotent post-remap planning.

Scoped registration uses `vault upload --item <local-item-id> --yes`. The selector
is validated before credential access. `localvault.ExportItem` decrypts just the
selected local item's envelopes; no bulk Export is called. The existing hosted
snapshot and conflict planner remain authoritative, but receive one local item,
so only its PUT and hosted receipt may be written. Tests exercise invalid/missing
selectors, unrelated conflicts, blank passwords and policy preservation, identical
retry, tombstones, local-only conflict copies, read/PUT/receipt failures, and exact
local ciphertext preservation for unselected records. This adds no encryption
format, server API, approval behavior, or automatic background synchronization.

## Verification baseline

```sh
go test ./...
go test -race ./...
go vet ./...
go build -trimpath -o /dev/null ./cmd/c6s
```

MCP session shutdown cancels the active request and drops queued work before
returning. The input reader remains live during a tool call, while a single
handler preserves serial CLI mutation ordering. At most 32 requests may wait;
excess requests receive a bounded JSON-RPC error without running. Valid
`notifications/cancelled` notifications cancel only the matching pending string or
integer ID, never initialization. Cancelled calls produce no response, including
late completion, and are never automatically retried. Cancellation does not undo a
request creation or one-time grant that the service has already consumed.

The MCP CLI wrapper forwards SIGTERM on Linux/macOS and waits up to ten seconds,
leaving the nested approved-process runner its five-second termination grace and
private-file cleanup. Only an unresponsive wrapper group is force-stopped. Tests
use injected runners, pipes, and synthetic subprocesses, with no real account,
vault, credentials, or backend.


## Attachment journal test temporary directories

Attachment cache/journal tests validate the entire directory ancestry, even when
Go's `t.TempDir()` leaf is private. On Unix a non-sticky group/world-writable
ancestor (for example a volume mounted with mode `0775`) remains unsafe. A
private child or canonicalizing a symlink does not repair that trust boundary.

The attachment cache fixtures first inspect the existing `os.TempDir()` ancestry
without creating directories. If it is unsuitable, they try existing `/tmp`
(and `/private/tmp` on macOS), then create only a unique invocation-private child
and remove that child on cleanup. They never create or chmod shared/system temp
roots, derive the owner's HOME/cache, or change process-wide TMPDIR. Trusted
macOS system aliases remain lexical inputs to the product validator. Windows
continues using `t.TempDir()` and its separate ACL contract. No suitable temporary
ancestor is a test failure, not a skip. Unrelated fixtures retain their original
temporary directory policy.

This is fixture portability only. Production journals beneath unsafe ancestors
are still rejected before remote apply; no support for real journals on an
unsafe volume is implied. Never change shared volume permissions to make these
tests pass. Use only synthetic files and keep real accounts/vaults out of tests.

Before committing, run the original full checks with a supported Go toolchain:

```sh
go test -p 1 -parallel 1 ./...
go test -race -p 1 -parallel 1 ./...
go vet ./...
```

## CI

Pull requests run on GitHub-hosted machines without secrets: the full and race tests, a
secret scan of the history, a test package for Ubuntu and one for macOS. They don't reach a
real Keychain, Secret Service, account or server. Every action is pinned to a commit.

A change that only touches texts skips the builds and tests, and `main` doesn't repeat what the
pull request has checked. `scripts/ci_changes.py` decides that; a new kind of file counts as code
until it is listed there. Releases always run everything, without caches.
