# Commands

## What the CLI does

- local device keys and OS keychain integration;
- encrypted sync and item metadata;
- stable human and JSON command interfaces;
- Action and Request creation;
- approval verification and one-time grant consumption;
- secret injection without returning raw values to an agent.

Security-sensitive envelopes and canonical signatures are defined in `c6s` before
their CLI implementation.

### Approval boundary

A CLI approved by a current iPhone holds no key that opens vault values. It can read
item metadata and create requests. Each request carries a fresh public key; the iPhone
seals only the approved values, files and codes to that key, and the server releases the
result once (RFC 0020).
Only the CLI that created a request can execute it. Older iPhone versions cannot approve
these requests.

A CLI without that key can still write. It creates and deletes items, uploads files, and
replaces every value of an item without approval, and the change shows in the apps right
away (RFC 0024).
Any other edit, such as one value of several, a title or an agent policy, asks for one
approval on the iPhone. The CLI chooses by itself. Exporting archives and approving devices
need the vault key.

A CLI connected by an older iPhone still stores that key and can write and export without
approval. `c6s vault remove-key --yes` removes the key from it for good. Another trusted
c6s app must hold the key; open that app once afterwards, so the CLI can keep creating
items and uploading files without approval.

### One-time codes

`c6s otp request` injects one code into an exact approved process. When a person or a
browser needs the code itself, ask for a session on one authenticator field:

```sh
c6s --profile PROFILE otp session ITEM_ID --duration 30m --json
c6s --profile PROFILE otp get REQUEST_ID --json
c6s --profile PROFILE request end REQUEST_ID
```

The owner approves once. The duration is counted from that approval, and `otp get` can be
repeated until it ends without extending it. The iPhone prepares the codes for that window
and the server hands over only the current one, so the authenticator setup key never
reaches the CLI. A code already read cannot be recalled. Changing or deleting the item
ends the session.

`otp get` returns the code, `expiresAt`, `remainingSeconds`, `periodSeconds` and
`sessionExpiresAt`. Plain output prints only the code to stdout. It waits for the next code
if less than `--min-validity` (default 5s) remains. Treat the output as sensitive.

The earlier `otp policy` command and `allow_read` setting no longer give this CLI codes;
`item inspect` reports `otpCodeReadAllowed: false`.

### Share links

`c6s item share` asks for a link that gives named people a copy of one Personal item:

```sh
c6s --profile PROFILE item share ITEM_ID --email person@example.com
```

The approval on the iPhone shows the item, its fields, the recipients, the view limit and
the expiry. The iPhone makes the encrypted copy and hands the link back to this CLI, which
prints it. You send the link yourself. Each recipient opens it in a browser with a code
mailed to their address. The CLI never sees the values, and the server never sees the link.

Like in the app, the copy has every field, opens once and expires after 1 day. Change that
with `--field`, `--views` and `--expires-in`. With `--no-wait`, get the link later with
`c6s item share-link REQUEST_ID`, once and within an hour of the approval. Sharing needs an
iPhone app that knows share requests. Stop a share in the app under Shared copies.

### Organization vaults

The CLI works with the items of an organization's vaults like with Personal ones
(RFC 0032).
`VAULT` is `ORGANIZATION_ID/VAULT_ID`, and an item there is `VAULT/ITEM_ID`:

```sh
c6s org vault list [ORGANIZATION_ID]
c6s item list --remote --vault VAULT
c6s item inspect VAULT/ITEM_ID --remote
c6s item create --remote --vault VAULT --title TITLE --kind KIND
c6s item change --remote --vault VAULT --input-stdin
c6s item set VAULT/ITEM_ID --remote --field Password --value-stdin
c6s item delete VAULT/ITEM_ID --remote --yes
```

`edit`, `policy` and `group` take such an item too. None of this needs an approval. What you can
change follows your role in the vault, and the CLI can't read a value. Open a vault in c6s on
your iPhone once before you use it here, and again after it got a new key: the iPhone then gives
this CLI the key that reads names and seals new values. A vault marked `only you` is your own; nobody else in
the organization uses it.

An approved process and one-time codes take these items as well
(RFC 0031).
Being able to view the vault is enough, and one request can mix them with Personal items:

```sh
c6s request create --summary "Deploy" --inject VAULT/ITEM_ID:FIELD_ID:REVISION:API_TOKEN --inject ITEM_ID:FIELD_ID:REVISION:OTHER -- /absolute/executable
c6s otp request --summary "Confirm" --inject VAULT/ITEM_ID:FIELD_ID:REVISION:CODE -- /absolute/executable
c6s otp session VAULT/ITEM_ID
c6s attachment upload VAULT/ITEM_ID --file /path/to/cert.pem
c6s request create --summary "Deploy" --inject-file VAULT/ITEM_ID:ATTACHMENT_ID:1:CERT_FILE -- /absolute/executable
```

What needs a key that only the iPhone has asks for one approval there
(RFC 0029):

```sh
c6s org vault create ORGANIZATION_ID NAME
c6s org vault rename VAULT NAME
c6s org vault remove-person VAULT USER_ID
c6s org vault add-team VAULT TEAM_ID --role view|edit|manage
c6s org vault remove-team VAULT TEAM_ID
c6s org team create ORGANIZATION_ID NAME
c6s org team rename ORGANIZATION_ID/TEAM_ID NAME
c6s org team delete ORGANIZATION_ID/TEAM_ID
c6s org team add-person ORGANIZATION_ID/TEAM_ID USER_ID
c6s org team remove-person ORGANIZATION_ID/TEAM_ID USER_ID
c6s item move ITEM_ID --revision N --from VAULT --to VAULT
```

`item move` also takes `personal`. With `--no-wait`, get the result later with
`c6s org result REQUEST_ID`, once and within an hour of the approval. An item moves with
its files. Inviting a person, adding one to a vault by name and giving a vault a new key stay in the app.

Teams are those of RFC 0034.
`c6s org team list ORGANIZATION_ID` needs no approval. It shows each team with its people and
vaults, and the user IDs that `add-person` takes. Who leaves a team loses at once what came only
through it. Who joins one gets a vault after one of its managers confirmed it in the app.

## Current commands

`doctor` and typed Keychain diagnostics ship in v0.10.0. `doctor` reads only OS store/session
metadata and executable paths: a successful report does not verify a login. It
does not execute alternate PATH binaries or read credentials.

For SSH errors, first check `type -a c6s` and the reviewed absolute executable's
`version`. A stale standalone executable can shadow Homebrew. A locked Keychain is
not a logged-out account or missing device: preserve all profiles and vault files.
The owner can run `/usr/bin/security unlock-keychain` interactively in the same
terminal, then retry `whoami --json` using the reviewed absolute CLI path. Never
pass the unlock password in argv, environment, chat or a script. Unlocking a GUI or
another SSH session is not proof of access in the failing process's session. An
unlocked Keychain can still reject the caller's item permissions; do not relax
ACLs, disable automatic locking, or recreate credentials as a repair.

For owner-operated recovery on the supported Apple Silicon Homebrew installation,
run `/bin/bash scripts/recover-keychain-access.command` yourself in a visible terminal
(never with sudo). It verifies the CLI signing identity, delegates hidden password
entry directly to Apple's `security` tool and verifies the existing account. It
accepts no password arguments and makes no ACL or locking-policy changes. Success
applies only to that session; recheck the original agent separately.

SSH uses these ordinary commands, not a separate agent connection. See
[SSH authentication](SSH_AUTH.md) for short recovery instructions and OS
boundaries. Known non-graphical processes never wait on an invisible Keychain UI;
a local lock preserves all account, device and vault state.

Source also preserves the newly rotated refresh credential if saving its non-secret
expiry metadata fails. `session_metadata_unavailable` means to repair local profile
storage and retry, not log out: restoring the previous token would replay an
already-consumed refresh token. The account's existing automatic renewal and
30-day idle / 90-day absolute refresh lifetime remain unchanged.

Upload-conflict follow-ups and attachment journal retry hints include the resolved
stable `--profile` ID, so changing `C6S_PROFILE` or the default cannot retarget them.
Canonical generated `acc_*` IDs resolve only as IDs; a removed ID fails closed,
even if another profile has the same alias. A legacy alias with that exact ID shape
can still be selected using its own profile ID from `c6s profile list`. Ordinary
aliases remain case-insensitive. Profile selection does not isolate the shared
channel-local vault or its local-only conflict copies.

The separate `--profile <name>` value must not start with `-`; use the explicit
`--profile=-name` form for a hyphen-prefixed alias. Global profile parsing stops at
`--`, preserving the command and arguments passed to an approved child process.

```sh
c6s help
c6s version
c6s mcp --profile work
c6s login --provider google --name work
c6s whoami [--json]
c6s doctor [--json]
c6s org list [--json]
c6s org members list <organization-id> [--json]
c6s org vault list [<organization-id>] [--json]
c6s org team list <organization-id> [--json]
c6s profile list
c6s profile default
c6s profile default set work
c6s --profile personal item list --remote
C6S_PROFILE=work c6s request list
c6s device setup [--json]
c6s device status [--json]
c6s device enroll [--json]
c6s device remote-status [--json]
c6s device list [--state pending] [--kind ios|android|macos|windows|cli] [--json]
c6s device rename <device-id> "My Mac" [--json]
c6s device approve <pending-native-device-id> [--json]
c6s device revoke --yes [--json]
c6s vault init [--json]
c6s vault status [--json]
c6s vault connect [--json]
c6s vault remote-status [--json]
c6s vault export --remote --out <new-file> --password-stdin [--json]
c6s vault verify --file <archive> --password-stdin [--json]
c6s vault import --remote --file <archive> --into <vault-id> --password-stdin [--journal <file>] [--yes] [--json]
c6s vault upload [--item <local-item-id>] --yes [--json]
c6s vault reconcile <local-item-id> --tombstone-revision <revision> --keep-local-as-new --yes [--json]
c6s vault resolve <local-item-id> --hosted-item-id <id> --hosted-revision <revision> --keep-remote --preserve-local-as-copy --yes [--json]
c6s item list [--json]
c6s item list --remote [--json]
c6s item create --kind api_credential --title "Build service" [--favorite] [--remote --yes] [--json]
c6s item edit <item-id> --kind api_credential [--json]
c6s item edit <remote-item-id> --remote [--title "Shared build service"] [--kind api_credential] [--json]
c6s item delete <remote-item-id> --remote --yes [--json]
printf %s "$TOKEN" | c6s item set <item-id> --field Token --value-stdin
c6s item set <item-id> --field Token --value-stdin --strip-final-newline < token.txt
c6s item set <remote-item-id> --remote --field <label-or-id> --value-stdin [--strip-final-newline] [--kind <kind>] [--agent-policy <policy>] [--create-field] [--json]
c6s item policy <item-id> --field Token --agent-policy approved_injection
c6s item policy <remote-item-id> --remote --field Token --agent-policy approved_injection
c6s item inspect <item-id> [--json]
c6s item edit <item-id> --title "Rotated build service" --favorite true
c6s item remove-field <item-id> --field Token --yes
c6s item reveal <item-id> --field Token --show
c6s item delete <item-id> --yes
c6s attachment list <item> [--json]
c6s attachment upload <item> --file <path> [--agent-policy <policy>] [--json]
c6s attachment upload --resume <ciphertext-journal> [--json]
c6s attachment policy <remote-item-id> <attachment-id> --revision <current> --agent-policy <policy> [--json]
c6s attachment policy --resume <ciphertext-policy-journal> [--json]
c6s attachment delete <remote-item-id> <attachment-id> --revision <current> --yes [--json]
c6s import bitwarden < bitwarden.json
c6s import bitwarden --yes < bitwarden.json
c6s request create --summary "Deploy" --inject <item>:<field>:<revision>:API_TOKEN -- /absolute/executable
c6s request create --summary "Sign build" --inject-file <item>:<attachment>:<revision>:ASC_KEY_FILE -- /absolute/executable
c6s otp request --summary "Confirm deploy" --inject <item>:<totp-field>:<revision>:DEPLOY_OTP -- /absolute/executable
c6s request list [--json]
c6s request inspect <request-id> [--json]
c6s request execute <request-id> [--json]
c6s request wait <request-id> [--timeout <duration>] [--execute] [--json]
c6s protocol verify
c6s protocol inspect
```

### Checked files

A process request records the SHA-256 of the program, of the interpreter its `#!` line names
and of each script that the arguments name (RFC 0040). `request create` and `request inspect`
list them as "Checked before it runs". `request execute` computes them again. If one differs,
nothing runs, no value is used, and you need a new request:

```text
"/work/deploy.sh" isn't the file that was approved
```

An update of the program while the request waits has the same effect. Use `--cwd` when an
argument is a relative path, because a different working directory means different files.
A program that you may run but not read can't be used, such as `/usr/bin/sudo` on a Mac.
Libraries, modules and programs that are started later are not checked, and neither is input
data such as configuration or SQL. The system opens the program by its path right after the
check, so this doesn't stop someone who already controls your account.

`c6s item set --remote` reads the value only from stdin (UTF-8, at most 64 KiB),
fetches the latest hosted revision, and publishes one encrypted next revision using
existing session and trusted-device authorization. A label or field ID must match
exactly one field; adding a missing field requires `--create-field --kind <kind>`.
Existing kind, sensitivity, agent/OTP policies, field order, other fields, and
attachments are preserved unless an explicit supported option changes them.
Identical value and metadata produce no write; conflicts fail without retry.
Output includes only item/field identity, revision, and whether anything changed:
neither the new nor previous value is retained in output. This command does not
provide revision-history recovery or erase any previously stored ciphertext.
Local `item set` retains its existing behavior; hosted IDs require `--remote`.


`item edit --remote` changes the latest hosted item's title, kind, or both in one
revision. Titles use the same trimmed, nonblank 256-byte UTF-8 bound as local
edits. Existing values, field identities and policies, order/favorite and encrypted
attachments are preserved. An unchanged edit performs no write; a concurrent
revision conflict stops without retry. It never uploads a stale local vault item.

`--value-stdin` preserves internal line feeds and the final line ending exactly.
Prefer `printf %s` for a single-line shell value. Use `--strip-final-newline` only
when a text file's one final LF or CRLF is not part of the secret. Store exact file
payloads as encrypted attachments and bind them with `--inject-file` when the target
command expects a path.

The protocol commands validate the synthetic approval-v1 interoperability fixture.
They do not read a vault or reveal secret values.

`attachment policy` preserves an existing ready file's ID, filename, media type and
exact bytes while resealing at the next revision. Inspect metadata first and pin
`--revision`; the same policy is a no-op. A private ciphertext-only journal is saved
before remote mutation. Keep it until `ready` is verified and use only
`attachment policy --resume` after interruption, under the same profile. The file
can be temporarily unavailable during the transfer. Stale or changed revisions
fail closed; never delete/re-upload to change policy. `reference_only`
and `approved_injection` both allow a separate approval request; `never_agent` blocks it.

Production CLI builds expose no account-free demo command. Product walkthroughs live
on the public site and in documentation; vault and approval commands require a real
configured account and retain their normal device-trust boundaries.

On macOS, `c6s device setup` creates independent P-256 encryption and signing keys
and stores their private encodings in `WhenUnlockedThisDeviceOnly` login-Keychain
items through the native Security framework. Output contains only domain-separated
public-key fingerprints and a local display identifier. Setup is idempotent and
never accepts or prints private key material. Windows and Ubuntu development builds
use the explicit software-key credential-store models in their platform guides.
Other operating systems remain unavailable until an adapter is qualified.

A connected trusted CLI can recover one exact pending iOS, Android, macOS or Windows device with
`c6s device approve`. The full target ID is supplied once; the
command displays the bounded device metadata before mutation, signs the accepted
pairing transcript, and encrypts the existing Personal-vault root key only to the
target public key. It cannot approve CLI targets, is not exposed through MCP, and
never performs a trust-state-only server override.

`c6s vault init` creates a local Personal vault whose random root key lives in the
macOS login Keychain with `WhenUnlockedThisDeviceOnly` protection. The disk file at
`~/Library/Application Support/c6s/vault-v1.json` contains independently derived,
AES-256-GCM authenticated metadata and secret envelopes; titles, labels, and values
do not appear as plaintext. Local item commands support all eight V1 item kinds and
all ten initial semantic field kinds. Fields carry an explicit
`reference_only|approved_injection|never_agent` policy. Values enter through stdin
so they do not appear in process arguments. Normal list,
inspect, mutation, human, and JSON output never includes values. Raw output requires
the exceptional `item reveal ... --show` command and is intentionally unavailable to
MCP. Policy-only remote mutation fetches the latest encrypted remote revision,
changes one existing field policy without emitting its value, and writes exactly the
next revision. A concurrent write fails closed and is never silently retried. Other
local-vault mutations stay separate from hosted Personal-vault state.

`c6s vault upload --yes` is an explicit initial-import operation, not a background
or bidirectional sync command. It reads active hosted items and deletion tombstones
before performing any write. If a local item maps to a tombstoned hosted ID, the
entire upload stops before its first write and prints the local item ID and exact
tombstone revision. The item can then be copied under a deterministic new hosted ID
only with `vault reconcile`, the same local ID, the observed tombstone revision,
`--keep-local-as-new`, and `--yes`. A changed revision fails closed; the tombstone is
never resurrected, unrelated items are not overwritten, and secret values remain
in memory only and are never printed. Repeating a completed reconcile is idempotent.

Successful or already-identical bootstrap items receive an encrypted local hosted
binding receipt. Later uploads skip an unchanged bound item even when the canonical
hosted revision advanced, so an app-side policy edit does not block a newly created
local item. A local edit after that receipt still fails closed instead of being
silently ignored.

To create a fieldless item locally and register it in the selected profile’s
connected Personal vault in one command (Linux v0.11.11; macOS v0.11.10 does not include it):

```sh
c6s item create --remote --yes --kind login --title "Build service" --json
```

Plain create stays offline. Use only non-secret metadata here. This trusted-owner
workflow requires an initialized local vault and checks the hosted snapshot before
local creation. It uses existing device approval and custody and grants no agent
access. The server checks write permission at upload.

Success includes `localItemId`, `hostedItemId` and `hostedStatus` (`uploaded` or
`unchanged`). If registration fails after creation, stderr identifies the retained
local item and the command exits nonzero. An unknown outcome may have committed.
A confirmed upload can also lack a local receipt. Inspect both IDs before
recovering with the scoped command below under the same profile. Repeating
create generates another local ID. There is no automatic retry or rollback.

To register **one** newly prepared local item without uploading the rest of the
local vault, use its exact local ID from `item create` or `item list`:

```sh
c6s vault upload --item <local-item-id> --yes --json
c6s item inspect <local-item-id> --json
# Use the returned hostedItemId for hosted metadata verification:
c6s item inspect <hosted-item-id> --remote --json
```

This scoped form never falls back to the whole vault. It preserves all fields and
policies, including an intentionally blank password, and records only the selected
item's hosted binding. A missing ID or a local-only conflict copy fails without
upload. An identical prior registration succeeds without another PUT; a divergent
active item or unresolved tombstone still stops safely. Unrelated local conflicts
and receipts do not participate. The hosted preflight still reads the vault
snapshot; `--item` limits the local export and mutations, not all network reads.
It is initial registration, not a way to push subsequent local edits over remote
changes. Omitting `--item` retains the explicitly confirmed whole-vault behavior.

If preflight finds different content under an active hosted ID before a receipt
exists, `vault resolve` can keep the exact reviewed hosted revision while preserving
the complete local loser as a fresh encrypted `local_only_conflict_copy`. The command
requires both item IDs, the hosted revision, `--keep-remote`,
`--preserve-local-as-copy`, and `--yes`; it performs zero hosted writes. The preserved
copy remains available to local inspect/reveal but is excluded from future bootstrap
uploads. A moved local or hosted revision stops without changing either branch.

`c6s import bitwarden` accepts login (type 1) and secure-note (type 2) items in a
Bitwarden export document or the JSON array returned by `bw list items`. Logins
with passkeys are not supported: `login.fido2Credentials` must be absent, `null`,
or an empty array. Populated arrays and other invalid shapes are rejected
without displaying credential values. Keep passkey-containing items in Bitwarden;
do not remove their passkey fields to make an import appear complete. Cards
(type 3), identities (type 4), and other item types are not supported. Both the
dry run and `--yes` reject the complete batch if any unsupported item is present,
before accessing or changing the local vault. The error identifies the item by
its one-based position without printing its title or values. Keep unsupported
items in Bitwarden and pass only supported items when importing a subset.
Repeated JSON members consumed by the importer, including case-equivalent or
escaped member names, are rejected instead of silently replacing or merging
items and field values. Unrecognized export metadata remains ignored.
It defaults to a value-redacted dry run. The
`--yes` form requires an empty local vault, validates the complete input, and
commits the encrypted batch in one vault-file transaction. It does not delete
or change the Bitwarden source. The complete encrypted local snapshot, including
envelope and JSON overhead, must fit its existing 16 MiB read limit. An oversized
import, creation, or edit fails without replacing the previous readable vault.
Avoid plaintext export files when possible:

```sh
bw list items --session "$BW_SESSION" | c6s import bitwarden --yes
```

CLI login supports Google (default) and Apple through the
[versioned stable endpoint policy](STABLE_ENDPOINT_POLICY.md).
Production profiles store the identity `https://api.c6s.app` and service
`urn:c6s:service:production`; HTTP and browser traffic goes to `https://api.c6svault.com`.
Legacy profiles migrate under the registry-v3 contract while preserving their
IDs, default selection and protected key slots. Retained login requires its original
registration capability and verifies existing-only session binding before storing
fresh tokens; it does not re-enroll or reset a profile on failure.
`c6s whoami` refreshes the selected profile when needed, verifies it against the
server, and reports value-free account
and renewal metadata. Access tokens last sixty minutes but rotate automatically;
interactive login is normally required only after thirty days without refresh,
the ninety-day absolute session limit, explicit logout/revocation, or replay
detection. A temporary network or Keychain failure is reported separately and does
not erase the session.

`c6s logout` removes the selected local credential and profile without renewing
the session, including when sign-in has expired or the server is unavailable.
It attempts remote revocation with the stored access token. If revocation cannot
be confirmed (including an expired access token), local sign-out still succeeds
with a warning on stderr; the remote session may remain active. Local deletion
failures return a nonzero exit status. Other profiles, vault keys, and device
identity are preserved.

After the first `c6s login`, a CLI device
can enroll, receive explicit approval from a trusted iPhone, and inspect remote typed-item
metadata without printing values. An action request encrypts an immutable absolute
executable, arguments, exact item/field revisions, and environment destinations. The
iPhone refuses a value stored as `never_agent`, seals the values to the request and signs the result
after exact review. `request execute` consumes one short-lived grant atomically, opens that
result, invokes the process without a shell, and redacts exact injected values from bounded captured output.
Request output preserves the signed decision as `state` and reports the value-free
`grantState` plus an `effectiveState`: an approved request is `executable` only while
its grant is available, becomes `executed` after consumption, and becomes `expired`
when the grant TTL ends. Request review expiry does not shorten a grant that was
issued just before that boundary.
`request wait` polls with bounded backoff until approval, rejection, expiry, or the
local timeout; `request wait --execute` then uses that same one-time execution path.
A wait keeps going when the account session is renewed, by itself or by another c6s
command. It stops at once with `request_wait_authentication_required` when the profile is
signed out or its session was revoked.
Waiting never extends the immutable request or signed grant lifetime. V1 does
not accept arbitrary callback URLs or callback shell commands.

Use one supervised process pinned to the same account profile:

```sh
# Wait only; never fetch or consume a grant.
c6s --profile PROFILE request wait REQUEST_ID --json
# Instead, when the user authorized this exact action after human approval:
c6s --profile PROFILE request wait REQUEST_ID --execute --json
```

Inspect the exact intent before starting. Retain the host execution tool's process
handle rather than creating another request at each output yield. A timeout or lost
handle requires inspection of the same request, not automatic re-creation or replay.
`state: approved` alone is insufficient: require `grantState: available`. A consumed
grant is never retried, including after a failed child process. Check execution JSON
`exitCode` separately from the CLI exit status.

Approval-wait hardening in v0.10.6+ distinguishes authentication, forbidden,
missing bounded-history, invalid response and intent verification failures, stopping
on each immediately. Only temporary status reads are retried with bounded jittered
backoff and Retry-After; creation, grant consumption and execution are not retried.
With `--json`, wait failures exit 1 with one `request_wait_*` diagnostic on stderr
and empty stdout (usage exits 2). `nextAction` and optional `lastErrorCode` identify
safe follow-up without raw server/transport text. `executionAttempted: false` refers
to this wait only. The recent-history API cannot prove an absent request was deleted.
`request inspect REQUEST_ID --json` also emits one value-free
`request_inspect_*` diagnostic on stderr on a failed read, or the verified request
on stdout on success. Inspection is one read only: transient status failure does
not create or execute a request, and an unavailable history entry is not evidence
of a terminal decision. Keep the same request ID and profile for reconciliation.

The local wait timeout and short network deadlines never become a child-process
deadline. After a grant is consumed, the exact approved process may finish beyond
those windows and has no hidden CLI wall-clock limit. `Ctrl+C` or process termination
is forwarded to the child process group, with bounded graceful shutdown before a
forced stop; attachment files and injected bindings are cleaned on every exit path.
Transformed or externally transmitted output is not general DLP; approve only known
executables and arguments. Full local recovery remains a separate explicit workflow
and never occurs implicitly
during request execution; a trusted CLI may approve only the exact pending native
device described above.
Later logins automatically replay the existing idempotent public-key registration so
the fresh native session is rebound to the already approved CLI device. They never
create a replacement device or bypass approval.

`c6s device revoke --yes` is the compromised-device exit path for the active
account. It first revokes the enrolled CLI device on the server, which also expires
that device's pending requests, one-time grants, wrapped vault key, and current
session. Only after the server accepts the revocation does the CLI remove that
account's local session, remote-device registration, and wrapped Personal-vault
root key. Other configured accounts and the encrypted local vault file are retained.
The command never prints credentials or vault values and requires the explicit
`--yes` acknowledgement.

## MCP

`c6s mcp` serves Model Context Protocol revision `2025-06-18` over stdio. The MCP
client launches the process and owns its lifetime; closing stdin stops it. Use an
absolute executable path when the client may not inherit your interactive shell
`PATH`. Wait for wanted responses before closing stdin: shutdown cancels running
work and discards queued calls. Matching `notifications/cancelled` notifications
also stop pending calls; cancellation never retries or reverses an already
consumed grant. Calls stay serialized while a cancelled child finishes cleanup.

```json
{
  "mcpServers": {
    "c6s": {
      "command": "/absolute/path/to/c6s",
      "args": ["mcp"]
    }
  }
}
```

The deterministic surface has six local/read-only tools, four approval-request
tools, and three JSON resources:

- report explicitly available and unavailable capabilities;
- verify the public synthetic approval-v1 fixture;
- inspect that fixture's canonical and digest hex;
- report local-vault status and list/inspect decrypted local metadata without values.
- list and inspect value-redacted remote approval requests;
- create one immutable, revision-bound process request for trusted-device review;
- execute only an already approved request whose signed one-time grant remains
  available.

It has no network listener, secret reveal, or approval capability. Request creation
does not execute or grant access. Inspection is the polling primitive and never
extends the review TTL. Execution is a separate destructive,
non-idempotent tool call: it revalidates the immutable intent, atomically consumes
the one-time grant, injects only its exact field revisions into the exact
process environment, and redacts those values from bounded output. The MCP server
invokes the signed current CLI executable directly with an argument vector, never a
shell. Local vault tools can decrypt metadata only; values are omitted by the shared
application contract. Stdout contains JSON-RPC frames only; diagnostics use stderr.

## Configurable request windows

New Action Intent V4 requests default to **15 minutes for approval** and **15 minutes
for one execution after signed approval**. Configure channel-local defaults without
signing in or opening a vault:

```sh
c6s request config
c6s request config --approval-ttl 30m --execution-ttl 30m
c6s request config --reset
```

Creation and `otp request` accept `--approval-ttl 45m` and `--execution-ttl 20m`
before `--`. Each explicit option overrides its saved default; omitted defaults
use 15m. Both accept whole seconds from 1s to 24h. Settings apply to future requests;
`request wait` uses the saved approval duration unless `--timeout` is explicit.
Neither timer limits an already started child. Inspection reports both windows.
The existing MCP creation tool exposes equivalent optional `approvalTTL` and
`executionTTL` strings. All durations are frozen into the encrypted request and
checked against server metadata by compatible approvers; older apps reject version 5.
Release the matching server and iPhone app before this CLI.
Existing requests keep their original limits. Settings reside in private
`request-settings.json` beside the channel's account metadata, without credentials.

### Read-only organization metadata

`org list` and `org members list <organization-id>` read bounded organization and
membership metadata for the selected `--profile` / `C6S_PROFILE` account. Normal
session renewal still applies. JSON output is `{"items":[...]}`; errors go to stderr
and never include backend response bodies or credentials. Human organization names
are quoted to prevent control characters from being interpreted by the terminal. Human rows keep their ID/kind/role/name or organization/member/role prefix and append `created=` and `updated=` UTC timestamps (RFC3339, with fractional seconds when present). Use `--json` for machine-readable output.

The target organization is explicit for member reads. Neither command changes the
default profile, the profile's immutable Personal organization, device trust, vault
keys or approval authority. They add no organization/invitation/member mutations or
MCP tools. Team membership or organization roles do not imply vault access or
execution authority; persistent Team context and Team vault execution remain
separately gated. Ordinary Team execution is planned to require the requester’s
own trusted-device approval, not manager or multi-person approval.


### Organize hosted Personal items

Use the installed command help/version to verify support before use. The
metadata-only list returns item ID, title, kind, revision and group-field
presence; it deliberately never prints Context or any protected group name.
Default remote item list and inspect read the authenticated metadata envelope
only. JSON list/edit summaries omit the former optional `context` shortcut;
field values are not item-list metadata, regardless of visual field kind or
agent-use policy. Use explicit approved execution for permitted secret use.

Use `c6s item list --remote --ungrouped --json` for explicit absence or
`--group-state` to also see assigned/invalid metadata. Existing assigned
names remain owner-visible in the native Group editor.

To assign a single explicitly ungrouped current revision, supply the
owner-chosen existing group name on standard input to
`c6s item group <item-id> --remote --expected-revision <revision> --name-stdin --json`.
The exact selected item is resealed in the existing typed V2 contract;
no unrelated item is opened, no other field is changed, no generic policy
rewrite is allowed and the protected name is not printed. Already assigned,
malformed, duplicate or stale group roles are refused; use the native Group
editor for reviewing/renaming/clearing. Legacy local V1 has no compatible
reserved group role and these commands intentionally refuse local use.
No automatic bulk grouping, credential access or synthetic context field
substitution is provided. Inspect current metadata before any new write
after an uncertain result.
