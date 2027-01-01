# Dormant candidate result receiver

This unlinked internal package extracts the reviewed proposal-only public
delivery permit verification into ordinary compiled Go source. Every entry is
unexported; no CLI, command, transport, OS executor, owner/recovery store or
runtime grants import it. The candidate domain is not an accepted wire.

The receiver retains defensive copies of the exact reviewed intent, decision,
signed consume and paired key/authority pins. It verifies the exact CN, signed
DS and proposed LP against independently supplied current-authority, clock and
confirmed original waiting-transport observations, retires on unknown/denied
outcome, and checks retained frame/signature/ciphertext pins and signatures again
immediately before one standard-library P-256 HPKE Base open. The terminal key
reference is dropped before the open. All value-copied receiver handles share
one private custody state and lock: acceptance, expiry/unknown/denied retirement
and the single Open consume the same key and terminal fence, before or after
handle copies. Zero or nil handles fail closed. This is process-local, not
a durable or cross-process replay boundary. Exact ordinary text result only; malformed
or different intent/recipient/context fails closed. No output or launch exists.
Dropping Go references is not evidence of physical key erasure.

The unlinked external current-authority, exact immutable resolved destination,
agent OS key custody, clock and winner observations are prerequisites, not
truths established by the parser. Actual server/native protocol and device
qualification, protected execution, restore fencing and launch-time recheck
remain HOLD. No new recovery-key path, OTP seed, production flag or route.

Tests import the previously pinned public synthetic fixtures directly from
agentboundary/testdata, validate positive signed Int64 bounds and exercise
actual crypto/hpke, exact retained-source copies, late mutations/replay and
concurrency. No real identities or credentials.

## Dormant agent pairing / custody component

The proposal-only `pairing.go` follows product convergence #91 and public
proposal base #92 at 83389114.
A locked agent-only store keeps one canonical bounded local record containing
three independently generated P-256 agent key scalars (app signing, client
authentication, transport DPoP). No vault root, recovery, owner session,
device key, DEK, token or ordinary value can be read through this component.
It signs the exact candidate reciprocal pairing frame with the app key only
after the independently compared OOB digest and full native/agent pins agree.
It verifies the final native signature and exact externally qualified
owner-presence/eligibility/positive-commit observation before enrollment.
No active credential is returned from uncertain compare or commit. The same
receipt and independent current binding/eligibility are required on each
local use. Duplicate offers/compare/commit deny; retirement leaves a
generation tombstone and no private scalar in the successor record, requiring
new ID, keys, nonce and a higher generation for the same scope. Local
retirement is not proof of server revocation or physical key erasure.

The local store port requires exclusive cross-process serialization, a
definite not-found result, detached byte copies and one atomic-record write
with exact positive readback. Local record version 2 pins a positive Int64
clock upper bound, initially the offer issue time. Compare, commit, and a
refused subsequent offer observe that clock under the same record lock.
Even a rejected valid-time observation advances the durable floor; commit
cannot occur before the recorded comparison/observation. Observed expiry,
invalid clock, or backward time retires the pending/compared ceremony into
an absorbing generation tombstone without private scalars. New explicit
generations must not predate that floor. Enrollment completed in-window is
not expired merely by the subsequent passage of its original offer TTL;
current pair/credential/session validity remains independent. Earlier
dormant v1 local records lack the required floor and fail closed, without
implicit migration or regeneration.

An ambiguous write/readback poisons the current component and invokes the
store's denial-only quarantine. A real adapter must establish a durable
uncertainty latch before record mutation and refuse subsequent loads after
an unacknowledged write/readback across process and restart. The synthetic
store models fail-before-write, fail-after-write and wrong readback with an
absorbing quarantine. If storage itself cannot enforce that latch (e.g. total
storage failure or rollback), this code cannot infer persistence: actual
trusted non-regressing clock/current authority and anti-rollback qualification
are still required before enabling any host. The original positive commit
receipt and separately independently qualified current binding must match on
use. No automatic repair/retry, OS anti-rollback, hardware protection,
exclusive key possession or real OOB / native touch claim exists. Existing macOS Keychain, Windows Credential Manager, and Linux
Secret Service implementations expose byte stores, not an independently
verified agent/owner OS partition. Reusing their current owner principal, or
constructing another service label under it, is **not** an acceptable
isolation solution. A physically isolated agent-principal adapter with
appropriate anti-rollback/current-revocation qualification remains HOLD.
The Linux-only unlinked adapter now uses a separately opened private directory,
exclusive file locking, fixed filenames, atomic record replacement and durable
uncertainty latch. The custody caller acknowledges only after its exact readback;
a missing acknowledgement leaves subsequent sessions denied. It does not discover
or use any owner store, set up an OS principal, establish host isolation or prevent
external filesystem rollback. Only a separately qualified agent principal may
later supply its directory. No runtime caller uses this adapter; only synthetic
filesystem qualification is permitted here. A locally compromised agent can use its own
keys or forge its own observations; native independent OOB and server
current authority remain mandatory, and possessing these agent keys affords
no vault-decryption capability.

Fresh P-256 HPKE recipient keys are independent from all five pairing
points, kept in memory only, and never persisted. The dormant local
recipient holder exposes only the public point, accepts only the ordinary
environment candidate class, and binds one exact proposal request header
with that point, context and agent session, plus the exact ordinary intent
digest before submission. The holder locally reserves exactly one submission
attempt before passing only the sealed request to the transport callback.
Handoff requires an original create acknowledgement matching the exact
request digest Q and deadline, unchanged local pins and current custody,
and a fresh clock reading within the request window without rollback.
The typed receipt conveys no approval. Unknown or denied results, wrong
pins, duplicate status or acknowledgement, and discard retire the holder.
There is no local resubmission. All copied handles share this state. The actual
adapter must establish the original authenticated transport and durable
process/restart journal separately; a local type state cannot prove either.
Handoff rejects a differently bound reference,
revision or destination even if the review is otherwise structurally valid. A handoff consumes the holder
before constructing the existing waiting receiver, rechecks current local
pair custody and exact reviewed header/agent/native/generation pins, and
never returns a raw private key. Discard and failed/mismatched handoff are
absorbing within that holder, including all value-copied handles sharing
one state and lock; the receiver still independently verifies
winning consume/current authority and clock before any Open. Discard after
a handoff cannot recall a receiver or globally revoke/cancel a request.
Local holder identity is not an accepted protocol identity; preventing
duplicate holders per request across processes/restart, durable one-use
journal/current transport and real OS principal isolation are separate
prerequisites. No OTP code read/injection/session or seed path is admitted. Client assertion/JWT and DPoP proof construction remain
HOLD until accepted library, issuer, exact audiences, nonce and replay
contracts are qualified; no generic sign API is exposed. All code is
unexported and no production executable imports this package.

The exact 612-byte shared public pair frame/digest at
`testdata/rootless-pair-public-candidate.json` SHA256
`10713830f1fd50b415e798c7c6c3cb194afd004d3a627f5b0cd6e7aa6bf9f997`
uses deterministic RFC6979 signatures with explicitly **public fixture**
P-256 scalars 1–5, the prior public context labels/IDs, and separate proposed
pairing nonces. It is not a production credential or accepted wire, and
does not change the earlier abstract pair digest in existing interop
vectors. Counterexamples cover OOB substitution, reused points/nonces,
expiry, duplicate/ABA, corrupt local records, exact limits, one concurrent
winner, failed/unknown store writes, and no persisted recipient.

## Dormant request sealing and synthetic round trip

The local submission path seals only the previously bound ordinary intent
to the paired native agreement point using the proposal P-256 HPKE profile.
It verifies the exact pair context and request window, then signs the request
frame with the paired app key. Only that frame (including the ephemeral public
point), signature and ciphertext belong on the relay. Local acknowledgement
and handoff pin the digest of that exact frame. Private recipient material
remains in process. A submission failure consumes the attempt.


The test-only composition admits one exact owner/organization-scoped ordinary
field reference, revision and immutable destination before generating the
fresh recipient. It uses the existing public proposal frame shapes, synthetic
pair keys, a signed HPKE request to the paired native agreement point, and a
signed HPKE result for the same pending recipient. A narrow opaque fake
transport exposes no owner root or vault item access. Native request opening
compares the exact reference; the existing one-use receiver opens only after
the original winner/current/clock permit observations and exact native
signature, and rejects wrong inner revision or destination. Unknown/expired
authority, other organization and replay deny. No value is printed or
executed. Native presence, the independent challenge exchange and winner
observations remain synthetic; no actual protocol, server, OS partition,
credential or runtime integration is qualified. Existing legacy request
transport remains root-dependent and is not changed or used as fallback.

After handoff, the dormant receiver rechecks the same enrolled local pairing
and commit receipt under the pair-record lock and holds it through the single
Open. Prior local retirement or an unreadable record ends the attempt before
decryption. This serializes local retirement only. External authority and
clock observations still require independent freshness at use.

## Separate future OTP session

The OTP approval boundary
keeps one exact use as the default. The requester chooses a finite duration
for an optional session. Thirty minutes is an example. Approval binds that
duration to one account, item, TOTP field and revision, purpose, destination,
CLI device and session, and fresh ephemeral public key. Read and injection
remain distinct.

Pending requests expire separately. The approved window starts at approval
and ends exclusively at approval time plus the approved duration. Delayed
confirmation, setup and reads consume the window. No claim starts the clock.
No sliding extension, automatic renewal or fallback.

The key-holding device participates once at approval. It generates only
the codes for periods intersecting the window and encrypts each separately
to the CLI public key, binding its slot and the exact approval. It may
then go offline. The seed and vault root remain there. The CLI retains
its ephemeral private key locally only for this session.

The relay stores only ciphertext and timing and authorization metadata.
On demand, recheck trusted time, the exact requester, current authority,
revision, expiry and revocation. Release only the current slot within the
approved window. Never send the batch or a future packet. Deny missing or
uncertain state. Revocation or expiry stops undelivered packets immediately
and requires fresh approval. A delivered code cannot be recalled and keeps
its actual TOTP period (default 30 seconds). No wire, runtime access or
change to the ordinary one-use path is enabled here.
