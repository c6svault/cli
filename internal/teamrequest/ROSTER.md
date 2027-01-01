# Dormant manager-roster byte codec

This isolated RFC0017 revision-1 source implements complete manager-head H,
explicit join/upgrade companion C and original-operation receipt R bytes. It has
no command, network, keystore, SQL, clock, authority-provider or runtime caller.
R is unsigned evidence framing, not a server-issued admission credential.

## Exact dependencies

- Core source-only #40, head
  `e6d1c84f5dd0b472d19a26d2bb5fc643498d4e01`, tree
  `e0185415a7421c6be39b4add3a3504f9876cb787`.
- RFC0017 `protocol/rfcs/0017-manager-roster-v1-candidate.md` and frozen
  `manager-roster-v1-candidate.json`, SHA-256
  `8feb298d6000637db5b6f92d26bddff51561923a8d644777554652d4792d0a51`.
- Stacked CLI [Draft #38](https://github.com/c6svault/cli/pull/38), head
  `fdee01b977730197a22729ebdbe644b02f937b0c`, tree
  `9af059b164b453df21a81c9eb309cee5b9abd780`. Every existing file is unchanged.

The shared RFC0016 Identity, Account, Access, Device, ASCII origin, bounded binary
primitives and raw64 P256 signature checker are reused. Roster packets have new
purpose-separated domains, a separate reader with a total-signer work budget,
and separate transcript/commitment APIs. RFC0010–0016 bytes are not reinterpreted.
There is no cross-repository Go `internal` dependency or server implementation
copy. Incompatible candidate changes require a new reviewed revision and fixtures.

## API and trust boundary

`EncodeRosterHead`, `EncodeRosterCompanion`, `EncodeRosterReceipt` and their Parse
counterparts provide canonical binary framing. Lists are never sorted on behalf
of callers. U64 counters are positive and at most 2^63−1; IDs preserve original
UTF-8, including BOM and length-prefixed ordering. All public point roles and
complete-head uniqueness requirements are checked. Outputs own their bytes.

The commitment, transcript and `RosterReferenceFor` helpers first validate complete
canonical packet bytes. Raw64 ECDSA signatures exclude DER and accept both valid S
forms. Signature bytes are never a commitment or replay identity.

- `VerifyRosterHead` takes the entire independently expected head, then checks the
  historical author's signature. A supplied key alone is never an argument.
- `VerifyRosterAdmission` requires exact expected H, C, current receiver, current
  grantor and original-operation R. A later head may have a retired historical
  author, while the fresh companion grantor must be an exact permitted signer in
  that head. Receiver cross-role separation includes that absent historical author.
- `VerifyRosterTransition` requires an already admitted, protected predecessor and
  exact independently qualified successor, author-at-that-commit and original R.
  Its author must belong to the predecessor even when absent from the result.
- `VerifyRosterChain` is iterative and bounded. Each successor needs its own
  historical pre/post authority and receipt evidence. It preflights every packet,
  signature, expected roster count and aggregate length before parsing. A failure
  returns no partial result. Final-current authority is a separate requirement.

Bounds are H ≤262144, C ≤8192 and R ≤2048 bytes; 1–128 managers, 0–16 signers per
manager, 1–256 signers per head, and 1–32 successors with ≤1048576 aggregate bytes
including the accepted H and every successor H, 64-byte signature and R. Counts
are bounded before curve checks. No manager may be omitted to fit these limits.
A syntactic 128-manager head still cannot admit a distinct 129th requester into
the separately bounded RFC0016 audience.

### Expected evidence is an input, never an output authority

Never decode candidate packets and feed them back as `expected`. These typed
records must be independently constructed from qualified sources. A digest,
signature, parser result or candidate Boolean cannot establish those sources.
There is no `verified` flag or caller-supplied public-key bypass.

Introduced manager recipient/signing keys need independently authenticated,
retained provenance. Original Personal bootstrap/own-device admission, exact
account/security/Q1/recipient generations, membership/access/manage authority and
separate vault-purpose permission remain external gates. A fresh permission ID
cannot revive a retired Access/Personal-admission pair. The provider must retain
scope-correct tombstones and immutable never-reused opaque-ID bindings. This
codec deliberately cannot infer historical revocation from wire bytes alone.

Protected ceremony/channel evidence, freshness windows, cancellation, explicit
consent, one-use challenge consumption, native presence/key custody, qualified
SQL/all-writer fencing, atomic original-operation commit/receipt, durable mappings,
antirollback and protected persistence remain uncomposed and fail closed. Offline
verification does not authenticate any of them. A complete signed head certifies
its recorded state, not that a malicious server withheld no newer removal. No
last-signer/full-loss recovery or generalized key replacement is introduced.

The requester union, head-to-audienceGeneration mapping, historical distribution,
CEK rewrap and exact-resource execution policy remain separate RFC0016/runtime
gates. Managers receive request-detail readability and scoped succession authority;
they do not approve routine execution, join a quorum or become bearer users.
Only the owner's own current trusted native device approves execution. Cached
plaintext or keys cannot be remotely revoked.

## Verification

Run the repository-required checks with Go 1.27 or newer:

```sh
go test ./...
go test -race ./...
go vet ./...
go build -trimpath ./cmd/c6s
GOOS=windows GOARCH=amd64 go build -trimpath ./cmd/c6s
```

Go tests cover the exact frozen Node bytes, commitments/transcripts and high/low-S
signatures; all 14 rejection recipes; all truncations; every expected admission
and transition leaf; forged-but-matching receipts; cross-purpose and scalar
failures; validly signed self-appointment/retired-author/fork attacks; canonical
ordering and every uniqueness namespace; maximal manager/signer counts; historical
A→B→C handoff; a full 32-successor continuation and budget/33rd-step rejection;
owned buffers; no partial results; and the parser fuzz target `FuzzRosterParsers`.
A second public fixture is independently encoded and signed in Python.

Optional public-only interoperability qualification:

```sh
C6S_CLI_ROSTER_INTEROP_OUTPUT=/tmp/cli-roster.json \
  go test ./internal/teamrequest -run '^TestRosterCLIGeneratedInterop$' -count=1
node internal/teamrequest/testdata/roster_verify_go_in_node.mjs \
  /path/to/frozen-core /tmp/cli-roster.json
python3 internal/teamrequest/testdata/roster_verify_go_in_python.py /tmp/cli-roster.json
C6S_CLI_ROSTER_EXTERNAL_INPUT=/path/to/separate-server-go-output.json \
  go test ./internal/teamrequest -run '^TestRosterExternalGeneratedInterop$' -count=1
```

The Node helper pins all imported oracle modules. The separate Python encoder and
signature implementation require Python `cryptography` only for optional local
qualification, never for building/running the CLI or its Go tests. Fixture private
scalars and signing nonces are deliberately public non-production test inputs.
The CLI-generated case includes distinct byte spellings, explicit upgrade,
detail-only membership and a full 32-step succession chain.

Linux execution and Windows cross-compilation do not establish native Windows,
macOS/iOS, secure key custody or physical-device acceptance. Publication, green
source CI and successful offline interop authorize no merge, trust installation,
manager runtime approval, deployment or activation.
