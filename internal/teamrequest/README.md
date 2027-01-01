# Dormant Team request crypto candidate

This package implements the source-side RFC0016 candidate `P`, `I`, `E`, `A`, `W`
and `C` byte formats and their cryptographic operations. It has **no command,
HTTP client, production authority-provider, persistent journal, native presence,
resource-resolution or process-launch caller**. Existing Personal V1–V4 and legacy
quorum implementations are unchanged. Do not compose it with a server route merely
because its synthetic vectors pass.

## Implemented boundary

- Candidate revision 3 item digest: SHA256 of a purpose-tagged, length-framed pair
  of the exact persisted metadata and secret RFC0002 envelopes, in that order.
  Each raw envelope is 50..65,536 bytes with its original domain, class, nonce,
  ciphertext and tag. Both columns must come from the same current fenced item
  row/revision. Visible framing is not GCM authentication, resource policy or
  authority; wrapped Item Key bytes remain separately bound by key-wrap revision.

- Strict bounded binary framing, original UTF-8/BOM preservation, exact integer,
  resource/intent/access relationships and complete canonical recipient order.
  The refrozen RFC0016 origin profile accepts only its bounded lowercase ASCII
  HTTPS hostname grammar and rejects every ACE/punycode `xn--` label. No IDNA
  conversion or WHATWG equivalence is claimed; older origin validators are unchanged.
- A caller-supplied fresh per-request random CEK and separately fresh private
  commitment salt, AES-256-GCM with exact public-projection AAD, and original
  P256 source signature. The signer receives a SHA256 digest exactly once and
  must return raw64 `r || s`; returned signatures are independently checked.
- Purpose-bound P256 ECDH / HKDF-SHA256 / AES-256-GCM CEK wraps for the complete
  independently admitted requester/current-explicit-manager audience. Each wrap
  uses its own explicit fresh ephemeral scalar and nonce. No Team epoch key,
  Personal root, Item Key or RFC0010 epoch-wrap domain participates.
- Creation assembles `C` with both original signatures only after all operations
  succeed. Any error returns a zero result and a generic error without private
  signer details. This is not an atomic server publication transaction.
- Opening verifies original source evidence, the complete expected projection and
  audience, recipient account/private-key match, wrap AEAD, intent AEAD, strict
  plaintext grammar, salted intent commitment and byte-identical public/private
  Core before returning details.
- Rewrapping first validates the immutable source envelope and CEK. A current
  manager's replacement distribution changes detail delivery only, never the
  requester's own-device decision, immutable request or source-bound grant.
- Pure creation-time, distribution-chain and Windows environment-collision checks
  are helpers, not clock/authority admission, durable CAS or platform execution.

## Required caller inputs and remaining gates

`Core`, `Projection`, `InitialAudience`, `Audience` and recipient `Account` values
are ordinary typed data. Their names and successful parsing do not make them
trusted. The future qualified provider must independently admit **every** current
recipient key and the complete requester/current-manager roster, current access
incarnations, source/device/key/security/readiness/resource authority and current
W head. The caller must fence all related writers through final publication/read.
The existing server recipient directory is not that provider; passing its response
or decoded packet as an expected value is unsafe. There is no automatic manager
key-admission ceremony or completeness guarantee in this package.

Callers must provide fresh independent CSPRNG randomness outside public-vector
tests. Key freshness and reuse prevention require a real custody/lifecycle design;
a byte codec cannot prove them. Returned CEKs must be cleared by the caller. Some
temporary byte buffers are cleared on a best-effort basis; Go strings, compiler
copies and crypto key objects are not a guaranteed-memory-erasure mechanism.
Never log plaintext details, CEKs, private scalars, bearer tokens or secret values.

Current requester access and explicit manager authority must be checked on every
new and historical fetch. A removed requester with no current admitted access
cannot be omitted from a replacement W or supplied with invented access evidence;
history redistribution remains pending. Removed recipients' prior plaintext or
cached keys cannot be remotely revoked. Manager visibility never grants owner
approval authority. D/G verification, native owner presence and source-bound
single-use execution transport are not implemented here.

Exact resource metadata policy, authority-provider composition, actual journal /
nonce / CAS / one-use concurrency, unknown-outcome handling, U/R custody and
rollback, native review/presence, second-device and removal/rejoin acceptance,
attachment cleanup and physical validation remain separate gates. No Apple/Mac
execution or live service call is part of this source slice.

## Synthetic verification

`testdata/team-request-v1-candidate.json` is copied byte-for-byte from the frozen
Core revision-3 oracle. The item-pair fixture independently authenticates through
the existing RFC0002 cryptobox, and its digest is used by the regenerated request
goldens. Every scalar, nonce, CEK and token in it is public non-production data.
Tests compare all six packets and both fixed signatures, open each recipient wrap,
exercise authenticated private/public mismatch, malformed inputs, independent
binding mutations, rewrap tampering, signing failures and parser fuzzing.

Optional `C6S_TEAM_REQUEST_PARITY_OUT=/absolute/path.json go test
./internal/teamrequest -run TestExportSyntheticParity -count=1` writes additional
public vectors for independent Node/server-Go inspection. It never reads real
credentials or vault data. The output is not an admission receipt.

Run the repository's required full `go test ./...`, `go test -race ./...`,
`go vet ./...`, formatting and build checks before publishing. Local source
verification is not exact-source CI or a runtime activation approval.
