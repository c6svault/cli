# Inert agent-only source boundary

This package implements only a closed, deny-all internal classifier and synthetic
dependency-boundary tests. Product direction is the signed core
AGENT_CLI_APPROVAL_BOUNDARY.md at 206491b073c159e797ee2be206cfeb5bd5174110.
The operation labels and test descriptor are fixtures, not commands or a
protocol. No credential, cryptographic result, owner/native admission, transport,
secret data, runtime integration, or capability is implemented or advertised.
Existing owner CLI and legacy behavior remain unchanged.

The proposed first protected operation is one exact ordinary field injected into
one approved process. It is currently denied, as are all deferred operations.
Internal key/root/recovery/seed material, standing legacy direct OTP, alternate
owner/local vault/MCP paths and unknown operations cannot acquire authority here.
The isolated package has no imports, no dependency custody, no exported entry
point and no runtime import. These are source-shape tests, not a claim of
cryptographic or OS-level isolation in deployed clients.

Before any new mode is wired, jointly review separately enforceable agent
principal/credential custody, an authenticated native request and exact result
contract, server role and one-use boundaries, native presence, interoperability,
old-owner separation and recovery rollback. Do not use legacy full-root
enrollment, alternate owner credentials or fall back to old direct reads.

## Consumer custody fixture

The signed product inert custody model
now also has a concrete test-only CLI consumer boundary. It defensively clones
opaque envelope bytes, pins the unsigned decision digest separately from
exact signature and opaque-byte custody, and uses a synthetic external
verification oracle (not signature verification or authorization). It accepts
only a confirmed winning consume with independently supplied exact current
scope/decision/proof and trustworthy clock bounds. Unknown or denied outcomes,
mismatch, expiry, clock uncertainty/regression and replay are terminal. The
first terminal disposition (unknown, denied, local discard or used) remains
absorbing. A local discard does not globally cancel or revoke relay state, and
the model cannot establish durable cross-process cancellation or replay
prevention. The one-use model launch eligibility restores no authority to the actual deny-all
classifier. No bytes are returned or decrypted and no process is launched.
The in-memory mutex is not durable journaling, real clock/authority proof,
OS isolation, key erasure or actual launch linearization. No product timing,
cryptographic format, storage route or wire contract is allocated.

## Public proposal result interoperability (test only)

The embedded public synthetic transcript is a byte-identical copy of
product #90's retained #88 fixture,
SHA-256 `a912ab5ed2fc1a237a2ee1b2e015fa48f09a950791982862eeda5477850364b2`.
It contains **public test scalars**, never an actual owner/root/recovery
credential. Only test files embed it. The fixture is not an accepted wire,
permission, credential, or production protocol parser.

The test combines the separate consumer custody model with real standard
library P-256 native signature verification over the exact proposal frame,
signed encapsulation/ciphertext length/digest, independently pinned native
public key and recipient/context/intent/header, then HPKE Base
P-256/HKDF-SHA256/AES-256-GCM of the exact public result. Confirmed winning
consume and current external synthetic scope/authority/clock evidence are
required before the only modeled open. It returns only test success, not
plaintext; unknown/denied/replayed responses, tamper, wrong signer/recipient,
wrong context, and late uncertainty deny. Concurrent consumer calls yield one
modeled open. This is not actual native approval or cryptographic
confinement once a malicious recipient receives an authorized ciphertext.
The vector and oracle are public; no preapproval secrecy claim about the
fixture itself. No new production source, command or dependency linkage.
No durable journal, trust enrollment, real native presence or OS launch.

## Current online native delivery permit (proposal tests only)

The new `rootless-delivery-permit-public-proposal.json` is a public synthetic
extension to the retained, byte-identical #90 proposal fixture, SHA-256
`b21b0951f1cf853d879aa2bcab1b8f50df273a5ffd9b1448807fee81bba6ce69`.
It is not a production credential or accepted wire. The fixed 16-field
`delivery-permit-candidate` frame uses the prior exact C/Q/DS/CN, same
recipient/native device, one delivery challenge and nonce, native session,
owner/policy/pair/eligibility/restore generations and issued/expiry. Standard
Go ECDSA RFC 6979 (public historical test scalar only) supplies the fixed raw
64-byte signature; Apple may verify that signature rather than reproduce a
randomized signature. No old fixture or canonical frame is rewritten.

The test-only bounded verifier rejects altered frame/shape/signature,
recipient/context/CN/DS/native pin, challenge, nonce, invalid generation,
unknown current authority and time bounds. It checks exact permit validity at
confirmed original consume commit and D/session cutoff again at use; permits
received after LP expiry cannot authorize a late commit. The existing real
public-result HPKE Open is reachable only after the original confirmed winner
and exact LP are accepted, defensive raw pins remain exact and independently
supplied current facts still pass. Unknown/lost acknowledgement, duplicate
response, stale/current fence, late use or clock regression is terminal;
the only test output is success, never plaintext. No new source route, key
store, token, runtime import or environment injection.

The current relay challenge reservation/native session/generation/commit facts
are an explicitly synthetic external admission boundary. A real CLI cannot
infer actual remote lock or independently prove a malicious relay's commit
from LP alone. Actual native online/current proof and secure signing,
trusted transport/current authority, durable server consume reservation,
OS principal isolation, immutable launch, production protocol/domain
allocation and interoperability remain separate qualification gates. Preserve
the legacy owner/recovery behavior and deny-all runtime classifier. No offline
delivery or root/OTP seed fallback is authorized.
