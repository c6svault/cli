# Stable endpoint policy and registry v3

The next CLI applies endpoint policy v2 and the central registry contract. Stable clients connect to `https://api.c6svault.com`. Production profiles store the identity `https://api.c6s.app`, a label nothing connects to, and `serviceId`
`urn:c6s:service:production`. The exact legacy origin is accepted only as an
input/source-plan compatibility spelling; it is never a current profile selector
or an HTTP destination. Alpha/custom origins and all redirect refusals retain
their existing behavior.

Version1/2 profiles are fully validated and migrated under the existing session
lock, preserving IDs/default selection/timestamps and every protected key slot.
Unsafe or ambiguous source fails without replacement. Version3 fences the
supported CLI0.11.7 predecessor. Use a version3-capable CLI after migration;
older CLI versions cannot read the current registry. Metadata migration precedes
login snapshot capture; the existing exact snapshot and logout-wins rules still
protect browser login. Original schema1 restore/upload/policy plans retain their
authenticated bytes and accept only the exact old/current production pair.

The copied synthetic vector is `internal/account/testdata/cli-service-registry-v3.json`,
from central `protocol/testdata/cli-service-registry-v3.json` at commit
`c8dc0e2c07c20ef6662e48e2d90e2272bbe4818c`, SHA256
`a4038b7654d08e8615957834817106785af1e62c913578dccc1f14cc2683b34b`.
This checkpoint
does not migrate native Apple protected formats or retire historical readers.
No real user profile or protected value is used in source tests.

## Retained native login

The existing-only contract is pinned by its public synthetic
[fixture](../internal/remote/testdata/device-session-binding-v1.json).

Before opening the browser, read-only ownership capture pins the original profile
document, selected owner, raw credentials, existing public keys and registration.
Duplicate/corrupt profile fields or server/user pairs, locked/unavailable stores,
missing or ambiguous retained registration capability fail closed. No empty
onboarding, original-origin rewrite, new profile/device/root or generated nonce
is used to bypass a retained-state error. Capture does not refresh or normalize
retained bytes. A legacy document that needs mutation is not silently migrated
as part of this login capture.

After fresh OAuth returns, the existing cross-process session lock covers an
exact document/credential comparison, binding and normal credential adoption.
It is released during browser interaction. A logout, removal or profile/token
change that completed in that interval wins; the late callback cannot recreate
it. The bounded binding transaction can delay another session mutation for up
to its20-second deadline. Cancellation or a changed owner before commit refuses
adoption and never restores stale credentials over newer state.

All local registration writers (`Register`, `Revoke`, `Forget`) acquire that same
cross-process profile/session lock before reading or changing registration state
and retain it through remote mutations and local writes. Enrollment and revocation
also verify the original profile owner still exists without legacy migration or
repair. Forget remains available after profile removal. Thus no registration
writer can cross the interval after binding200 and before token commit.

Retained verification checks fresh `GET /v1/me` account/personal-org identity and
exact existing-device GET with original ID/org/CLI kind, nonrevoked state and both
original P-256 public keys. Only then does it send:

```text
POST /v1/organizations/{organization_id}/devices/{device_id}/session-binding
Authorization: Bearer <fresh native session>
Idempotency-Key: <original canonical registration capability>
Content-Type: application/json
```

The body has only `encryptionPublicKey` and `signingPublicKey`, original65-byte
uncompressed P-256 points encoded as canonical unpadded base64url87. The required
original capability is exactly32 decoded bytes/canonical43 characters. It is
read, never generated or repaired, and is not private-key possession proof.
Response must be200 application/json, bounded with no trailing data, and the
unchanged existing device. Registration is reread for byte equality around I/O;
success does not rewrite its nonce, timestamps or identifiers.

Missing capability,404/409/503, wrong account/org/device/keys, revoked device,
uncertain response or cancellation cannot invoke creation/registration. Fresh
tokens are stored only after successful verification. Existing bound refresh/GET
paths retain their semantics with the new transport. First profile login still
does not enroll a device; `device enroll` remains the explicit onboarding action.
Normal explicit logout retains its existing credential/profile deletion behavior
and is not an endpoint-migration procedure.

## Qualification and limits

Go1.27+ `go test ./...`, `go test -race ./...`, `go vet ./...` are required before
commit. Tests use only synthetic stores, owned files, injected HTTP and local
loopback callbacks. They cover the public binding vector, exact stable routing,
all redirect classes, rejection/no-registration/no-state-write, original bytes,
late logout/removal/token rotation, cancellation, real subprocess kill before
credential commit, and command-level OAuth→binding→adoption ordering.

Process-kill tests use file-backed synthetic credentials, not the real Keychain;
they establish pre-commit preservation, not storage power-loss recovery. Existing
normal token/profile persistence applies after verified adoption begins. No
target API, production provider/login/Keychain, physical device or installed
cross-platform transport acceptance is established by source tests or builds.
