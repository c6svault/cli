# Dormant derived-code result intent

Local proposal-only compiled content boundary, not a wire, capability, approval,
TOTP generator or delivery API. The approved future direction in product
`docs/proposals/agent-rootless-v1-convergence.md` deliberately excludes OTP from
ordinary rootless v1. RFC 0003 defines ASCII decimal codes (six or eight digits)
and periods of 15–300 seconds. This separate read candidate uses those limits
without importing any seed or generation machinery. The existing OTP classifier,
ordinary receiver, standing legacy policy and runtime behavior remain unchanged.

A reviewed exact scope and fresh, independently authenticated native authority
and positive original durable winner are **external preconditions**, not facts
this component proves or accepts from an untrusted caller. This private model
only tests local candidate content semantics: exact scope, code params, policy,
revision and time, exact TOTP slot expiry with no lifetime extension, and one
terminal validation attempt across copied handles. It never generates a code,
prints it, caches a result, returns a generic secret or serializes a payload.
Code validity and approval lifetime remain different; no further approval/use
is created by the code expiry. No new lease, injection, legacy fallback or
production importer is implemented. A code is secret-bearing even when typed.

Actual separate signed intent/result/recipient binding, native code derivation,
trusted clock, current authority and durable anti-replay, secure delivery,
physical and product acceptance are still required. Go reference release is
not physical erasure. No real OTP or customer material is required for tests.
