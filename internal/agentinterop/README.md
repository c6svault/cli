# Candidate HPKE primitive interoperability (tests only)

The product's rootless one-shot proposal
is not an accepted wire contract. This directory contains only tests for a
candidate standard primitive, not a runtime package, new cryptographic format,
algorithm adoption, native approval, or server identity behavior.

## Vector provenance

- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) references the exact
  [CFRG TestVectors file](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json).
- The full upstream JSON at that commit has SHA-256
  `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`.
  There is exactly one row with mode 0, KEM 16, KDF 1, AEAD 2 (zero-based row 68).
  These are Base, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM.
- The local JSON projects only factual public numeric test data: the suite,
  info, recipient scalar/public key, sender ephemeral scalar (used solely as a
  wrong-recipient negative), encapsulated key, and AAD/plaintext/ciphertext of
  sequence indices 0 and 1. All hex values are copied exactly, without
  normalization. Local JSON SHA-256
  `748783bcc2b7a5fe84b244107bc2cb88d58d8ad89b14e84acf5b705e02aacd1d`.
  The Go 1.27.3 bundled reduced vector file
  `crypto/hpke/testdata/rfc9180.json` (SHA-256
  `908a08888ba7406f18a00dcfe13f4e068a892c3ed2ec1312cbf43945596741e7`)
  row 9 independently matches the shared info, recipient/public/enc and
  deterministic input values, but contains accumulated ciphertext rather than
  individual ciphertexts; it is not the independent full-ciphertext source.
- Attribution: CFRG HPKE RFC 9180 public test vectors. Upstream
  [LICENSE](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/LICENSE.md)
  refers to [CONTRIBUTING](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/CONTRIBUTING.md),
  BCP 78/79 and IETF Trust Legal Provisions. No upstream implementation code is
  reproduced. All scalar/ciphertext bytes are public fixture data; never use
  these keys for accounts or production.

## Evidence and limits

Go standard-library `crypto/hpke` recipient decapsulates the fixed CFRG `enc`
and opens two independently published ciphertexts with their respective AAD,
in sequence. Negative controls use wrong info, AAD, recipient, corrupt/truncated
ciphertext, out-of-order sequence, and invalid encapsulated point. A separate
ordinary generated sender demonstration uses Go's built-in randomness and
public fixture recipient, not fixed-sender known-answer encryption. It is not
proof of a sender known answer or a production transport.

No package file is compiled outside test mode; the CLI cannot import this as a
runtime implementation. Primitive tests do not prove sender authentication,
native user presence, key custody, request binding, replay/consume semantics
across fresh contexts, policy, physical hardware, or actual Swift/Go
cross-process delivery. Those remain independently reviewed product gates.
