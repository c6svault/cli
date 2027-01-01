package teamrequest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
)

// SignDigest receives exactly one SHA256 hash, and must return a raw64 r||s
// P256 signature. It may use protected key custody without exporting a scalar.
// No callback result establishes owner presence, recipient admission or authority.
type SignDigest func([]byte) ([]byte, error)

type SignedEnvelope struct{ Envelope, Signature []byte }
type SignedDistribution struct{ Distribution, Signature []byte }
type SignedCreation struct{ Creation, SourceSignature, DistributionSignature []byte }

// WrapRandomness is explicit to support independent public vectors. A future
// caller must supply a fresh independent CSPRNG scalar and nonce for EVERY wrap.
type WrapRandomness struct{ EphemeralScalar, Nonce []byte }

// CreationRandomness is independent per request and purpose. ContentKey MUST NOT
// be derived from any Item Key, Personal root or shared Team epoch key. The intent
// separately contains a fresh independent nonzero commitment salt. All fixed test
// values are public synthetic data and must never protect real data.
type CreationRandomness struct {
	ContentKey, ContentNonce []byte
	Wraps                    []WrapRandomness
}

// InitialAudience is the complete independently admitted current requester and
// explicit-manager set. A directory response or decoded packet cannot supply this
// authority; no qualifying production provider exists in this dormant source slice.
type InitialAudience struct {
	Generation uint64
	Recipients []Recipient
}

func aeadFor(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, ErrInvalid
	}
	return cipher.NewGCM(b)
}
func scalarKey(b []byte) (*ecdh.PrivateKey, error) {
	if len(b) != 32 {
		return nil, ErrInvalid
	}
	p, e := ecdh.P256().NewPrivateKey(b)
	if e != nil {
		return nil, ErrInvalid
	}
	return p, nil
}
func signatureOK(transcript, signature, key []byte) bool {
	if len(signature) != 64 || !validPoint(key) {
		return false
	}
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	n := elliptic.P256().Params().N
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return false
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), key)
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest(transcript), r, s)
}
func signChecked(transcript, key []byte, sign SignDigest) ([]byte, error) {
	if sign == nil {
		return nil, ErrInvalid
	}
	s, e := sign(digest(transcript))
	if e != nil || !signatureOK(transcript, s, key) {
		return nil, ErrInvalid
	}
	return bytes.Clone(s), nil
}

// SourceTranscript validates E and returns its exact domain-separated transcript.
func SourceTranscript(envelope []byte) ([]byte, error) {
	if _, e := ParseEnvelope(envelope); e != nil {
		return nil, ErrInvalid
	}
	return append(domain("source-signature"), envelope...), nil
}
func DistributionTranscript(distribution []byte) ([]byte, error) {
	if _, e := ParseDistribution(distribution); e != nil {
		return nil, ErrInvalid
	}
	return append(domain("distribution-signature"), distribution...), nil
}

// ProjectionFor derives a commitment to the entire exact I. This does not admit
// its contents; source and native must separately validate exact resource policy.
func ProjectionFor(intent Intent) (Projection, error) {
	b, e := EncodeIntent(intent)
	if e != nil {
		return Projection{}, ErrInvalid
	}
	owned, e := ParseIntent(b)
	if e != nil {
		return Projection{}, ErrInvalid
	}
	return Projection{Core: owned.Binding, IntentCommitment: digest(b)}, nil
}

// SealIntent binds independently expected Core before encrypting or signing. The
// caller owns randomness freshness and must keep CEK and plaintext out of logs.
func SealIntent(intent Intent, expected Core, cek, nonce []byte, sign SignDigest) (SignedEnvelope, error) {
	var zero SignedEnvelope
	if !nonzero(cek) || len(nonce) != 12 || sign == nil {
		return zero, ErrInvalid
	}
	plain, e := EncodeIntent(intent)
	if e != nil {
		return zero, ErrInvalid
	}
	defer clear(plain)
	owned, e := ParseIntent(plain)
	if e != nil {
		return zero, ErrInvalid
	}
	want, e := coreBytes(expected)
	got, f := coreBytes(owned.Binding)
	if e != nil || f != nil || !bytes.Equal(want, got) {
		return zero, ErrInvalid
	}
	p := Projection{Core: owned.Binding, IntentCommitment: digest(plain)}
	pb, e := EncodeProjection(p)
	if e != nil {
		return zero, ErrInvalid
	}
	a, e := aeadFor(cek)
	if e != nil {
		return zero, ErrInvalid
	}
	ct := a.Seal(nil, nonce, plain, append(domain("intent-aad"), pb...))
	envelope, e := EncodeEnvelope(Envelope{Projection: pb, Nonce: nonce, Ciphertext: ct})
	if e != nil {
		return zero, ErrInvalid
	}
	t, e := SourceTranscript(envelope)
	if e != nil {
		return zero, ErrInvalid
	}
	s, e := signChecked(t, owned.Binding.Source.SigningPublicKey, sign)
	if e != nil {
		return zero, ErrInvalid
	}
	return SignedEnvelope{envelope, s}, nil
}

// VerifyRequest uses exact independently expected P, including the current source
// key/admission/account/readiness binding. It is not a current-authority check.
func VerifyRequest(s SignedEnvelope, expected Projection) error {
	e, err := ParseEnvelope(s.Envelope)
	if err != nil {
		return ErrInvalid
	}
	want, err := EncodeProjection(expected)
	if err != nil || !bytes.Equal(want, e.Projection) {
		return ErrInvalid
	}
	p, err := ParseProjection(want)
	if err != nil {
		return ErrInvalid
	}
	t, err := SourceTranscript(s.Envelope)
	if err != nil || !signatureOK(t, s.Signature, p.Source.SigningPublicKey) {
		return ErrInvalid
	}
	return nil
}

// OpenIntent verifies original source evidence, exact P, AEAD, strict I, its salted
// commitment and byte-identical Core before returning any private detail.
func OpenIntent(s SignedEnvelope, expected Projection, cek []byte) (Intent, error) {
	var zero Intent
	if !nonzero(cek) || VerifyRequest(s, expected) != nil {
		return zero, ErrInvalid
	}
	e, err := ParseEnvelope(s.Envelope)
	if err != nil {
		return zero, ErrInvalid
	}
	a, err := aeadFor(cek)
	if err != nil {
		return zero, ErrInvalid
	}
	plain, err := a.Open(nil, e.Nonce, e.Ciphertext, append(domain("intent-aad"), e.Projection...))
	if err != nil {
		return zero, ErrInvalid
	}
	defer clear(plain)
	i, err := ParseIntent(plain)
	if err != nil {
		return zero, ErrInvalid
	}
	p, err := ProjectionFor(i)
	if err != nil {
		return zero, ErrInvalid
	}
	actual, err := EncodeProjection(p)
	if err != nil || !bytes.Equal(actual, e.Projection) {
		return zero, ErrInvalid
	}
	return i, nil
}
func wrapContext(a Audience, index int) ([]byte, error) {
	if index < 0 || index >= len(a.Recipients) {
		return nil, ErrInvalid
	}
	b, e := EncodeAudience(a)
	if e != nil {
		return nil, ErrInvalid
	}
	return binary.BigEndian.AppendUint16(digest(b), uint16(index)), nil
}
func wrapKey(shared, context []byte) ([]byte, error) {
	if len(shared) != 32 {
		return nil, ErrInvalid
	}
	return hkdf.Key(sha256.New, shared, nil, string(domain("cek-wrap"))+string(context), 32)
}
func wrapAAD(context, pub []byte) []byte {
	return append(append(domain("cek-wrap-aad"), context...), pub...)
}

// VerifyDistribution checks the complete independently expected current audience,
// relationship to immutable E and the independently admitted author device key.
// Expected A must also be checked against a fresh current durable head and roster.
// Manager detail-read authority never authorizes the requester's decision.
func VerifyDistribution(s SignedDistribution, envelope []byte, expected Audience) error {
	w, e := ParseDistribution(s.Distribution)
	if e != nil {
		return ErrInvalid
	}
	a, e := EncodeAudience(w.Audience)
	want, f := EncodeAudience(expected)
	if e != nil || f != nil || !bytes.Equal(a, want) || !audienceRelationship(w.Audience, envelope, false) {
		return ErrInvalid
	}
	t, e := DistributionTranscript(s.Distribution)
	if e != nil || !signatureOK(t, s.Signature, w.Audience.Device.SigningPublicKey) {
		return ErrInvalid
	}
	return nil
}

// SealDistribution requires validation of the original source request and CEK
// before rewrapping. Entire expected A is supplied independently; any incomplete,
// stale or unadmitted recipient must be rejected by the authority provider first.
func SealDistribution(source SignedEnvelope, expectedProjection Projection, audience, expectedAudience Audience, cek []byte, randomness []WrapRandomness, sign SignDigest) (SignedDistribution, error) {
	var zero SignedDistribution
	ab, e := EncodeAudience(audience)
	eb, f := EncodeAudience(expectedAudience)
	if e != nil || f != nil || !bytes.Equal(ab, eb) || sign == nil || len(randomness) != len(audience.Recipients) {
		return zero, ErrInvalid
	}
	a, e := ParseAudience(ab)
	if e != nil || !audienceRelationship(a, source.Envelope, false) {
		return zero, ErrInvalid
	}
	if _, e := OpenIntent(source, expectedProjection, cek); e != nil {
		return zero, ErrInvalid
	}
	// Validate the full random input set before performing any wrap or callback.
	seen := map[string]bool{}
	for _, r := range randomness {
		k, e := scalarKey(r.EphemeralScalar)
		if e != nil || len(r.Nonce) != 12 {
			return zero, ErrInvalid
		}
		pub := string(k.PublicKey().Bytes())
		if seen[pub] {
			return zero, ErrInvalid
		}
		seen[pub] = true
	}
	w := Distribution{Audience: a}
	for index, r := range a.Recipients {
		wrap, e := sealWrap(a, index, r, cek, randomness[index])
		if e != nil {
			return zero, ErrInvalid
		}
		w.Wraps = append(w.Wraps, wrap)
	}
	encoded, e := EncodeDistribution(w)
	if e != nil {
		return zero, ErrInvalid
	}
	t, e := DistributionTranscript(encoded)
	if e != nil {
		return zero, ErrInvalid
	}
	s, e := signChecked(t, a.Device.SigningPublicKey, sign)
	if e != nil {
		return zero, ErrInvalid
	}
	return SignedDistribution{encoded, s}, nil
}
func sealWrap(a Audience, index int, r Recipient, cek []byte, randomness WrapRandomness) (Wrap, error) {
	var zero Wrap
	private, e := scalarKey(randomness.EphemeralScalar)
	if e != nil {
		return zero, ErrInvalid
	}
	public, e := ecdh.P256().NewPublicKey(r.Account.Identity.RecipientEncryptionPublicKey)
	if e != nil {
		return zero, ErrInvalid
	}
	shared, e := private.ECDH(public)
	if e != nil {
		return zero, ErrInvalid
	}
	defer clear(shared)
	context, e := wrapContext(a, index)
	if e != nil {
		return zero, ErrInvalid
	}
	key, e := wrapKey(shared, context)
	if e != nil {
		return zero, ErrInvalid
	}
	defer clear(key)
	cipher, e := aeadFor(key)
	if e != nil {
		return zero, ErrInvalid
	}
	pub := private.PublicKey().Bytes()
	ct := cipher.Seal(nil, randomness.Nonce, cek, wrapAAD(context, pub))
	return Wrap{pub, bytes.Clone(randomness.Nonce), ct}, nil
}

// UnwrapContentKey requires the independently expected recipient account, not
// merely a selected user ID, and confirms private/public key equality before AEAD.
// Returned CEK belongs to the caller, which must clear it after use.
func UnwrapContentKey(s SignedDistribution, envelope []byte, expected Audience, recipient Account, privateScalar []byte) ([]byte, error) {
	if VerifyDistribution(s, envelope, expected) != nil {
		return nil, ErrInvalid
	}
	w, e := ParseDistribution(s.Distribution)
	if e != nil {
		return nil, ErrInvalid
	}
	index := -1
	for i, r := range w.Audience.Recipients {
		if sameAccount(r.Account, recipient) {
			index = i
			break
		}
	}
	if index < 0 {
		return nil, ErrInvalid
	}
	private, e := scalarKey(privateScalar)
	if e != nil || !bytes.Equal(private.PublicKey().Bytes(), recipient.Identity.RecipientEncryptionPublicKey) {
		return nil, ErrInvalid
	}
	wrap := w.Wraps[index]
	public, e := ecdh.P256().NewPublicKey(wrap.EphemeralPublicKey)
	if e != nil {
		return nil, ErrInvalid
	}
	shared, e := private.ECDH(public)
	if e != nil {
		return nil, ErrInvalid
	}
	defer clear(shared)
	context, e := wrapContext(w.Audience, index)
	if e != nil {
		return nil, ErrInvalid
	}
	key, e := wrapKey(shared, context)
	if e != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	a, e := aeadFor(key)
	if e != nil {
		return nil, ErrInvalid
	}
	cek, e := a.Open(nil, wrap.Nonce, wrap.Ciphertext, wrapAAD(context, wrap.EphemeralPublicKey))
	if e != nil || !nonzero(cek) {
		clear(cek)
		return nil, ErrInvalid
	}
	return cek, nil
}

// Create creates all immutable C/E/P/I and initial complete CEK distribution bytes.
// It performs no publication, service call, persistence, resource resolution or
// execution. Success does not make authority inputs trusted or fresh. The caller
// must atomically publish both original signatures with C only after final fences.
func Create(intent Intent, expected Core, admitted InitialAudience, randomness CreationRandomness, sign SignDigest) (SignedCreation, error) {
	var zero SignedCreation
	source, e := SealIntent(intent, expected, randomness.ContentKey, randomness.ContentNonce, sign)
	if e != nil {
		return zero, ErrInvalid
	}
	ev, e := ParseEnvelope(source.Envelope)
	if e != nil {
		return zero, ErrInvalid
	}
	p, e := ParseProjection(ev.Projection)
	if e != nil {
		return zero, ErrInvalid
	}
	a := Audience{Origin: p.Origin, RequestID: p.RequestID, EnvelopeDigest: digest(source.Envelope), TeamOrganizationID: p.TeamOrganizationID, TeamVaultID: p.TeamVaultID, Sequence: 1, PredecessorDigest: make([]byte, 32), AudienceGeneration: admitted.Generation, AuthorKind: AuthorRequester, Author: p.Requester, Device: p.Source, Recipients: admitted.Recipients}
	distribution, e := SealDistribution(source, p, a, a, randomness.ContentKey, randomness.Wraps, sign)
	if e != nil {
		return zero, ErrInvalid
	}
	c, e := EncodeCreation(Creation{source.Envelope, distribution.Distribution})
	if e != nil {
		return zero, ErrInvalid
	}
	return SignedCreation{c, source.Signature, distribution.Signature}, nil
}
func VerifyCreation(s SignedCreation, expectedProjection Projection, expectedAudience Audience) error {
	c, e := ParseCreation(s.Creation)
	if e != nil {
		return ErrInvalid
	}
	if VerifyRequest(SignedEnvelope{c.Envelope, s.SourceSignature}, expectedProjection) != nil || VerifyDistribution(SignedDistribution{c.Distribution, s.DistributionSignature}, c.Envelope, expectedAudience) != nil {
		return ErrInvalid
	}
	return nil
}

// OpenCreation returns private details only after both signatures, the complete
// independent current bindings, recipient/private-key match, AEAD and I/P checks.
func OpenCreation(s SignedCreation, expectedProjection Projection, expectedAudience Audience, recipient Account, privateScalar []byte) (Intent, error) {
	var zero Intent
	if VerifyCreation(s, expectedProjection, expectedAudience) != nil {
		return zero, ErrInvalid
	}
	c, e := ParseCreation(s.Creation)
	if e != nil {
		return zero, ErrInvalid
	}
	cek, e := UnwrapContentKey(SignedDistribution{c.Distribution, s.DistributionSignature}, c.Envelope, expectedAudience, recipient, privateScalar)
	if e != nil {
		return zero, ErrInvalid
	}
	defer clear(cek)
	return OpenIntent(SignedEnvelope{c.Envelope, s.SourceSignature}, expectedProjection, cek)
}

// OperationIdentity excludes malleable signature bytes. It does not implement
// idempotency storage, current authorization, durable replay or one-use semantics.
func OperationIdentity(kind string, packet []byte) ([]byte, error) {
	switch kind {
	case "create":
		if _, e := ParseCreation(packet); e != nil {
			return nil, ErrInvalid
		}
	case "distribute":
		if _, e := ParseDistribution(packet); e != nil {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrInvalid
	}
	return digest(append(domain("operation-"+kind), packet...)), nil
}
