package teamrequest

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"
)

type publicFixture struct {
	Intent     Intent
	Projection Projection
	Audience   Audience
	Creation   Creation
	Bytes      map[string]string
	Digests    map[string]string
	CEK        string
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func fixture(t testing.TB) publicFixture {
	t.Helper()
	raw, e := os.ReadFile("testdata/team-request-v1-candidate.json")
	if e != nil {
		t.Fatal(e)
	}
	var f publicFixture
	// The public oracle uses lowercase hex for byte strings, while the production
	// Go API uses owned byte slices. This conversion is test-only, not a wire parser.
	var x map[string]json.RawMessage
	if json.Unmarshal(raw, &x) != nil {
		t.Fatal("fixture JSON")
	}
	hexFields := map[string]bool{}
	for _, k := range []string{"recipientEncryptionPublicKey", "q1Digest", "bundleDigest", "signingPublicKey", "sourceReadinessDigest", "itemCiphertextDigest", "contentDigest", "commitmentSalt", "intentCommitment", "envelopeDigest", "predecessorDigest", "envelope", "distribution"} {
		hexFields[k] = true
	}
	var convert func(any) any
	convert = func(v any) any {
		switch q := v.(type) {
		case map[string]any:
			for k, v := range q {
				if s, ok := v.(string); ok && hexFields[k] {
					q[k] = base64.StdEncoding.EncodeToString(unhex(t, s))
				} else {
					q[k] = convert(v)
				}
			}
		case []any:
			for i, v := range q {
				q[i] = convert(v)
			}
		}
		return v
	}
	for key, target := range map[string]any{"intent": &f.Intent, "projection": &f.Projection, "audience": &f.Audience, "creation": &f.Creation} {
		var v any
		if json.Unmarshal(x[key], &v) != nil {
			t.Fatal("fixture entry")
		}
		b, _ := json.Marshal(convert(v))
		if e := json.Unmarshal(b, target); e != nil {
			t.Fatal(e)
		}
	}
	for key, target := range map[string]any{"bytes": &f.Bytes, "digests": &f.Digests, "cek": &f.CEK} {
		if e := json.Unmarshal(x[key], target); e != nil {
			t.Fatal(e)
		}
	}
	return f
}
func clone[T any](t testing.TB, v T) T {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	var x T
	if e = json.Unmarshal(b, &x); e != nil {
		t.Fatal(e)
	}
	return x
}
func scalar(n int64) []byte { return big.NewInt(n).FillBytes(make([]byte, 32)) }
func syntheticSign(digest []byte, private, nonce int64) []byte {
	// TEST ONLY: deliberately public scalar and nonce, never production keys.
	curve := elliptic.P256()
	n := curve.Params().N
	x, _ := curve.ScalarBaseMult(scalar(nonce))
	r := new(big.Int).Mod(x, n)
	s := new(big.Int).Mul(r, big.NewInt(private))
	s.Add(s, new(big.Int).SetBytes(digest))
	s.Mul(s, new(big.Int).ModInverse(big.NewInt(nonce), n))
	s.Mod(s, n)
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}
func source(f publicFixture, t testing.TB) SignedEnvelope {
	return SignedEnvelope{unhex(t, f.Bytes["envelope"]), unhex(t, f.Bytes["sourceSignature"])}
}
func distribution(f publicFixture, t testing.TB) SignedDistribution {
	return SignedDistribution{unhex(t, f.Bytes["distribution"]), unhex(t, f.Bytes["distributionSignature"])}
}
func creation(f publicFixture, t testing.TB) SignedCreation {
	return SignedCreation{unhex(t, f.Bytes["creation"]), unhex(t, f.Bytes["sourceSignature"]), unhex(t, f.Bytes["distributionSignature"])}
}
func randomFixture(t testing.TB) CreationRandomness {
	return CreationRandomness{ContentKey: bytes.Repeat([]byte{60}, 32), ContentNonce: bytes.Repeat([]byte{61}, 12), Wraps: []WrapRandomness{{scalar(21), bytes.Repeat([]byte{71}, 12)}, {scalar(22), bytes.Repeat([]byte{72}, 12)}}}
}

func TestFrozenNodeGoldenBytesAndCreateOpen(t *testing.T) {
	f := fixture(t)
	var tests = []struct {
		name   string
		encode func() ([]byte, error)
		parse  func([]byte) ([]byte, error)
	}{
		{"projection", func() ([]byte, error) { return EncodeProjection(f.Projection) }, func(b []byte) ([]byte, error) {
			v, e := ParseProjection(b)
			if e != nil {
				return nil, e
			}
			return EncodeProjection(v)
		}},
		{"intent", func() ([]byte, error) { return EncodeIntent(f.Intent) }, func(b []byte) ([]byte, error) {
			v, e := ParseIntent(b)
			if e != nil {
				return nil, e
			}
			return EncodeIntent(v)
		}},
		{"audience", func() ([]byte, error) { return EncodeAudience(f.Audience) }, func(b []byte) ([]byte, error) {
			v, e := ParseAudience(b)
			if e != nil {
				return nil, e
			}
			return EncodeAudience(v)
		}},
		{"creation", func() ([]byte, error) { return EncodeCreation(f.Creation) }, func(b []byte) ([]byte, error) {
			v, e := ParseCreation(b)
			if e != nil {
				return nil, e
			}
			return EncodeCreation(v)
		}},
		{"envelope", func() ([]byte, error) {
			v, e := ParseEnvelope(unhex(t, f.Bytes["envelope"]))
			if e != nil {
				return nil, e
			}
			return EncodeEnvelope(v)
		}, func(b []byte) ([]byte, error) {
			v, e := ParseEnvelope(b)
			if e != nil {
				return nil, e
			}
			return EncodeEnvelope(v)
		}},
		{"distribution", func() ([]byte, error) {
			v, e := ParseDistribution(unhex(t, f.Bytes["distribution"]))
			if e != nil {
				return nil, e
			}
			return EncodeDistribution(v)
		}, func(b []byte) ([]byte, error) {
			v, e := ParseDistribution(b)
			if e != nil {
				return nil, e
			}
			return EncodeDistribution(v)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			want := unhex(t, f.Bytes[test.name])
			got, e := test.encode()
			if e != nil || !bytes.Equal(got, want) {
				t.Fatalf("golden encoding failed: %v", e)
			}
			got, e = test.parse(want)
			if e != nil || !bytes.Equal(got, want) {
				t.Fatalf("golden parsing failed: %v", e)
			}
			for n := 0; n < len(want); n++ {
				if _, e = test.parse(want[:n]); e == nil {
					t.Fatalf("accepted truncation at %d", n)
				}
			}
			if _, e = test.parse(append(bytes.Clone(want), 0)); e == nil {
				t.Fatal("accepted suffix")
			}
			for _, off := range []int{0, len(prefix(test.name)) - 2, len(prefix(test.name)) - 1} {
				bad := bytes.Clone(want)
				bad[off] ^= 0x40
				if _, e = test.parse(bad); e == nil {
					t.Fatal("accepted domain/version/suite mutation")
				}
			}
		})
	}
	p, e := ProjectionFor(f.Intent)
	if e != nil || !reflect.DeepEqual(p, f.Projection) {
		t.Fatal("projection mismatch")
	}
	calls := int64(110)
	sign := func(h []byte) ([]byte, error) { calls++; return syntheticSign(h, 11, calls), nil }
	got, e := Create(f.Intent, f.Intent.Binding, InitialAudience{f.Audience.AudienceGeneration, f.Audience.Recipients}, randomFixture(t), sign)
	if e != nil {
		t.Fatal(e)
	}
	want := creation(f, t)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("Go create differs from fixed Node envelope/distribution/signatures")
	}
	for index, n := range []int64{1, 2} {
		opened, e := OpenCreation(got, f.Projection, f.Audience, f.Audience.Recipients[index].Account, scalar(n))
		if e != nil || !reflect.DeepEqual(opened, f.Intent) {
			t.Fatalf("recipient %d could not open exact intent: %v", index, e)
		}
	}
	for _, kind := range []string{"create", "distribute"} {
		name := map[string]string{"create": "creation", "distribute": "distribution"}[kind]
		packet := unhex(t, f.Bytes[name])
		expected := unhex(t, f.Digests[name])
		if kind == "distribute" {
			expected = digest(append([]byte("c6s.team-request.operation-distribute.v1\x00"), packet...))
		}
		id, e := OperationIdentity(kind, packet)
		if e != nil || !bytes.Equal(id, expected) {
			t.Fatal("operation identity mismatch")
		}
	}
}
func TestMalformedFieldsAndBounds(t *testing.T) {
	f := fixture(t)
	cases := []struct {
		name   string
		mutate func(*Intent)
	}{
		{"empty id", func(i *Intent) { i.Binding.RequestID = "" }}, {"long id", func(i *Intent) { i.Binding.RequestID = strings.Repeat("x", 129) }}, {"NUL id", func(i *Intent) { i.Binding.RequestID = "a\x00b" }}, {"invalid UTF8", func(i *Intent) { i.Binding.RequestID = "\xff" }},
		{"zero generation", func(i *Intent) { i.Binding.Epoch = 0 }}, {"large uint", func(i *Intent) { i.Binding.Epoch = math.MaxUint64 }}, {"same organization", func(i *Intent) { i.Binding.Requester.Identity.PersonalOrganizationID = i.Binding.TeamOrganizationID }},
		{"zero digest", func(i *Intent) { i.CommitmentSalt = make([]byte, 32) }}, {"short digest", func(i *Intent) { i.CommitmentSalt = []byte{1} }}, {"invalid point", func(i *Intent) { i.Binding.Source.SigningPublicKey = make([]byte, 65) }},
		{"duration mismatch", func(i *Intent) { i.Binding.ExpiresAt++ }}, {"duration zero", func(i *Intent) { i.Binding.ExecutionTTLSeconds = 0 }}, {"duration ceiling", func(i *Intent) { i.Binding.ExecutionTTLSeconds = 86401 }},
		{"no resources", func(i *Intent) { i.Binding.Resources = nil }}, {"too many resources", func(i *Intent) { i.Binding.Resources = make([]Resource, 257) }}, {"duplicate resource", func(i *Intent) { i.Binding.Resources[1] = i.Binding.Resources[0] }},
		{"item revision disagreement", func(i *Intent) { i.Binding.Resources[1].ItemRevision++ }}, {"wrap revision disagreement", func(i *Intent) { i.Binding.Resources[1].ItemKeyWrapRevision++ }}, {"item digest disagreement", func(i *Intent) { i.Binding.Resources[1].ItemCiphertextDigest[0]++ }},
		{"field revision", func(i *Intent) { i.Binding.Resources[0].ResourceRevision = 1 }}, {"field content", func(i *Intent) { i.Binding.Resources[0].ContentDigest[0] = 1 }}, {"attachment revision", func(i *Intent) { i.Binding.Resources[1].ResourceRevision = 0 }}, {"attachment digest", func(i *Intent) { i.Binding.Resources[1].ContentDigest = make([]byte, 32) }},
		{"unknown resource kind", func(i *Intent) { i.Binding.Resources[0].Kind = 3 }}, {"unknown role", func(i *Intent) { i.Binding.RequesterAccess.Role = 4 }},
		{"empty summary", func(i *Intent) { i.Summary = "" }}, {"summary bound", func(i *Intent) { i.Summary = strings.Repeat("a", 4097) }}, {"NUL argument", func(i *Intent) { i.Arguments = []string{"a\x00b"} }}, {"argument count", func(i *Intent) { i.Arguments = make([]string, 257) }}, {"argument bound", func(i *Intent) { i.Arguments = []string{strings.Repeat("x", 4097)} }},
		{"relative executable", func(i *Intent) { i.Executable = "bin/demo" }}, {"UNC executable", func(i *Intent) { i.Executable = "//host/demo" }}, {"relative directory", func(i *Intent) { i.WorkingDirectory = "work" }}, {"control in Windows path", func(i *Intent) { i.Executable = "C:\\a\x1f.exe" }}, {"Windows metacharacter", func(i *Intent) { i.Executable = "C:\\a?.exe" }},
		{"unused resource", func(i *Intent) { i.Uses = i.Uses[:1] }}, {"wrong use", func(i *Intent) { i.Uses[0].Use = UseAttachmentPrivateFile }}, {"wrong attachment use", func(i *Intent) { i.Uses[1].Use = UseDerivedTOTP }}, {"unknown use", func(i *Intent) { i.Uses[0].Use = 4 }}, {"out of range slot", func(i *Intent) { i.Uses[0].ResourceIndex = math.MaxInt64 }}, {"bad environment", func(i *Intent) { i.Uses[0].Environment = "-BAD" }}, {"duplicate environment", func(i *Intent) { i.Uses[1].Environment = i.Uses[0].Environment }}, {"use bound", func(i *Intent) { i.Uses = make([]Use, 513) }},
		{"intent aggregate bound", func(i *Intent) {
			i.Arguments = make([]string, 32)
			for n := range i.Arguments {
				i.Arguments[n] = strings.Repeat("a", 4096)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			i := clone(t, f.Intent)
			c.mutate(&i)
			if _, e := EncodeIntent(i); e == nil {
				t.Fatal("accepted malformed intent")
			}
		})
	}
	for _, s := range []string{"http://example.invalid", "https://Example.invalid", "https://example.invalid/path", "https://example.invalid?x", "https://example.invalid#x", "https://a@b.invalid", "https://127.1", "https://01.2.3.4", "https://256.2.3.4", "https://a.0xabc", "https://a.123", "https://[::1]", "https://a.invalid:0", "https://a.invalid:65536", "https://a.invalid:0443", "https://-a.invalid", "https://a_.invalid", "https://xn--a.invalid", "https://xn--0.invalid", "https://xn--abc.invalid", "https://xn--a-b.invalid", "https://xn--abc-9z0a.invalid", "https://xn--hello.invalid", "https://xn--ls8h.invalid", "https://xn--bcher-kva.invalid"} {
		i := clone(t, f.Intent)
		i.Binding.Origin = s
		if _, e := EncodeIntent(i); e == nil {
			t.Fatalf("accepted noncanonical origin %q", s)
		}
	}
	for _, s := range []string{"https://example.invalid", "https://example.invalid/", "https://example.invalid:443/", "https://127.0.0.1:65535", "https://localhost"} {
		i := clone(t, f.Intent)
		i.Binding.Origin = s
		if _, e := EncodeIntent(i); e != nil {
			t.Fatalf("rejected RFC origin %q", s)
		}
	}
	for _, tt := range []uint64{1, 900, 86400} {
		i := clone(t, f.Intent)
		i.Binding.ApprovalTTLSeconds = tt
		i.Binding.ExecutionTTLSeconds = tt
		i.Binding.ExpiresAt = i.Binding.IssuedAt + tt
		if _, e := EncodeIntent(i); e != nil {
			t.Fatal("rejected allowed duration")
		}
	}
	i := clone(t, f.Intent)
	i.Binding.RequestID = "\ufeff"
	i.Arguments = []string{"\ufeff", ""}
	i.Summary = "\ufeff"
	b, e := EncodeIntent(i)
	if e != nil {
		t.Fatal(e)
	}
	v, e := ParseIntent(b)
	if e != nil || !reflect.DeepEqual(i, v) {
		t.Fatal("BOM must remain a character")
	}
}

func TestExpectedIdentityAndCryptoRejections(t *testing.T) {
	f := fixture(t)
	s := creation(f, t)
	recipient := f.Audience.Recipients[0].Account
	rejects := []struct {
		name   string
		mutate func(*SignedCreation, *Projection, *Audience, *Account, *[]byte)
	}{
		{"source signature", func(s *SignedCreation, _ *Projection, _ *Audience, _ *Account, _ *[]byte) { s.SourceSignature[3] ^= 1 }}, {"distribution signature", func(s *SignedCreation, _ *Projection, _ *Audience, _ *Account, _ *[]byte) {
			s.DistributionSignature[3] ^= 1
		}},
		{"source scalar", func(_ *SignedCreation, p *Projection, _ *Audience, _ *Account, _ *[]byte) {
			p.Source.AdmissionGeneration++
		}}, {"request projection", func(_ *SignedCreation, p *Projection, _ *Audience, _ *Account, _ *[]byte) { p.RequestID += "-other" }}, {"resource projection", func(_ *SignedCreation, p *Projection, _ *Audience, _ *Account, _ *[]byte) {
			p.Resources[0].ItemKeyWrapRevision++
		}},
		{"expected roster omission", func(_ *SignedCreation, _ *Projection, a *Audience, _ *Account, _ *[]byte) {
			a.Recipients = a.Recipients[:1]
		}}, {"expected roster generation", func(_ *SignedCreation, _ *Projection, a *Audience, _ *Account, _ *[]byte) { a.AudienceGeneration++ }}, {"recipient security generation", func(_ *SignedCreation, _ *Projection, _ *Audience, a *Account, _ *[]byte) { a.SecurityGeneration++ }}, {"recipient personal scope", func(_ *SignedCreation, _ *Projection, _ *Audience, a *Account, _ *[]byte) {
			a.Identity.PersonalVaultID += "-other"
		}}, {"recipient key", func(_ *SignedCreation, _ *Projection, _ *Audience, a *Account, _ *[]byte) {
			a.Identity.RecipientKeyGeneration++
		}}, {"wrong private key", func(_ *SignedCreation, _ *Projection, _ *Audience, _ *Account, k *[]byte) { *k = scalar(2) }},
		{"zero private key", func(_ *SignedCreation, _ *Projection, _ *Audience, _ *Account, k *[]byte) { *k = make([]byte, 32) }}, {"out of range scalar", func(_ *SignedCreation, _ *Projection, _ *Audience, _ *Account, k *[]byte) {
			*k = elliptic.P256().Params().N.FillBytes(make([]byte, 32))
		}},
	}
	for _, c := range rejects {
		t.Run(c.name, func(t *testing.T) {
			ss, pp, aa, rr, k := clone(t, s), clone(t, f.Projection), clone(t, f.Audience), clone(t, recipient), scalar(1)
			c.mutate(&ss, &pp, &aa, &rr, &k)
			if _, e := OpenCreation(ss, pp, aa, rr, k); e == nil {
				t.Fatal("accepted wrong independent evidence")
			}
		})
	}
	for _, n := range []int{0, 1, 63, 65, 72} {
		ss := clone(t, s)
		ss.SourceSignature = make([]byte, n)
		if VerifyCreation(ss, f.Projection, f.Audience) == nil {
			t.Fatal("accepted non-raw64 signature")
		}
	}
	for _, offset := range []int{0, 32} {
		ss := clone(t, s)
		clear(ss.SourceSignature[offset : offset+32])
		if VerifyCreation(ss, f.Projection, f.Audience) == nil {
			t.Fatal("accepted zero scalar signature")
		}
	}
	alt := clone(t, s)
	n := elliptic.P256().Params().N
	v := new(big.Int).SetBytes(alt.SourceSignature[32:])
	n = new(big.Int).Sub(n, v)
	n.FillBytes(alt.SourceSignature[32:])
	if VerifyCreation(alt, f.Projection, f.Audience) != nil {
		t.Fatal("alternate valid S must verify")
	}
	badCEK := bytes.Repeat([]byte{9}, 32)
	if _, e := OpenIntent(source(f, t), f.Projection, badCEK); e == nil {
		t.Fatal("wrong CEK")
	}
	if _, e := SealIntent(f.Intent, Core{}, unhex(t, f.CEK), make([]byte, 12), func(h []byte) ([]byte, error) { t.Fatal("signer called on wrong Core"); return nil, nil }); e == nil {
		t.Fatal("wrong Core accepted")
	}
	if _, e := SealIntent(f.Intent, f.Intent.Binding, make([]byte, 32), make([]byte, 12), nil); e == nil {
		t.Fatal("zero CEK accepted")
	}
}

func TestAudienceDistributionAndRewrap(t *testing.T) {
	f := fixture(t)
	cek := unhex(t, f.CEK)
	s := source(f, t)
	a := f.Audience
	r := randomFixture(t)
	signSource := func(h []byte) ([]byte, error) { return syntheticSign(h, 11, 200), nil }
	for _, test := range []struct {
		name   string
		change func(*Audience)
	}{
		{"unsorted", func(a *Audience) { a.Recipients[0], a.Recipients[1] = a.Recipients[1], a.Recipients[0] }}, {"duplicate user", func(a *Audience) { a.Recipients[1].Account.Identity.UserID = a.Recipients[0].Account.Identity.UserID }}, {"unknown author", func(a *Audience) { a.AuthorKind = 3 }}, {"zero sequence", func(a *Audience) { a.Sequence = 0 }}, {"initial predecessor", func(a *Audience) { a.PredecessorDigest[0] = 1 }}, {"later zero predecessor", func(a *Audience) { a.Sequence = 2 }}, {"too many recipients", func(a *Audience) { a.Recipients = make([]Recipient, 129) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := clone(t, a)
			test.change(&bad)
			if _, e := EncodeAudience(bad); e == nil {
				t.Fatal("accepted malformed A")
			}
		})
	}
	for _, test := range []struct {
		name   string
		change func(*Audience)
	}{
		{"omitted requester", func(a *Audience) { a.Recipients = a.Recipients[1:] }}, {"ordinary member", func(a *Audience) { a.Recipients[1].Access.Role = RoleEdit }}, {"org admin claim", func(a *Audience) { a.Recipients[1].Account.Identity.PersonalOrganizationID = a.TeamOrganizationID }}, {"initial author manager", func(a *Audience) { a.AuthorKind = AuthorCurrentManager; a.Author = a.Recipients[1].Account }}, {"initial wrong device", func(a *Audience) { a.Device.AdmissionGeneration++ }}, {"initial wrong access", func(a *Audience) { a.Recipients[0].Access.AccessGeneration++ }}, {"wrong envelope digest", func(a *Audience) { a.EnvelopeDigest[0]++ }}, {"wrong vault", func(a *Audience) { a.TeamVaultID += "-other" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := clone(t, a)
			test.change(&bad)
			if _, e := SealDistribution(s, f.Projection, bad, bad, cek, r.Wraps, signSource); e == nil {
				t.Fatal("accepted unauthorized relationship")
			}
		})
	}
	for _, change := range []func(*CreationRandomness){func(r *CreationRandomness) { r.Wraps = r.Wraps[:1] }, func(r *CreationRandomness) { r.Wraps[1].EphemeralScalar = bytes.Clone(r.Wraps[0].EphemeralScalar) }, func(r *CreationRandomness) { r.Wraps[0].EphemeralScalar = make([]byte, 32) }, func(r *CreationRandomness) { r.Wraps[0].Nonce = make([]byte, 11) }} {
		bad := clone(t, r)
		change(&bad)
		if got, e := SealDistribution(s, f.Projection, a, a, cek, bad.Wraps, signSource); e == nil || got.Distribution != nil || got.Signature != nil {
			t.Fatal("randomness failure leaked output")
		}
	}
	if _, e := SealDistribution(s, f.Projection, a, a, bytes.Repeat([]byte{1}, 32), r.Wraps, signSource); e == nil {
		t.Fatal("rewrap did not validate original CEK")
	}
	old := unhex(t, f.Bytes["distribution"])
	next := clone(t, a)
	next.Sequence = 2
	next.PredecessorDigest = digest(old)
	next.AudienceGeneration++
	next.AuthorKind = AuthorCurrentManager
	next.Author = next.Recipients[1].Account
	next.Device = clone(t, next.Device)
	next.Device.DeviceID = "manager-device-demo"
	next.Device.AdmissionID = "manager-admission-demo"
	key, _ := ecdh.P256().NewPrivateKey(scalar(13))
	next.Device.SigningPublicKey = key.PublicKey().Bytes()
	managerSign := func(h []byte) ([]byte, error) { return syntheticSign(h, 13, 201), nil }
	got, e := SealDistribution(s, f.Projection, next, next, cek, r.Wraps, managerSign)
	if e != nil {
		t.Fatal(e)
	}
	if ValidateDistributionSuccessor(old, got.Distribution) != nil {
		t.Fatal("valid successor rejected")
	}
	if ValidateDistributionSuccessor(got.Distribution, old) == nil {
		t.Fatal("rollback accepted")
	}
	opened, e := UnwrapContentKey(got, s.Envelope, next, next.Recipients[1].Account, scalar(2))
	if e != nil || !bytes.Equal(opened, cek) {
		t.Fatal("manager detail CEK unreadable")
	}
	clear(opened)
	// Later W may bind the requester's separately admitted replacement key/security
	// identity, but never changes immutable P or grants execution authority.
	replaced := clone(t, next)
	newPrivate, _ := ecdh.P256().NewPrivateKey(scalar(3))
	replaced.Recipients[0].Account.Identity.RecipientEncryptionPublicKey = newPrivate.PublicKey().Bytes()
	replaced.Recipients[0].Account.Identity.RecipientKeyGeneration++
	replaced.Recipients[0].Account.SecurityGeneration++
	updated, e := SealDistribution(s, f.Projection, replaced, replaced, cek, r.Wraps, managerSign)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = UnwrapContentKey(updated, s.Envelope, replaced, a.Recipients[0].Account, scalar(1)); e == nil {
		t.Fatal("old account accepted after replacement")
	}
	if _, e = UnwrapContentKey(updated, s.Envelope, replaced, replaced.Recipients[0].Account, scalar(3)); e != nil {
		t.Fatal("replacement cannot read")
	}
}

func signedWithPlaintext(t *testing.T, p Projection, plain, cek []byte) SignedEnvelope {
	t.Helper()
	pb, e := EncodeProjection(p)
	if e != nil {
		t.Fatal(e)
	}
	a, e := aeadFor(cek)
	if e != nil {
		t.Fatal(e)
	}
	nonce := bytes.Repeat([]byte{77}, 12)
	ct := a.Seal(nil, nonce, plain, append(domain("intent-aad"), pb...))
	ev, e := EncodeEnvelope(Envelope{pb, nonce, ct})
	if e != nil {
		t.Fatal(e)
	}
	tr, e := SourceTranscript(ev)
	if e != nil {
		t.Fatal(e)
	}
	return SignedEnvelope{ev, syntheticSign(digest(tr), 11, 303)}
}
func TestAuthenticatedBodyCannotChangeProjection(t *testing.T) {
	f := fixture(t)
	cek := unhex(t, f.CEK)
	i := clone(t, f.Intent)
	i.Binding.RequestID = "another-demo-request"
	plain, e := EncodeIntent(i)
	if e != nil {
		t.Fatal(e)
	}
	// Both source signature and AEAD are authentic. Even a commitment updated to
	// this exact plaintext cannot replace the independently expected public Core.
	p := clone(t, f.Projection)
	p.IntentCommitment = digest(plain)
	s := signedWithPlaintext(t, p, plain, cek)
	if VerifyRequest(s, p) != nil {
		t.Fatal("test source signature setup")
	}
	if _, e := OpenIntent(s, p, cek); e == nil {
		t.Fatal("accepted authenticated private/public Core mismatch")
	}
	plain = unhex(t, f.Bytes["intent"])
	plain[len(prefix("intent"))] = 255
	p = clone(t, f.Projection)
	p.IntentCommitment = digest(plain)
	s = signedWithPlaintext(t, p, plain, cek)
	if _, e = OpenIntent(s, p, cek); e == nil {
		t.Fatal("accepted malformed authenticated I")
	}
	// One changed ciphertext byte with a freshly valid source signature still fails
	// the original AAD/AEAD. Signature validity is not plaintext consistency.
	ev, _ := ParseEnvelope(unhex(t, f.Bytes["envelope"]))
	ev.Ciphertext[0] ^= 1
	b, _ := EncodeEnvelope(ev)
	tr, _ := SourceTranscript(b)
	s = SignedEnvelope{b, syntheticSign(digest(tr), 11, 304)}
	if _, e = OpenIntent(s, f.Projection, cek); e == nil {
		t.Fatal("accepted altered authenticated envelope")
	}
}

func TestOwnedBytesAndTimingAndPlatformBoundaries(t *testing.T) {
	f := fixture(t)
	raw := unhex(t, f.Bytes["creation"])
	parsed, e := ParseCreation(raw)
	if e != nil {
		t.Fatal(e)
	}
	saved := bytes.Clone(parsed.Envelope)
	clear(raw)
	if !bytes.Equal(parsed.Envelope, saved) {
		t.Fatal("parse aliases caller input")
	}
	for _, n := range []uint64{970, 1000, 1060} {
		if ValidateCreateTime(f.Projection, n) != nil {
			t.Fatal("valid create time")
		}
	}
	for _, n := range []uint64{0, 969, 1061, 1900, math.MaxUint64} {
		if ValidateCreateTime(f.Projection, n) == nil {
			t.Fatal("invalid create time")
		}
	}
	i := clone(t, f.Intent)
	i.Uses[0].Environment = "DEMO"
	i.Uses[1].Environment = "demo"
	if _, e := EncodeIntent(i); e != nil {
		t.Fatal("wire must preserve exact-string uniqueness")
	}
	if ValidateWindowsDestinations(i) == nil {
		t.Fatal("Windows collision accepted")
	}
	for c := byte(0); c < 32; c++ {
		i = clone(t, f.Intent)
		i.Executable = "C:\\demo" + string(c) + ".exe"
		if _, e := EncodeIntent(i); e == nil {
			t.Fatal("Windows C0 control accepted")
		}
	}
	for _, kind := range []string{"envelope", "decision", "grant", "create\x00"} {
		if _, e := OperationIdentity(kind, unhex(t, f.Bytes["creation"])); e == nil {
			t.Fatal("unsupported identity kind")
		}
	}
}

func FuzzCandidateParsers(f *testing.F) {
	data := fixture(f)
	for _, n := range []string{"projection", "intent", "envelope", "audience", "distribution", "creation"} {
		f.Add(unhex(f, data.Bytes[n]))
	}
	f.Add([]byte{})
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxCreationBytes+1 {
			return
		}
		if v, e := ParseProjection(b); e == nil {
			got, e := EncodeProjection(v)
			if e != nil || !bytes.Equal(got, b) {
				t.Fatal("projection roundtrip")
			}
		}
		if v, e := ParseIntent(b); e == nil {
			got, e := EncodeIntent(v)
			if e != nil || !bytes.Equal(got, b) {
				t.Fatal("intent roundtrip")
			}
		}
		if v, e := ParseEnvelope(b); e == nil {
			got, e := EncodeEnvelope(v)
			if e != nil || !bytes.Equal(got, b) {
				t.Fatal("envelope roundtrip")
			}
		}
		if v, e := ParseAudience(b); e == nil {
			got, e := EncodeAudience(v)
			if e != nil || !bytes.Equal(got, b) {
				t.Fatal("audience roundtrip")
			}
		}
		if v, e := ParseDistribution(b); e == nil {
			got, e := EncodeDistribution(v)
			if e != nil || !bytes.Equal(got, b) {
				t.Fatal("distribution roundtrip")
			}
		}
		if v, e := ParseCreation(b); e == nil {
			got, e := EncodeCreation(v)
			if e != nil || !bytes.Equal(got, b) {
				t.Fatal("creation roundtrip")
			}
		}
	})
}
