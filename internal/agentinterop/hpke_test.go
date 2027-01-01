// Primitive-only interoperability with public RFC 9180 vectors. No product wire or runtime.
package agentinterop

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"testing"
)

//go:embed testdata/rfc9180-p256-base-aes256-seq01.json
var fixtureJSON []byte

type fixture struct {
	Mode                  int    `json:"mode"`
	KEM                   int    `json:"kem_id"`
	KDF                   int    `json:"kdf_id"`
	AEAD                  int    `json:"aead_id"`
	Info                  string `json:"info"`
	SecretRecipient       string `json:"skRm"`
	PublicRecipient       string `json:"pkRm"`
	OtherPublicTestScalar string `json:"skEm"`
	Enc                   string `json:"enc"`
	Encryptions           []struct {
		AAD        string `json:"aad"`
		Plaintext  string `json:"pt"`
		Ciphertext string `json:"ct"`
	} `json:"encryptions"`
}

func decode(t *testing.T, text string) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal("invalid public fixture hex")
	}
	return b
}

func readFixture(t *testing.T) fixture {
	t.Helper()
	want := decode(t, "748783bcc2b7a5fe84b244107bc2cb88d58d8ad89b14e84acf5b705e02aacd1d")
	got := sha256.Sum256(fixtureJSON)
	if !bytes.Equal(got[:], want) {
		t.Fatal("public fixture bytes changed")
	}
	var f fixture
	if err := json.Unmarshal(fixtureJSON, &f); err != nil {
		t.Fatal("invalid public fixture shape")
	}
	if f.Mode != 0 || f.KEM != 16 || f.KDF != 1 || f.AEAD != 2 || len(f.Encryptions) != 2 {
		t.Fatal("unexpected public fixture suite or sequence")
	}
	if hpke.DHKEM(ecdh.P256()).ID() != uint16(f.KEM) || hpke.HKDFSHA256().ID() != uint16(f.KDF) || hpke.AES256GCM().ID() != uint16(f.AEAD) {
		t.Fatal("unexpected library suite identifiers")
	}
	return f
}

func privateKey(t *testing.T, raw string) hpke.PrivateKey {
	t.Helper()
	k, err := hpke.DHKEM(ecdh.P256()).NewPrivateKey(decode(t, raw))
	if err != nil {
		t.Fatal("public fixture scalar rejected")
	}
	return k
}

func newRecipient(t *testing.T, key hpke.PrivateKey, enc, info []byte) *hpke.Recipient {
	t.Helper()
	r, err := hpke.NewRecipient(enc, key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal("public fixture recipient setup failed")
	}
	return r
}

func TestRFC9180FixedRecipientKnownAnswer(t *testing.T) {
	f := readFixture(t)
	k := privateKey(t, f.SecretRecipient)
	enc := decode(t, f.Enc)
	if !bytes.Equal(k.PublicKey().Bytes(), decode(t, f.PublicRecipient)) || len(enc) != 65 || enc[0] != 4 {
		t.Fatal("public fixture P256 enc or recipient key format differs")
	}
	// Independent expected ciphertext, not produced by our sender. Open sequentially
	// at sequence 0 and 1 using the single published encapsulated key.
	r := newRecipient(t, k, enc, decode(t, f.Info))
	for _, e := range f.Encryptions {
		got, err := r.Open(decode(t, e.AAD), decode(t, e.Ciphertext))
		if err != nil || !bytes.Equal(got, decode(t, e.Plaintext)) {
			t.Fatal("public fixed ciphertext known-answer mismatch")
		}
	}
}

func TestRFC9180FixedRecipientContextAndTamperDenials(t *testing.T) {
	f := readFixture(t)
	e := f.Encryptions[0]
	k := privateKey(t, f.SecretRecipient)
	other := privateKey(t, f.OtherPublicTestScalar)
	enc, info, aad, ct := decode(t, f.Enc), decode(t, f.Info), decode(t, e.AAD), decode(t, e.Ciphertext)
	flip := func(b []byte) []byte { c := bytes.Clone(b); c[len(c)-1] ^= 1; return c }
	for _, tc := range []struct {
		name          string
		key           hpke.PrivateKey
		info, aad, ct []byte
	}{
		{"wrong-info", k, flip(info), aad, ct},
		{"wrong-aad", k, info, flip(aad), ct},
		{"wrong-recipient", other, info, aad, ct},
		{"ciphertext-bit", k, info, aad, flip(ct)},
		{"ciphertext-truncated", k, info, aad, ct[:len(ct)-1]},
		{"sequence-one-before-zero", k, info, decode(t, f.Encryptions[1].AAD), decode(t, f.Encryptions[1].Ciphertext)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRecipient(t, tc.key, enc, tc.info)
			got, err := r.Open(tc.aad, tc.ct)
			if err == nil || len(got) != 0 {
				t.Fatal("invalid public fixture unexpectedly yielded plaintext")
			}
		})
	}
	// Reject malformed P256 encapsulated points at setup, before open.
	for _, candidate := range [][]byte{nil, enc[:len(enc)-1], make([]byte, 65)} {
		if r, err := hpke.NewRecipient(candidate, k, hpke.HKDFSHA256(), hpke.AES256GCM(), info); err == nil || r != nil {
			t.Fatal("invalid public fixture encapsulated point admitted")
		}
	}
}

func TestRFC9180LibraryGeneratedSenderRoundTrip(t *testing.T) {
	f := readFixture(t)
	k := privateKey(t, f.SecretRecipient)
	pk, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(decode(t, f.PublicRecipient))
	if err != nil {
		t.Fatal("public fixture key rejected")
	}
	info := decode(t, f.Info)
	// Separate randomized library-generated ephemeral sender check. This is
	// deliberately not claimed as a sender known-answer vector.
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal("library sender setup failed")
	}
	r := newRecipient(t, k, enc, info)
	e := f.Encryptions[0]
	aad, pt := decode(t, e.AAD), decode(t, e.Plaintext)
	ct, err := s.Seal(aad, pt)
	if err != nil {
		t.Fatal("library sender seal failed")
	}
	got, err := r.Open(aad, ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatal("library generated roundtrip mismatch")
	}
}
