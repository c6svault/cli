package sealedresult

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/actionintent"
)

// The X-Wing file reuses the identifiers, times and channel key of the P-256 file.
func TestSharedXWingFixture(t *testing.T) {
	var f fixture
	var x struct{ RecipientSeedHex, RecipientPublicKeyHex, IntentEnvelopeHex, IntentDigestHex, SealedResultHex string }
	for name, target := range map[string]any{"sealed-request-result-v1.json": &f, "sealed-request-result-xwing-v1.json": &x} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, target); err != nil {
			t.Fatal(err)
		}
	}
	intent, err := actionintent.OpenForChannel(decode(t, f.ChannelKeyHex), actionintent.Binding{OrganizationID: f.OrganizationID, RequestID: f.RequestID,
		SourceDeviceID: f.SourceDeviceID, IssuedAt: time.Unix(f.RequestIssuedAt, 0), ExpiresAt: time.Unix(f.RequestExpiresAt, 0), ExecutionTTLSeconds: f.ExecutionTTLSeconds}, decode(t, x.IntentEnvelopeHex))
	if err != nil || len(intent.Delivery.Recipients) != 2 || intent.Delivery.Recipients[1].KEM != KEMXWing {
		t.Fatal("fixture intent was refused", err)
	}
	private := append(decode(t, f.RecipientPrivateKeyHex), decode(t, x.RecipientSeedHex)...)
	key, err := recipientKey(private, KEMXWing)
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), decode(t, x.RecipientPublicKeyHex)) {
		t.Fatal("recipient key differs from the fixture", err)
	}
	binding := Binding{f.OrganizationID, f.RequestID, f.SourceDeviceID, f.ApproverDeviceID, decode(t, x.IntentDigestHex)}
	sealed := decode(t, x.SealedResultHex)
	result, err := Open(private, binding, sealed)
	if err != nil || result.Values["TOKEN"] != "synthetic approved value" {
		t.Fatalf("fixture result = %#v, %v", result, err)
	}
	if _, err := Open(private[:32], binding, sealed); err == nil {
		t.Fatal("a KEM this request did not offer was accepted")
	}
	// The ML-KEM and X25519 halves of enc, and the claimed suite, are all bound.
	for _, index := range []int{1, 10, 10 + 1088, len(sealed) - 1} {
		changed := bytes.Clone(sealed)
		changed[index] ^= 1
		if _, err := Open(private, binding, changed); err == nil {
			t.Errorf("a result with byte %d changed was accepted", index)
		}
	}
}

func TestNewRecipientKeysOfferBothSuites(t *testing.T) {
	private, public, err := NewRecipientKeys(rand.Reader)
	if err != nil || len(private) != 64 || len(public) != 2 || public[0].KEM != KEMP256 || public[1].KEM != KEMXWing {
		t.Fatal(public, err)
	}
	for _, offered := range public {
		key, err := recipientKey(private, uint16(offered.KEM))
		if err != nil || !bytes.Equal(key.PublicKey().Bytes(), offered.Public) || int(key.KEM().ID()) != offered.KEM {
			t.Fatal("private and public keys differ", offered.KEM, err)
		}
	}
	if hpke.MLKEM768X25519().ID() != KEMXWing {
		t.Fatal("provider KEM differs")
	}
}
