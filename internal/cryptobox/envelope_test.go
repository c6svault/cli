package cryptobox

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func fixtureValues(t *testing.T) ([]byte, ItemContext, []byte, []byte) {
	t.Helper()
	key, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	context := ItemContext{
		OrganizationID: "org_01K4C6S000000000000000001",
		VaultID:        "vlt_01K4C6S000000000000000001",
		ItemID:         "itm_01K4C6S000000000000000001",
		Revision:       7,
		Classification: ClassificationMetadata,
	}
	plaintext := []byte(`{"key":"github-prod","name":"GitHub Production"}`)
	nonce, err := hex.DecodeString("000102030405060708090a0b")
	if err != nil {
		t.Fatal(err)
	}
	return key, context, plaintext, nonce
}

func TestItemEnvelopeRoundTrip(t *testing.T) {
	key, context, plaintext, _ := fixtureValues(t)
	envelope, err := Seal(key, context, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(key, context, envelope)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("opened = %q", opened)
	}
}

func TestItemEnvelopeBindsContext(t *testing.T) {
	key, context, plaintext, _ := fixtureValues(t)
	envelope, err := Seal(key, context, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	context.ItemID += "x"
	if _, err := Open(key, context, envelope); err == nil {
		t.Fatal("expected context substitution to fail")
	}
}

func TestItemEnvelopeRejectsWrongKey(t *testing.T) {
	key, context, plaintext, _ := fixtureValues(t)
	envelope, err := Seal(key, context, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey := bytes.Repeat([]byte{0xff}, len(key))
	if _, err := Open(wrongKey, context, envelope); err == nil {
		t.Fatal("expected wrong key to fail authentication")
	}
}

func TestItemEnvelopeRejectsClassificationMismatch(t *testing.T) {
	key, context, plaintext, _ := fixtureValues(t)
	envelope, err := Seal(key, context, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	context.Classification = ClassificationSecret
	if _, err := Open(key, context, envelope); err == nil {
		t.Fatal("expected classification mismatch to fail")
	}
}

func TestPublicItemEnvelopeShapeDoesNotAuthenticateCiphertext(t *testing.T) {
	// Public wire framing only: the placeholder is not an authenticated payload.
	shape := append([]byte(domainItemEnvelope), byte(ClassificationMetadata))
	shape = append(shape, bytes.Repeat([]byte{7}, nonceSize+16)...)
	if ValidateEnvelopeShape(shape, ClassificationMetadata) != nil {
		t.Fatal("minimum public shape rejected")
	}
	if ValidateEnvelopeShape(shape, ClassificationSecret) == nil || ValidateEnvelopeShape(shape, Classification(0)) == nil || ValidateEnvelopeShape(shape[:len(shape)-1], ClassificationMetadata) == nil {
		t.Fatal("invalid shape admitted")
	}
	wrong := bytes.Clone(shape)
	wrong[0] ^= 1
	if ValidateEnvelopeShape(wrong, ClassificationMetadata) == nil {
		t.Fatal("wrong envelope domain admitted")
	}
}
