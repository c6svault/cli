package cryptobox

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
)

//go:embed testdata/item-envelope-v1.json
var itemEnvelopeFixtureJSON []byte

type itemEnvelopeFixture struct {
	KeyHex              string      `json:"keyHex"`
	Context             ItemContext `json:"context"`
	PlaintextBase64URL  string      `json:"plaintextBase64URL"`
	NonceHex            string      `json:"nonceHex"`
	ExpectedAADHex      string      `json:"expectedAADHex"`
	ExpectedEnvelopeHex string      `json:"expectedEnvelopeHex"`
}

func TestItemEnvelopeMatchesFixture(t *testing.T) {
	var fixture itemEnvelopeFixture
	if err := json.Unmarshal(itemEnvelopeFixtureJSON, &fixture); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(fixture.KeyHex)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := hex.DecodeString(fixture.NonceHex)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := base64.RawURLEncoding.DecodeString(fixture.PlaintextBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := fixture.Context.AssociatedData()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(aad) != fixture.ExpectedAADHex {
		t.Fatal("associated data does not match fixture")
	}
	envelope, err := sealWithNonce(key, fixture.Context, plaintext, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(envelope) != fixture.ExpectedEnvelopeHex {
		t.Fatal("envelope does not match fixture")
	}
	opened, err := Open(key, fixture.Context, envelope)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("opened fixture plaintext differs")
	}
}
