package hybriddevice

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type fixture map[string]any

func load(t *testing.T, name string) fixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name + ".json")
	var value fixture
	if err != nil || json.Unmarshal(raw, &value) != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return value
}
func (f fixture) text(key string) string { value, _ := f[key].(string); return value }
func (f fixture) hex(key string) []byte  { value, _ := hex.DecodeString(f.text(key)); return value }
func (f fixture) number(key string) uint64 {
	value, _ := f[key].(float64)
	return uint64(value)
}

// recipientKeys uses the vectors' separate ML-KEM seed and P-256 scalar.
func recipientKeys(t *testing.T, f fixture) Keys {
	t.Helper()
	pq, err := mlkem.NewDecapsulationKey768(f.hex("targetMLKEM768SeedHex"))
	if err != nil {
		t.Fatal(err)
	}
	scalar, err := ecdh.P256().NewPrivateKey(f.hex("targetP256PrivateKeyHex"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := hpke.NewHybridPrivateKey(pq, scalar)
	if err != nil {
		t.Fatal(err)
	}
	return Keys{encryption: key}
}

func TestSharedVectors(t *testing.T) {
	approval, enrolled, code := load(t, "vector"), load(t, "enrolment"), load(t, "approval-code")
	enrolment := Enrolment{EncryptionPublicKey: enrolled.hex("encryptionPublicKeyHex"), SigningPublicKey: enrolled.hex("mldsa65PublicKeyHex"),
		IssuedAt: enrolled.number("issuedAt"), P256Signature: enrolled.hex("p256SignatureHex"), MLDSASignature: enrolled.hex("mldsa65SignatureHex")}
	organizationID, deviceID, signingKey := enrolled.text("organizationId"), enrolled.text("deviceId"), enrolled.hex("signingPublicKeyHex")
	statement, err := enrolment.Statement(organizationID, deviceID, signingKey)
	if digest := sha256.Sum256(statement); err != nil || hex.EncodeToString(digest[:]) != enrolled.text("statementSHA256") {
		t.Fatalf("statement: %v", err)
	}
	if !enrolment.Valid(organizationID, deviceID, signingKey) || enrolment.Valid(organizationID, "dev_other", signingKey) {
		t.Fatal("the enrolment is not bound to its device")
	}

	// The vector wraps a root, which a CLI never opens. Its transcript and signatures are the same.
	delivery := Delivery{EncapsulatedKey: approval.hex("encapsulatedKeyHex"), WrappedBundle: approval.hex("wrappedVaultKeyHex"),
		ApprovalNonce: approval.hex("approvalNonceHex"), IssuedAt: approval.number("issuedAt"), ExpiresAt: approval.number("expiresAt")}
	recipient := Recipient{approval.text("organizationId"), approval.text("vaultId"), approval.text("targetDeviceId")}
	target, approverKey, approverSigningKey := approval.hex("targetPublicKeyHex"), approval.hex("signerP256PublicKeyHex"), approval.hex("signerMLDSA65PublicKeyHex")
	transcript := delivery.transcript(recipient, approval.text("approverDeviceId"), target, delivery.ApprovalNonce)
	if !bytes.Equal(transcript, approval.hex("transcriptHex")) ||
		!signed(transcript, approvalContext, approverKey, approval.hex("p256SignatureHex"), approverSigningKey, approval.hex("mldsa65SignatureHex")) {
		t.Fatal("the approval transcript differs from the shared vector")
	}
	approver := Approver{DeviceID: approval.text("approverDeviceId"), P256SigningKey: approverKey, Enrolment: Enrolment{SigningPublicKey: approverSigningKey}}
	if !bytes.Equal(delivery.confirmation(code.hex("screenValueHex"), recipient, approver, target), code.hex("confirmation")) {
		t.Fatal("the confirmation differs from the shared vector")
	}
	if _, _, err := delivery.Open(recipientKeys(t, approval), recipient, approver, nil); err == nil {
		t.Fatal("a CLI opened a vault root")
	}
}

func TestOpenBundle(t *testing.T) {
	shared := load(t, "agent-wrap-v2")
	keys, recipient := recipientKeys(t, shared), Recipient{shared.text("organizationId"), shared.text("vaultId"), shared.text("targetDeviceId")}
	if !bytes.Equal(keys.EncryptionPublicKey(), shared.hex("targetPublicKeyHex")) {
		t.Fatal("the public key differs from the shared vector")
	}
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := signing.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	approverKeys, err := NewKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(message []byte, context string) ([]byte, []byte) {
		digest := sha256.Sum256(message)
		r, s, err := ecdsa.Sign(rand.Reader, signing, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		postQuantum, err := approverKeys.signing.Sign(nil, message, &mldsa.Options{Context: context})
		if err != nil {
			t.Fatal(err)
		}
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...), postQuantum
	}
	approver := Approver{DeviceID: "dev_phone", P256SigningKey: p256Key, Enrolment: Enrolment{
		EncryptionPublicKey: approverKeys.EncryptionPublicKey(), SigningPublicKey: approverKeys.SigningPublicKey(), IssuedAt: 1}}
	statement, err := approver.Enrolment.Statement(recipient.OrganizationID, approver.DeviceID, p256Key)
	if err != nil {
		t.Fatal(err)
	}
	approver.Enrolment.P256Signature, approver.Enrolment.MLDSASignature = sign(statement, enrolmentContext)

	value := shared.hex("conversionConfirmationKeyHex")
	delivery := Delivery{EncapsulatedKey: shared.hex("encapsulatedKeyHex"), WrappedBundle: shared.hex("wrappedBundleHex"), IssuedAt: 1, ExpiresAt: 301}
	deliver := func(nonce []byte) Delivery {
		d := delivery
		d.ApprovalNonce = nonce
		d.P256Signature, d.MLDSASignature = sign(d.transcript(recipient, approver.DeviceID, keys.EncryptionPublicKey(), nonce), approvalContext)
		return d
	}
	confirmed := deliver(delivery.confirmation(value, recipient, approver, keys.EncryptionPublicKey()))
	bundle, proven, err := confirmed.Open(keys, recipient, approver, value)
	if err != nil || !proven || len(bundle) != 64 {
		t.Fatalf("open: %v, %v", proven, err)
	}
	if derived, err := ConversionValue(bundle[32:]); err != nil || !bytes.Equal(derived, value) {
		t.Fatal("the conversion value differs from the shared vector")
	}
	// Good signatures of an enrolled device open the bundle, but prove nothing about the old root.
	if _, proven, err := deliver(make([]byte, 32)).Open(keys, recipient, approver, value); err != nil || proven {
		t.Fatalf("a random nonce: %v, %v", proven, err)
	}
	if _, proven, err := confirmed.Open(keys, recipient, approver, nil); err != nil || proven {
		t.Fatalf("no stored value: %v, %v", proven, err)
	}

	unsigned := confirmed
	unsigned.MLDSASignature = nil
	changed := confirmed
	changed.ExpiresAt--
	for name, d := range map[string]Delivery{"no ML-DSA signature": unsigned, "another time": changed} {
		if _, _, err := d.Open(keys, recipient, approver, value); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	other := recipient
	other.VaultID = "vlt_other"
	if _, _, err := confirmed.Open(keys, other, approver, value); err == nil {
		t.Error("accepted for another vault")
	}
}

func TestKeysRoundTrip(t *testing.T) {
	keys, err := NewKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseKeys(keys.Bytes())
	if err != nil || !bytes.Equal(again.EncryptionPublicKey(), keys.EncryptionPublicKey()) || !bytes.Equal(again.SigningPublicKey(), keys.SigningPublicKey()) ||
		len(keys.EncryptionPublicKey()) != EncryptionPublicKeyBytes || len(keys.SigningPublicKey()) != SigningPublicKeyBytes {
		t.Fatal("stored keys changed")
	}
	if _, err := ParseKeys(keys.Bytes()[:63]); err == nil {
		t.Fatal("accepted short keys")
	}
}
