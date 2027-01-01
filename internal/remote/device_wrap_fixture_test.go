package remote

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"
	"time"
)

func TestPersonalDeviceWrapMatchesCanonicalCrossLanguageFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/device-key-wrap-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		OrganizationID                                                                              string `json:"organizationId"`
		VaultID                                                                                     string `json:"vaultId"`
		ApproverDeviceID                                                                            string `json:"approverDeviceId"`
		TargetDeviceID                                                                              string `json:"targetDeviceId"`
		TargetPrivateKeyHex, EphemeralPublicKeyHex, SignerPublicKeyHex                              string
		SharedSecretHex, WrappingKeyHex, RootKeyHex, NonceHex, WrappedVaultKeyHex, ApprovalNonceHex string
		TranscriptHex, TranscriptSHA256, SignatureHex                                               string
		IssuedAt, ExpiresAt                                                                         int64
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		t.Helper()
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal("invalid public fixture encoding")
		}
		return decoded
	}
	target, err := ecdh.P256().NewPrivateKey(decode(vector.TargetPrivateKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	ephemeral, err := ecdh.P256().NewPublicKey(decode(vector.EphemeralPublicKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := target.ECDH(ephemeral)
	if err != nil || !bytes.Equal(shared, decode(vector.SharedSecretHex)) {
		t.Fatal("ECDH fixture mismatch")
	}
	key, err := hkdf.Key(sha256.New, shared, nil, "c6s.vault.device-wrap.v1\x00"+vector.OrganizationID+"\x00"+vector.VaultID+"\x00"+vector.TargetDeviceID, 32)
	if err != nil || !bytes.Equal(key, decode(vector.WrappingKeyHex)) {
		t.Fatal("HKDF fixture mismatch")
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	root, err := gcm.Open(nil, decode(vector.NonceHex), decode(vector.WrappedVaultKeyHex), nil)
	if err != nil || !bytes.Equal(root, decode(vector.RootKeyHex)) {
		t.Fatal("wrapped root fixture mismatch")
	}
	transcript := deviceApprovalTranscript(vector.OrganizationID, vector.VaultID, vector.ApproverDeviceID, vector.TargetDeviceID,
		decode(vector.EphemeralPublicKeyHex), decode(vector.NonceHex), decode(vector.WrappedVaultKeyHex), decode(vector.ApprovalNonceHex), time.Unix(vector.IssuedAt, 0), time.Unix(vector.ExpiresAt, 0))
	digest := sha256.Sum256(transcript)
	if !bytes.Equal(transcript, decode(vector.TranscriptHex)) || !bytes.Equal(digest[:], decode(vector.TranscriptSHA256)) {
		t.Fatal("approval transcript fixture mismatch")
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), decode(vector.SignerPublicKeyHex))
	signature := decode(vector.SignatureHex)
	if x == nil || len(signature) != 64 || !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("approval signature fixture mismatch")
	}
}
