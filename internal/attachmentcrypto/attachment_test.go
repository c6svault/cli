package attachmentcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestOpenVerifiesPolicyBindingAndPlaintext(t *testing.T) {
	root := []byte("0123456789abcdef0123456789abcdef")
	context := Context{OrganizationID: "org_test", VaultID: "vlt_test", ItemID: "itm_test",
		AttachmentID: "att_01ARZ3NDEKTSV4RRFFQ69G5FAV", Revision: 2}
	metadataEnvelope, ciphertext, digest := sealFixture(t, root, context, 2, "approved_injection", []byte("private fixture"))

	metadata, plaintext, err := Open(root, metadataEnvelope, ciphertext, digest, context)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.AgentPolicy != "approved_injection" || string(plaintext) != "private fixture" {
		t.Fatalf("opened attachment = %#v %q", metadata, plaintext)
	}

	mutated := append([]byte(nil), ciphertext...)
	mutated[len(mutated)-1] ^= 1
	if _, _, err := Open(root, metadataEnvelope, mutated, digest, context); err == nil {
		t.Fatal("ciphertext mutation was accepted")
	}
	wrong := context
	wrong.ItemID = "itm_other"
	if _, _, err := Open(root, metadataEnvelope, ciphertext, digest, wrong); err == nil {
		t.Fatal("item substitution was accepted")
	}
}

func TestMetadataV1DefaultsToNeverAgent(t *testing.T) {
	root := []byte("0123456789abcdef0123456789abcdef")
	context := Context{OrganizationID: "org_test", VaultID: "vlt_test", ItemID: "itm_test",
		AttachmentID: "att_01ARZ3NDEKTSV4RRFFQ69G5FAV", Revision: 1}
	metadataEnvelope, _, _ := sealFixture(t, root, context, 1, "", []byte("legacy"))
	metadata, err := MetadataOnly(root, metadataEnvelope, context)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.AgentPolicy != "never_agent" {
		t.Fatalf("legacy policy = %q", metadata.AgentPolicy)
	}
}

func sealFixture(t *testing.T, root []byte, context Context, schema int, policy string, plaintext []byte) ([]byte, []byte, string) {
	t.Helper()
	contentKey := []byte("abcdef0123456789abcdef0123456789")
	aad := associatedData(context)
	content := sealTestGCM(t, contentKey, []byte("0123456789ab"), plaintext, aad)
	plainDigest := sha256.Sum256(plaintext)
	payload := metadataPayload{SchemaVersion: schema, Filename: "fixture.p8", MediaType: "application/pkcs8",
		PlaintextLength: len(plaintext), PlaintextSHA256: hex.EncodeToString(plainDigest[:]),
		ContentKey: base64.StdEncoding.EncodeToString(contentKey), AgentPolicy: policy}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	metadataKey, err := hkdf.Key(sha256.New, root, nil, metadataKeyDomain, 32)
	if err != nil {
		t.Fatal(err)
	}
	metadata := append([]byte(metadataDomain), sealTestGCM(t, metadataKey, []byte("abcdefghijkl"), encoded, aad)...)
	ciphertextDigest := sha256.Sum256(content)
	return metadata, content, hex.EncodeToString(ciphertextDigest[:])
}

func sealTestGCM(t *testing.T, key, nonce, plaintext, aad []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return gcm.Seal(append([]byte(nil), nonce...), nonce, plaintext, aad)
}
