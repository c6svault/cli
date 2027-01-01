package deviceidentity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"
)

type memoryStore struct {
	values map[string][]byte
}

func TestOpenWrappedVaultKeyMatchesAppleContract(t *testing.T) {
	store := newMemoryStore()
	service := NewService(store)
	if _, err := service.Setup(); err != nil {
		t.Fatal(err)
	}
	public, err := service.PublicIdentity()
	if err != nil {
		t.Fatal(err)
	}
	target, err := ecdh.P256().NewPublicKey(public.EncryptionPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := ephemeral.ECDH(target)
	if err != nil {
		t.Fatal(err)
	}
	info := "c6s.vault.device-wrap.v1\x00org_test\x00vlt_test\x00dev_test"
	key, err := hkdf.Key(sha256.New, shared, nil, info, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := bytes.Repeat([]byte{3}, gcm.NonceSize())
	want := bytes.Repeat([]byte{9}, 32)
	wrapped := gcm.Seal(nil, nonce, want, nil)

	got, err := service.OpenWrappedVaultKey(ephemeral.PublicKey().Bytes(), nonce, wrapped, "org_test", "vlt_test", "dev_test")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("root = %x, error = %v", got, err)
	}
	wrapped[0] ^= 1
	if _, err := service.OpenWrappedVaultKey(ephemeral.PublicKey().Bytes(), nonce, wrapped, "org_test", "vlt_test", "dev_test"); err == nil {
		t.Fatal("tampered wrapped key was accepted")
	}
}

func newMemoryStore() *memoryStore { return &memoryStore{values: make(map[string][]byte)} }

func (s *memoryStore) Get(account string) ([]byte, error) {
	value, ok := s.values[account]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func (s *memoryStore) Set(account string, value []byte) error {
	s.values[account] = append([]byte(nil), value...)
	return nil
}

func (s *memoryStore) Delete(account string) error {
	delete(s.values, account)
	return nil
}

func (s *memoryStore) Protection() string { return "memory_test" }

func TestSetupCreatesIndependentStableKeys(t *testing.T) {
	store := newMemoryStore()
	random := bytes.NewReader(bytes.Repeat([]byte{0x5a}, 256))
	service := NewServiceWithRandom(store, random)

	first, err := service.Setup()
	if err != nil {
		t.Fatal(err)
	}
	if !first.Created || first.Identity.EncryptionFingerprint == first.Identity.SigningFingerprint {
		t.Fatalf("unexpected first setup: %#v", first)
	}
	second, err := service.Setup()
	if err != nil {
		t.Fatal(err)
	}
	if second.Created || second.Identity != first.Identity {
		t.Fatalf("setup was not idempotent: first=%#v second=%#v", first, second)
	}
	public, err := service.PublicIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if len(public.EncryptionPublicKey) != 65 || len(public.SigningPublicKey) != 65 ||
		public.EncryptionPublicKey[0] != 4 || public.SigningPublicKey[0] != 4 {
		t.Fatalf("unexpected public identity lengths: encryption=%d signing=%d", len(public.EncryptionPublicKey), len(public.SigningPublicKey))
	}
}

func TestSignReturnsServerCompatibleFixedWidthSignature(t *testing.T) {
	store := newMemoryStore()
	service := NewService(store)
	if _, err := service.Setup(); err != nil {
		t.Fatal(err)
	}
	transcript := []byte("c6s.test.transcript")
	signature, err := service.Sign(transcript)
	if err != nil || len(signature) != 64 {
		t.Fatalf("signature length = %d, error = %v", len(signature), err)
	}
	public, err := service.PublicIdentity()
	if err != nil {
		t.Fatal(err)
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), public.SigningPublicKey)
	digest := sha256.Sum256(transcript)
	if x == nil || !ecdsa.Verify(
		&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:],
		new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]),
	) {
		t.Fatal("fixed-width signature did not verify")
	}
}

func TestStatusDoesNotTreatPartialIdentityAsUnconfigured(t *testing.T) {
	store := newMemoryStore()
	store.values[encryptionAccount] = make([]byte, 32)
	service := NewService(store)

	_, err := service.Status()
	if err == nil || err == ErrNotFound {
		t.Fatalf("partial identity error = %v", err)
	}
}
