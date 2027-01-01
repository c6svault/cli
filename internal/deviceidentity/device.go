package deviceidentity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	encryptionAccount = "device-encryption-v1"
	signingAccount    = "device-signing-v1"
)

var ErrNotFound = errors.New("device identity not found")

type Store interface {
	Get(account string) ([]byte, error)
	Set(account string, value []byte) error
	Delete(account string) error
	Protection() string
}

type identityLocker interface{ LockIdentity() (func(), error) }

type Identity struct {
	EncryptionFingerprint string `json:"encryptionFingerprint"`
	SigningFingerprint    string `json:"signingFingerprint"`
	ShortIdentifier       string `json:"shortIdentifier"`
	Protection            string `json:"protection"`
}

type PublicIdentity struct {
	EncryptionPublicKey []byte
	SigningPublicKey    []byte
}

type SetupResult struct {
	Configured bool     `json:"configured"`
	Created    bool     `json:"created"`
	Identity   Identity `json:"identity"`
}

type StatusResult struct {
	Configured bool      `json:"configured"`
	Identity   *Identity `json:"identity"`
}

type Service struct {
	store  Store
	random io.Reader
}

func NewService(store Store) *Service {
	return &Service{store: store, random: rand.Reader}
}

func NewServiceWithRandom(store Store, random io.Reader) *Service {
	return &Service{store: store, random: random}
}

func (s *Service) Status() (StatusResult, error) {
	identity, err := s.load()
	if err == ErrNotFound {
		return StatusResult{Configured: false}, nil
	}
	if err != nil {
		return StatusResult{}, err
	}
	return StatusResult{Configured: true, Identity: &identity}, nil
}

func (s *Service) Setup() (SetupResult, error) {
	if store, ok := s.store.(identityLocker); ok {
		unlock, err := store.LockIdentity()
		if err != nil {
			return SetupResult{}, err
		}
		defer unlock()
	}
	existing, err := s.load()
	if err == nil {
		return SetupResult{Configured: true, Created: false, Identity: existing}, nil
	}
	if err != ErrNotFound {
		return SetupResult{}, err
	}

	encryptionKey, err := ecdh.P256().GenerateKey(s.random)
	if err != nil {
		return SetupResult{}, fmt.Errorf("generate encryption key: %w", err)
	}
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), s.random)
	if err != nil {
		return SetupResult{}, fmt.Errorf("generate signing key: %w", err)
	}
	signingData, err := x509.MarshalPKCS8PrivateKey(signingKey)
	if err != nil {
		return SetupResult{}, fmt.Errorf("encode signing key: %w", err)
	}
	defer clear(signingData)
	encryptionData := encryptionKey.Bytes()
	defer clear(encryptionData)

	if err := s.store.Set(encryptionAccount, encryptionData); err != nil {
		return SetupResult{}, fmt.Errorf("store encryption key: %w", err)
	}
	if err := s.store.Set(signingAccount, signingData); err != nil {
		_ = s.store.Delete(encryptionAccount)
		return SetupResult{}, fmt.Errorf("store signing key: %w", err)
	}

	identity := identityFromPublicKeys(
		encryptionKey.PublicKey().Bytes(),
		elliptic.Marshal(signingKey.Curve, signingKey.PublicKey.X, signingKey.PublicKey.Y),
		s.store.Protection(),
	)
	return SetupResult{Configured: true, Created: true, Identity: identity}, nil
}

// PublicIdentity returns only the public device keys needed for remote
// enrollment. Private encodings are loaded only inside this service and are
// never returned to callers; this byte-store policy does not claim hardware keys.
func (s *Service) PublicIdentity() (PublicIdentity, error) {
	encryptionKey, signingKey, err := s.loadKeys()
	if err != nil {
		return PublicIdentity{}, err
	}
	return PublicIdentity{
		EncryptionPublicKey: encryptionKey.PublicKey().Bytes(),
		SigningPublicKey:    elliptic.Marshal(signingKey.Curve, signingKey.PublicKey.X, signingKey.PublicKey.Y),
	}, nil
}

// Sign authenticates one accepted canonical transcript with the enrolled device
// key and returns the fixed-width P-256 signature used by the server contract.
func (s *Service) Sign(transcript []byte) ([]byte, error) {
	if len(transcript) == 0 {
		return nil, errors.New("invalid signing transcript")
	}
	_, signingKey, err := s.loadKeys()
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(transcript)
	r, signatureS, err := ecdsa.Sign(s.random, signingKey, digest[:])
	if err != nil {
		return nil, errors.New("sign device transcript")
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	signatureS.FillBytes(signature[32:])
	return signature, nil
}

// OpenWrappedVaultKey authenticates and decrypts the key material wrapped for
// this device by a trusted device: the 64-byte rootless bundle of RFC 0020, or the
// 32-byte root that CLIs approved before it hold. The wrapped length selects the
// algorithm. The device private key remains in Store.
func (s *Service) OpenWrappedVaultKey(ephemeralPublicKey, nonce, wrapped []byte, organizationID, vaultID, deviceID string) ([]byte, error) {
	if len(ephemeralPublicKey) != 65 || len(nonce) != 12 || (len(wrapped) != 48 && len(wrapped) != 80) ||
		organizationID == "" || vaultID == "" || deviceID == "" {
		return nil, errors.New("invalid wrapped vault key")
	}
	encryptionKey, _, err := s.loadKeys()
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.P256().NewPublicKey(ephemeralPublicKey)
	if err != nil {
		return nil, errors.New("invalid wrapped vault key")
	}
	shared, err := encryptionKey.ECDH(peer)
	if err != nil {
		return nil, errors.New("open wrapped vault key")
	}
	defer clear(shared)
	domain := "c6s.vault.device-wrap.v1\x00"
	if len(wrapped) == 80 {
		domain = "c6s.vault.agent-wrap.v1\x00"
	}
	info := domain + organizationID + "\x00" + vaultID + "\x00" + deviceID
	key, err := hkdf.Key(sha256.New, shared, nil, info, 32)
	if err != nil {
		return nil, errors.New("open wrapped vault key")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("open wrapped vault key")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("open wrapped vault key")
	}
	opened, err := gcm.Open(nil, nonce, wrapped, nil)
	if err != nil {
		return nil, errors.New("authenticate wrapped vault key")
	}
	return opened, nil
}

func (s *Service) load() (Identity, error) {
	encryptionKey, signingKey, err := s.loadKeys()
	if err != nil {
		return Identity{}, err
	}
	return identityFromPublicKeys(
		encryptionKey.PublicKey().Bytes(),
		elliptic.Marshal(signingKey.Curve, signingKey.PublicKey.X, signingKey.PublicKey.Y),
		s.store.Protection(),
	), nil
}

func (s *Service) loadKeys() (*ecdh.PrivateKey, *ecdsa.PrivateKey, error) {
	encryptionData, encryptionErr := s.store.Get(encryptionAccount)
	signingData, signingErr := s.store.Get(signingAccount)
	defer clear(encryptionData)
	defer clear(signingData)
	if errors.Is(encryptionErr, ErrNotFound) && errors.Is(signingErr, ErrNotFound) {
		return nil, nil, ErrNotFound
	}
	if encryptionErr != nil {
		return nil, nil, fmt.Errorf("load encryption key: %w", encryptionErr)
	}
	if signingErr != nil {
		return nil, nil, fmt.Errorf("load signing key: %w", signingErr)
	}

	encryptionKey, err := ecdh.P256().NewPrivateKey(encryptionData)
	if err != nil {
		return nil, nil, errors.New("decode encryption key")
	}
	parsedSigningKey, err := x509.ParsePKCS8PrivateKey(signingData)
	if err != nil {
		return nil, nil, errors.New("decode signing key")
	}
	signingKey, ok := parsedSigningKey.(*ecdsa.PrivateKey)
	if !ok || signingKey.Curve != elliptic.P256() {
		return nil, nil, errors.New("decode signing key")
	}
	return encryptionKey, signingKey, nil
}

func identityFromPublicKeys(encryption, signing []byte, protection string) Identity {
	encryptionFingerprint := fingerprint("c6s.device.encryption.v1\x00", encryption)
	signingFingerprint := fingerprint("c6s.device.signing.v1\x00", signing)
	return Identity{
		EncryptionFingerprint: encryptionFingerprint,
		SigningFingerprint:    signingFingerprint,
		ShortIdentifier:       "cli_" + strings.ReplaceAll(signingFingerprint, ":", "")[:12],
		Protection:            protection,
	}
}

func fingerprint(domain string, publicKey []byte) string {
	digest := sha256.Sum256(append(append([]byte(nil), domain...), publicKey...))
	hexValue := hex.EncodeToString(digest[:])
	groups := make([]string, 0, 8)
	for offset := 0; offset < len(hexValue); offset += 8 {
		groups = append(groups, hexValue[offset:offset+8])
	}
	return strings.Join(groups, ":")
}
