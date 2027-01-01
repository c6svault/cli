package cryptobox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	domainItemAAD      = "c6s.item.aad.v1\x00"
	domainItemEnvelope = "c6s.item.envelope.v1\x00"
	keySize            = 32
	nonceSize          = 12
	maxIdentifierLen   = 128
)

type Classification uint8

const (
	ClassificationMetadata Classification = 1
	ClassificationSecret   Classification = 2
)

type ItemContext struct {
	OrganizationID string         `json:"organizationId"`
	VaultID        string         `json:"vaultId"`
	ItemID         string         `json:"itemId"`
	Revision       uint64         `json:"revision"`
	Classification Classification `json:"classification"`
}

func (c ItemContext) AssociatedData() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	buffer.WriteString(domainItemAAD)
	writeString(&buffer, c.OrganizationID)
	writeString(&buffer, c.VaultID)
	writeString(&buffer, c.ItemID)
	_ = binary.Write(&buffer, binary.BigEndian, c.Revision)
	buffer.WriteByte(byte(c.Classification))
	return buffer.Bytes(), nil
}

func (c ItemContext) Validate() error {
	var problems []error
	for name, value := range map[string]string{
		"organizationId": c.OrganizationID,
		"vaultId":        c.VaultID,
		"itemId":         c.ItemID,
	} {
		if value == "" || !utf8.ValidString(value) || strings.ContainsRune(value, '\x00') || len([]byte(value)) > maxIdentifierLen {
			problems = append(problems, fmt.Errorf("%s must be 1..%d UTF-8 bytes without NUL", name, maxIdentifierLen))
		}
	}
	if c.Revision == 0 {
		problems = append(problems, errors.New("revision must be positive"))
	}
	if c.Classification != ClassificationMetadata && c.Classification != ClassificationSecret {
		problems = append(problems, errors.New("classification must be metadata or secret"))
	}
	return errors.Join(problems...)
}

func Seal(key []byte, context ItemContext, plaintext []byte) ([]byte, error) {
	return SealWithRandom(key, context, plaintext, rand.Reader)
}

// SealWithRandom lets a higher-level protocol share an audited random source.
func SealWithRandom(key []byte, context ItemContext, plaintext []byte, random io.Reader) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if random == nil {
		return nil, errors.New("random source is required")
	}
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return sealWithNonce(key, context, plaintext, nonce)
}

func Open(key []byte, context ItemContext, envelope []byte) ([]byte, error) {
	gcm, aad, err := prepare(key, context)
	if err != nil {
		return nil, err
	}
	if err := ValidateEnvelopeShape(envelope, context.Classification); err != nil {
		return nil, err
	}
	nonceStart := len(domainItemEnvelope) + 1
	nonce := envelope[nonceStart : nonceStart+nonceSize]
	ciphertext := envelope[nonceStart+nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("authenticate item envelope")
	}
	return plaintext, nil
}

// ValidateEnvelopeShape checks only public RFC 0002 framing; it does not
// authenticate ciphertext or require a vault key. Selected envelopes still
// must pass Open's authenticated decryption under their exact item context.
func ValidateEnvelopeShape(envelope []byte, classification Classification) error {
	prefixLength := len(domainItemEnvelope)
	const gcmTagSize = 16 // cipher.NewGCM and RFC 0002 use the standard tag.
	if len(envelope) < prefixLength+1+nonceSize+gcmTagSize || !bytes.Equal(envelope[:prefixLength], []byte(domainItemEnvelope)) {
		return errors.New("invalid item envelope")
	}
	if (classification != ClassificationMetadata && classification != ClassificationSecret) || Classification(envelope[prefixLength]) != classification {
		return errors.New("item envelope classification mismatch")
	}
	return nil
}

func sealWithNonce(key []byte, context ItemContext, plaintext, nonce []byte) ([]byte, error) {
	if len(nonce) != nonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes", nonceSize)
	}
	gcm, aad, err := prepare(key, context)
	if err != nil {
		return nil, err
	}
	envelope := make([]byte, 0, len(domainItemEnvelope)+1+nonceSize+len(plaintext)+gcm.Overhead())
	envelope = append(envelope, domainItemEnvelope...)
	envelope = append(envelope, byte(context.Classification))
	envelope = append(envelope, nonce...)
	envelope = gcm.Seal(envelope, nonce, plaintext, aad)
	return envelope, nil
}

func prepare(key []byte, context ItemContext) (cipher.AEAD, []byte, error) {
	if len(key) != keySize {
		return nil, nil, fmt.Errorf("key must be %d bytes", keySize)
	}
	aad, err := context.AssociatedData()
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("create AES-GCM: %w", err)
	}
	return gcm, aad, nil
}

func writeString(buffer *bytes.Buffer, value string) {
	_ = binary.Write(buffer, binary.BigEndian, uint16(len([]byte(value))))
	buffer.WriteString(value)
}
