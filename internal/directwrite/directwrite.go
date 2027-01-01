// Package directwrite seals what a CLI without the vault root creates (RFC 0024). It can
// seal a payload, but it holds no key that opens one again.
package directwrite

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

const (
	kemP256        = 0x0010
	writeKeyDomain = "c6s.vault.write-key.v1\x00"
	itemDomain     = "c6s.vault.direct-item.v1\x00"
	fileDomain     = "c6s.vault.direct-file.v1\x00"
	nonceBytes     = 12
)

var ErrInvalid = errors.New("invalid direct write")

// Sender is one CLI in one Personal vault.
type Sender struct {
	OrganizationID, VaultID, DeviceID string
	ChannelKey                        []byte
}

// WriteKey is the vault's public key, opened from the copy that an app sealed for this CLI.
type WriteKey struct{ public hpke.PublicKey }

func header(domain string) []byte { return binary.BigEndian.AppendUint16([]byte(domain), kemP256) }

func appendText(value []byte, texts ...string) []byte {
	for _, text := range texts {
		value = append(binary.BigEndian.AppendUint32(value, uint32(len(text))), text...)
	}
	return value
}

func (s Sender) aead(label string) (cipher.AEAD, error) {
	if len(s.ChannelKey) != 32 || s.OrganizationID == "" || s.VaultID == "" || s.DeviceID == "" {
		return nil, ErrInvalid
	}
	key, err := hkdf.Key(sha256.New, s.ChannelKey, nil, label, 32)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalid
	}
	return cipher.NewGCM(block)
}

func (s Sender) writeKeyAAD() []byte {
	return appendText(header(writeKeyDomain), s.OrganizationID, s.VaultID, s.DeviceID)
}

// OpenWriteKey refuses a key that was not sealed for this CLI under its own channel key.
func (s Sender) OpenWriteKey(envelope []byte) (WriteKey, error) {
	aead, err := s.aead("c6s.vault.write-key-envelope.v1\x00")
	prefix := header(writeKeyDomain)
	if err != nil || !bytes.HasPrefix(envelope, prefix) || len(envelope) != len(prefix)+nonceBytes+65+aead.Overhead() {
		return WriteKey{}, ErrInvalid
	}
	body := envelope[len(prefix):]
	encoded, err := aead.Open(nil, body[:nonceBytes], body[nonceBytes:], s.writeKeyAAD())
	if err != nil {
		return WriteKey{}, ErrInvalid
	}
	point, err := ecdh.P256().NewPublicKey(encoded)
	if err != nil {
		return WriteKey{}, ErrInvalid
	}
	public, err := hpke.NewDHKEMPublicKey(point)
	if err != nil {
		return WriteKey{}, ErrInvalid
	}
	return WriteKey{public}, nil
}

// SealItem seals an item's secret payload for exactly this metadata envelope and revision.
func (s Sender) SealItem(key WriteKey, itemID string, revision uint64, metadataEnvelope, payload []byte, random io.Reader) ([]byte, error) {
	digest := sha256.Sum256(metadataEnvelope)
	return s.seal(key, itemDomain, itemID, revision, digest[:], payload, random)
}

// SealFile seals a new file's details, which hold its content key.
func (s Sender) SealFile(key WriteKey, itemID, attachmentID string, revision uint64, payload []byte, random io.Reader) ([]byte, error) {
	if attachmentID == "" {
		return nil, ErrInvalid
	}
	return s.seal(key, fileDomain, itemID, revision, appendText(nil, attachmentID), payload, random)
}

func (s Sender) info(domain, itemID string, revision uint64, resource []byte) []byte {
	info := appendText(header(domain), s.OrganizationID, s.VaultID, itemID)
	info = append(binary.BigEndian.AppendUint64(info, revision), resource...)
	return appendText(info, s.DeviceID)
}

func (s Sender) seal(key WriteKey, domain, itemID string, revision uint64, resource, payload []byte, random io.Reader) ([]byte, error) {
	aead, err := s.aead("c6s.vault.direct-key.v1\x00")
	if err != nil || key.public == nil || itemID == "" || revision == 0 || len(payload) == 0 {
		return nil, ErrInvalid
	}
	info := s.info(domain, itemID, revision, resource)
	encapsulated, sender, err := hpke.NewSender(key.public, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, ErrInvalid
	}
	ciphertext, err := sender.Seal(nil, payload)
	if err != nil {
		return nil, ErrInvalid
	}
	nonce := make([]byte, nonceBytes)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, ErrInvalid
	}
	envelope := append(appendText(header(domain), s.DeviceID), nonce...)
	return aead.Seal(envelope, nonce, append(encapsulated, ciphertext...), info), nil
}

// WroteFile reports whether this CLI sealed exactly this file's details. It cannot open them.
func (s Sender) WroteFile(itemID, attachmentID string, revision uint64, envelope []byte) bool {
	aead, err := s.aead("c6s.vault.direct-key.v1\x00")
	prefix := appendText(header(fileDomain), s.DeviceID)
	if err != nil || !bytes.HasPrefix(envelope, prefix) || len(envelope) < len(prefix)+nonceBytes {
		return false
	}
	body := envelope[len(prefix):]
	_, err = aead.Open(nil, body[:nonceBytes], body[nonceBytes:], s.info(fileDomain, itemID, revision, appendText(nil, attachmentID)))
	return err == nil
}
