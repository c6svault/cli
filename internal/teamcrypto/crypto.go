// Package teamcrypto implements the non-activating Team vault cryptographic
// fixture contract. Product capability must remain disabled until the complete
// Team access, rotation, recovery, and cross-client gates pass.
package teamcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"regexp"
)

const (
	itemWrapDomain  = "c6s.team-vault.item-key-wrap.v1\x00"
	metadataKeyInfo = "c6s.team-vault.item.metadata-key.v1\x00"
	secretKeyInfo   = "c6s.team-vault.item.secret-key.v1\x00"
)

var (
	ErrInvalid = errors.New("invalid Team vault cryptographic input")
	orgPattern = regexp.MustCompile(`^org_[0-9A-HJKMNP-TV-Z]{26}$`)
	vltPattern = regexp.MustCompile(`^vlt_[0-9A-HJKMNP-TV-Z]{26}$`)
	itmPattern = regexp.MustCompile(`^itm_[0-9A-HJKMNP-TV-Z]{26}$`)
)

type ItemKeyBinding struct {
	OrganizationID string
	VaultID        string
	ItemID         string
	Epoch          uint64
	KeyRevision    uint64
}

func (binding ItemKeyBinding) AssociatedData() ([]byte, error) {
	if !orgPattern.MatchString(binding.OrganizationID) || !vltPattern.MatchString(binding.VaultID) ||
		!itmPattern.MatchString(binding.ItemID) || binding.Epoch == 0 || binding.KeyRevision == 0 {
		return nil, ErrInvalid
	}
	var result bytes.Buffer
	result.WriteString(itemWrapDomain)
	writeString(&result, binding.OrganizationID)
	writeString(&result, binding.VaultID)
	writeString(&result, binding.ItemID)
	_ = binary.Write(&result, binary.BigEndian, binding.Epoch)
	_ = binary.Write(&result, binary.BigEndian, binding.KeyRevision)
	return result.Bytes(), nil
}

func WrapItemKey(epochKey, itemKey, nonce []byte, binding ItemKeyBinding) ([]byte, error) {
	aead, aad, err := prepare(epochKey, nonce, binding)
	if err != nil || len(itemKey) != 32 {
		return nil, ErrInvalid
	}
	return aead.Seal(nil, nonce, itemKey, aad), nil
}

func OpenItemKey(epochKey, wrapped, nonce []byte, binding ItemKeyBinding) ([]byte, error) {
	aead, aad, err := prepare(epochKey, nonce, binding)
	if err != nil || len(wrapped) != 48 {
		return nil, ErrInvalid
	}
	opened, err := aead.Open(nil, nonce, wrapped, aad)
	if err != nil || len(opened) != 32 {
		return nil, ErrInvalid
	}
	return opened, nil
}

func DeriveItemKeys(itemKey []byte) (metadataKey, secretKey []byte, err error) {
	if len(itemKey) != 32 {
		return nil, nil, ErrInvalid
	}
	metadataKey, err = hkdf.Key(sha256.New, itemKey, nil, metadataKeyInfo, 32)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	secretKey, err = hkdf.Key(sha256.New, itemKey, nil, secretKeyInfo, 32)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	return metadataKey, secretKey, nil
}

func prepare(epochKey, nonce []byte, binding ItemKeyBinding) (cipher.AEAD, []byte, error) {
	if len(epochKey) != 32 || len(nonce) != 12 {
		return nil, nil, ErrInvalid
	}
	aad, err := binding.AssociatedData()
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(epochKey)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	return aead, aad, nil
}

func writeString(buffer *bytes.Buffer, value string) {
	_ = binary.Write(buffer, binary.BigEndian, uint16(len(value)))
	buffer.WriteString(value)
}
