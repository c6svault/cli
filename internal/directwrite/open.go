package directwrite

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// Everything here needs the vault root, so only a CLI that was paired with it can use it.

// IsDirect reports whether a CLI without the root wrote this envelope.
func IsDirect(envelope []byte) bool {
	return bytes.HasPrefix(envelope, []byte(itemDomain)) || bytes.HasPrefix(envelope, []byte(fileDomain))
}

// OpenItem returns the secret payload of an item. The metadata envelope must be the one
// stored beside it.
func OpenItem(root []byte, organizationID, vaultID, itemID string, revision uint64, metadataEnvelope, envelope []byte) ([]byte, error) {
	digest := sha256.Sum256(metadataEnvelope)
	return open(root, organizationID, vaultID, itemDomain, itemID, revision, digest[:], envelope)
}

// OpenFile returns the details payload of a file.
func OpenFile(root []byte, organizationID, vaultID, itemID, attachmentID string, revision uint64, envelope []byte) ([]byte, error) {
	return open(root, organizationID, vaultID, fileDomain, itemID, revision, appendText(nil, attachmentID), envelope)
}

func open(root []byte, organizationID, vaultID, domain, itemID string, revision uint64, resource, envelope []byte) ([]byte, error) {
	prefix := header(domain)
	if len(root) != 32 || !bytes.HasPrefix(envelope, prefix) || len(envelope) < len(prefix)+4 {
		return nil, ErrInvalid
	}
	body := envelope[len(prefix):]
	length := binary.BigEndian.Uint32(body)
	if length == 0 || length > 128 || len(body) < 4+int(length)+nonceBytes {
		return nil, ErrInvalid
	}
	sender := Sender{OrganizationID: organizationID, VaultID: vaultID, DeviceID: string(body[4 : 4+length])}
	body = body[4+length:]
	var err error
	if sender.ChannelKey, err = hkdf.Key(sha256.New, root, nil,
		string(appendText([]byte("c6s.device.channel-key.v1\x00"), organizationID, vaultID, sender.DeviceID)), 32); err != nil {
		return nil, ErrInvalid
	}
	defer clear(sender.ChannelKey)
	aead, err := sender.aead("c6s.vault.direct-key.v1\x00")
	if err != nil {
		return nil, ErrInvalid
	}
	info := sender.info(domain, itemID, revision, resource)
	inner, err := aead.Open(nil, body[:nonceBytes], body[nonceBytes:], info)
	if err != nil || len(inner) < 65 {
		return nil, ErrInvalid
	}
	private, err := privateKey(root, organizationID, vaultID)
	if err != nil {
		return nil, ErrInvalid
	}
	recipient, err := hpke.NewRecipient(inner[:65], private, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, ErrInvalid
	}
	payload, err := recipient.Open(nil, inner[65:])
	if err != nil {
		return nil, ErrInvalid
	}
	return payload, nil
}

func privateKey(root []byte, organizationID, vaultID string) (hpke.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, root, nil, string(appendText([]byte(writeKeyDomain), organizationID, vaultID)), 32)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return hpke.DHKEM(ecdh.P256()).DeriveKeyPair(seed)
}

// SealWriteKey is what a device with the root publishes for one CLI.
func (s Sender) SealWriteKey(root []byte, random io.Reader) ([]byte, error) {
	aead, err := s.aead("c6s.vault.write-key-envelope.v1\x00")
	if err != nil || len(root) != 32 {
		return nil, ErrInvalid
	}
	private, err := privateKey(root, s.OrganizationID, s.VaultID)
	if err != nil {
		return nil, ErrInvalid
	}
	nonce := make([]byte, nonceBytes)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, ErrInvalid
	}
	return aead.Seal(append(header(writeKeyDomain), nonce...), nonce, private.PublicKey().Bytes(), s.writeKeyAAD()), nil
}
