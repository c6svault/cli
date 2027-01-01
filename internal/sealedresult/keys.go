// Package sealedresult implements the CLI side of RFC 0020: a rootless key
// bundle, one-request recipient keys, and results sealed by the approver.
package sealedresult

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

const (
	metadataKeyDomain = "c6s.vault.metadata-key.v1\x00"
	channelKeyDomain  = "c6s.device.channel-key.v1\x00"

	// BundleBytes is metadataKey(32) || channelKey(32).
	BundleBytes = 64
)

var ErrInvalid = errors.New("invalid sealed request result")

// Bundle is everything a rootless CLI holds. It lists item metadata and creates
// requests; it cannot derive the vault root or open an item value.
type Bundle struct {
	MetadataKey []byte
	ChannelKey  []byte
}

func BundleFromRoot(root []byte, organizationID, vaultID, deviceID string) (Bundle, error) {
	if len(root) != 32 || organizationID == "" || vaultID == "" || deviceID == "" {
		return Bundle{}, ErrInvalid
	}
	metadata, err := hkdf.Key(sha256.New, root, nil, metadataKeyDomain, 32)
	if err != nil {
		return Bundle{}, ErrInvalid
	}
	info := appendText([]byte(channelKeyDomain), organizationID, vaultID, deviceID)
	channel, err := hkdf.Key(sha256.New, root, nil, string(info), 32)
	if err != nil {
		return Bundle{}, ErrInvalid
	}
	return Bundle{MetadataKey: metadata, ChannelKey: channel}, nil
}

func ParseBundle(value []byte) (Bundle, error) {
	if len(value) != BundleBytes {
		return Bundle{}, ErrInvalid
	}
	value = append([]byte(nil), value...)
	return Bundle{MetadataKey: value[:32:32], ChannelKey: value[32:]}, nil
}

func (b Bundle) Bytes() []byte {
	return append(append(make([]byte, 0, BundleBytes), b.MetadataKey...), b.ChannelKey...)
}

// RecipientKey is one public key offered to the approver.
type RecipientKey struct {
	KEM    int
	Public []byte
}

// NewRecipientKeys returns the private keys and public keys for one request, in
// ascending KEM order. The private value is a P-256 scalar followed by an X-Wing
// seed, 32 bytes each. The approver picks the strongest suite it supports.
func NewRecipientKeys(random io.Reader) (private []byte, public []RecipientKey, err error) {
	failed := errors.New("generate request recipient key")
	classical, err := ecdh.P256().GenerateKey(random)
	if err != nil {
		return nil, nil, failed
	}
	seed := make([]byte, 32)
	defer clear(seed)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, nil, failed
	}
	hybrid, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, nil, failed
	}
	return append(classical.Bytes(), seed...), []RecipientKey{
		{KEMP256, classical.PublicKey().Bytes()},
		{KEMXWing, hybrid.PublicKey().Bytes()},
	}, nil
}

// recipientKey selects the private key for a result's KEM. A 32-byte value comes
// from a request that offered P-256 alone.
func recipientKey(private []byte, kem uint16) (hpke.PrivateKey, error) {
	switch {
	case kem == KEMP256 && (len(private) == 32 || len(private) == 64):
		scalar, err := ecdh.P256().NewPrivateKey(private[:32])
		if err != nil {
			return nil, ErrInvalid
		}
		return hpke.NewDHKEMPrivateKey(scalar)
	case kem == KEMXWing && len(private) == 64:
		return hpke.MLKEM768X25519().NewPrivateKey(private[32:])
	}
	return nil, ErrInvalid
}

func appendText(target []byte, values ...string) []byte {
	for _, value := range values {
		target = binary.BigEndian.AppendUint32(target, uint32(len(value)))
		target = append(target, value...)
	}
	return target
}
