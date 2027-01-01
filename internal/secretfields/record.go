// Package secretfields implements the CLI side of RFC 0025, and of RFC 0032 for the vaults
// of organizations: a CLI without the vault root seals item values to the vault's X-Wing
// key and cannot open them again.
package secretfields

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	// KEMXWing is the only KEM of this format.
	KEMXWing uint16 = 0x647a

	fieldDomain        = "c6s.vault.field.v1\x00"
	fileDomain         = "c6s.vault.file.v1\x00"
	valuesDomain       = "c6s.item.values.v1\x00"
	publishedDomain    = "c6s.vault.write-key.v1\x00"
	publishedKeyDomain = "c6s.vault.write-key-envelope.v1\x00"
	writerKeyDomain    = "c6s.vault.field-writer.v1\x00"

	organizationKeyDomain         = "c6s.vault.organization-key.v1\x00"
	organizationKeyEnvelopeDomain = "c6s.vault.organization-key-envelope.v1\x00"

	publicKeyBytes = 1216
	encapsulated   = 1120
	nonceBytes     = 12
	tagBytes       = 16
	paddingStep    = 128
	maxFields      = 128
	maxText        = 65_536
	// MaxValuesBytes is the server's limit for all values of one item.
	MaxValuesBytes = 512 << 10
)

var ErrInvalid = errors.New("invalid secret field")

// Writer seals values as one device. It holds no key that opens them.
type Writer struct {
	organizationID, vaultID, deviceID string
	key                               []byte
	vault                             hpke.PublicKey
}

// NewWriter opens the vault's public key, which a device with the root sealed for this
// device alone, so the server cannot replace it.
func NewWriter(channelKey, published []byte, organizationID, vaultID, deviceID string) (*Writer, error) {
	header := binary.BigEndian.AppendUint16([]byte(publishedDomain), KEMXWing)
	if len(channelKey) != 32 || !validID(organizationID, vaultID, deviceID) ||
		len(published) != len(header)+nonceBytes+publicKeyBytes+tagBytes || !bytes.HasPrefix(published, header) {
		return nil, ErrInvalid
	}
	aead, err := derivedAEAD(channelKey, publishedKeyDomain)
	if err != nil {
		return nil, ErrInvalid
	}
	body := published[len(header):]
	public, err := aead.Open(nil, body[:nonceBytes], body[nonceBytes:], appendText(header, organizationID, vaultID, deviceID))
	if err != nil {
		return nil, ErrInvalid
	}
	return newWriter(channelKey, public, organizationID, vaultID, deviceID)
}

func newWriter(channelKey, public []byte, organizationID, vaultID, deviceID string) (*Writer, error) {
	vault, err := hpke.MLKEM768X25519().NewPublicKey(public)
	if err != nil {
		return nil, ErrInvalid
	}
	key, err := hkdf.Key(sha256.New, channelKey, nil, writerKeyDomain, 32)
	if err != nil {
		return nil, ErrInvalid
	}
	return &Writer{organizationID, vaultID, deviceID, key, vault}, nil
}

// Vault names a vault in its organization.
type Vault struct{ OrganizationID, VaultID string }

// OrganizationKey is what a CLI has of one epoch of an organization's vault (RFC 0032): it
// reads names and seals values, and opens no value.
type OrganizationKey struct {
	MetadataKey []byte
	Writer      *Writer
}

// OpenOrganizationKey opens the bundle that the owner's iPhone sealed under this CLI's
// channel key in the Personal vault, so neither the server nor another member can make one.
func OpenOrganizationKey(personalChannelKey, bundle []byte, personal, vault Vault, deviceID string, epoch uint64) (OrganizationKey, error) {
	fail := func() (OrganizationKey, error) { return OrganizationKey{}, ErrInvalid }
	body, ok := bytes.CutPrefix(bundle, []byte(organizationKeyDomain))
	if !ok || len(body) != nonceBytes+64+publicKeyBytes+tagBytes || len(personalChannelKey) != 32 || epoch == 0 ||
		!validID(personal.OrganizationID, personal.VaultID, vault.OrganizationID, vault.VaultID, deviceID) {
		return fail()
	}
	aead, err := derivedAEAD(personalChannelKey, organizationKeyEnvelopeDomain)
	if err != nil {
		return fail()
	}
	context := binary.BigEndian.AppendUint64(appendText([]byte(organizationKeyDomain), personal.OrganizationID, personal.VaultID, deviceID,
		vault.OrganizationID, vault.VaultID), epoch)
	keys, err := aead.Open(nil, body[:nonceBytes], body[nonceBytes:], context)
	if err != nil {
		return fail()
	}
	writer, err := newWriter(keys[32:64], keys[64:], vault.OrganizationID, vault.VaultID, deviceID)
	if err != nil {
		return fail()
	}
	return OrganizationKey{MetadataKey: keys[:32], Writer: writer}, nil
}

// Field is one value with the names and the kind that it is stored under. They travel inside
// the sealed record, so an app notices when someone changes them later.
type Field struct{ ID, ItemTitle, Label, Kind, Value string }

func (w *Writer) SealField(itemID string, field Field, random io.Reader) ([]byte, error) {
	if !validID(itemID, field.ID) || len(field.ItemTitle) > 256 || len(field.Label) > 128 || len(field.Kind) > 64 || len(field.Value) > maxText {
		return nil, ErrInvalid
	}
	return w.seal(fieldDomain, itemID, field.ID, appendText(nil, field.ItemTitle, field.Label, field.Kind, field.Value), random)
}

// SealFile seals an attachment's metadata JSON, which holds the key of its content.
func (w *Writer) SealFile(itemID, attachmentID string, metadata []byte, random io.Reader) ([]byte, error) {
	if !validID(itemID, attachmentID) || len(metadata) == 0 || len(metadata) > maxText {
		return nil, ErrInvalid
	}
	return w.seal(fileDomain, itemID, attachmentID, appendText(nil, string(metadata)), random)
}

// WroteFile reports whether the device with this channel key sealed exactly this file's
// details. It cannot open them.
func WroteFile(channelKey []byte, organizationID, vaultID, deviceID, itemID, attachmentID string, record []byte) bool {
	if len(channelKey) != 32 {
		return false
	}
	key, err := hkdf.Key(sha256.New, channelKey, nil, writerKeyDomain, 32)
	return err == nil && (&Writer{organizationID: organizationID, vaultID: vaultID, deviceID: deviceID, key: key}).WroteFile(itemID, attachmentID, record)
}

// WroteFile reports whether this writer sealed exactly this file's details.
func (w *Writer) WroteFile(itemID, attachmentID string, record []byte) bool {
	header := binary.BigEndian.AppendUint16([]byte(fileDomain), KEMXWing)
	prefix := appendText(bytes.Clone(header), w.deviceID)
	if !bytes.HasPrefix(record, prefix) || len(record) < len(prefix)+nonceBytes {
		return false
	}
	aead, err := newAEAD(w.key)
	if err != nil {
		return false
	}
	body := record[len(prefix):]
	_, err = aead.Open(nil, body[:nonceBytes], body[nonceBytes:], appendText(header, w.organizationID, w.vaultID, itemID, attachmentID, w.deviceID))
	return err == nil
}

// IsPublishedKey reports whether a published write key is for this format.
func IsPublishedKey(envelope []byte) bool {
	return bytes.HasPrefix(envelope, binary.BigEndian.AppendUint16([]byte(publishedDomain), KEMXWing))
}

// IsValues reports whether an item's secret half is the values of this format.
func IsValues(envelope []byte) bool { return bytes.HasPrefix(envelope, []byte(valuesDomain)) }

func (w *Writer) seal(domain, itemID, resourceID string, plaintext []byte, random io.Reader) ([]byte, error) {
	if random == nil {
		return nil, ErrInvalid
	}
	defer clear(plaintext)
	padded := make([]byte, (len(plaintext)+paddingStep-1)/paddingStep*paddingStep)
	defer clear(padded)
	copy(padded, plaintext)
	header := binary.BigEndian.AppendUint16([]byte(domain), KEMXWing)
	info := appendText(bytes.Clone(header), w.organizationID, w.vaultID, itemID, resourceID, w.deviceID)
	sealed, err := hpke.Seal(w.vault, hpke.HKDFSHA256(), hpke.AES256GCM(), info, padded)
	if err != nil {
		return nil, ErrInvalid
	}
	nonce := make([]byte, nonceBytes)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, ErrInvalid
	}
	aead, err := newAEAD(w.key)
	if err != nil {
		return nil, ErrInvalid
	}
	return aead.Seal(append(appendText(header, w.deviceID), nonce...), nonce, sealed, info), nil
}

// Entry holds the opaque records of one field. Previous is the value that a CLI replaced.
type Entry struct{ Record, Previous []byte }

// Replace returns the entry after this field gets a new record. The first replaced record
// stays, because it is the last value that the owner had.
func (e Entry) Replace(record []byte) Entry {
	previous := e.Previous
	if previous == nil {
		previous = e.Record
	}
	return Entry{Record: record, Previous: previous}
}

// EncodeValues joins the entries in the order of the item's fields.
func EncodeValues(entries []Entry) ([]byte, error) {
	if len(entries) > maxFields {
		return nil, ErrInvalid
	}
	out := binary.BigEndian.AppendUint16([]byte(valuesDomain), uint16(len(entries)))
	for _, entry := range entries {
		if !validRecord(entry.Record) || (entry.Previous != nil && !validRecord(entry.Previous)) {
			return nil, ErrInvalid
		}
		count := byte(1)
		if entry.Previous != nil {
			count = 2
		}
		out = appendText(append(out, count), string(entry.Record))
		if entry.Previous != nil {
			out = appendText(out, string(entry.Previous))
		}
	}
	if len(out) > MaxValuesBytes {
		return nil, ErrInvalid
	}
	return out, nil
}

// DecodeValues splits values without opening them. The caller first checks their digest
// against the item's authenticated metadata.
func DecodeValues(values []byte) ([]Entry, error) {
	rest, ok := bytes.CutPrefix(values, []byte(valuesDomain))
	if !ok || len(values) > MaxValuesBytes || len(rest) < 2 {
		return nil, ErrInvalid
	}
	count := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if count > maxFields {
		return nil, ErrInvalid
	}
	take := func() ([]byte, bool) {
		if len(rest) < 4 {
			return nil, false
		}
		length := binary.BigEndian.Uint32(rest)
		if uint64(length) > uint64(len(rest)-4) {
			return nil, false
		}
		record := rest[4 : 4+length]
		rest = rest[4+length:]
		return record, validRecord(record)
	}
	entries := make([]Entry, 0, count)
	for range count {
		if len(rest) == 0 || (rest[0] != 1 && rest[0] != 2) {
			return nil, ErrInvalid
		}
		both := rest[0] == 2
		rest = rest[1:]
		var entry Entry
		if entry.Record, ok = take(); !ok {
			return nil, ErrInvalid
		}
		if both {
			if entry.Previous, ok = take(); !ok {
				return nil, ErrInvalid
			}
		}
		entries = append(entries, entry)
	}
	if len(rest) != 0 {
		return nil, ErrInvalid
	}
	return entries, nil
}

// validRecord checks the public frame of a field record.
func validRecord(record []byte) bool {
	rest, ok := bytes.CutPrefix(record, binary.BigEndian.AppendUint16([]byte(fieldDomain), KEMXWing))
	if !ok || len(rest) < 4 {
		return false
	}
	length := binary.BigEndian.Uint32(rest)
	if length == 0 || length > 128 || uint64(length) > uint64(len(rest)-4) {
		return false
	}
	sealed := len(rest) - 4 - int(length) - nonceBytes - encapsulated - 2*tagBytes
	return validID(string(rest[4:4+length])) && sealed >= paddingStep && sealed%paddingStep == 0
}

func derivedAEAD(key []byte, info string) (cipher.AEAD, error) {
	derived, err := hkdf.Key(sha256.New, key, nil, info, 32)
	if err != nil {
		return nil, err
	}
	return newAEAD(derived)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func validID(values ...string) bool {
	for _, value := range values {
		if value == "" || len(value) > 128 || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return false
		}
	}
	return true
}

func appendText(target []byte, values ...string) []byte {
	for _, value := range values {
		target = binary.BigEndian.AppendUint32(target, uint32(len(value)))
		target = append(target, value...)
	}
	return target
}
