// Package vaultarchive implements the owner-only, account-independent archive v1.
// Plaintext returned by Open must not be printed or persisted outside encryption.
package vaultarchive

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/totp"
	"github.com/c6svault/cli/internal/typedvault"
)

const (
	Magic            = "c6s.archive.v1\x00"
	Iterations       = 600_000
	MaximumPlaintext = 64 << 20
	MaximumFile      = MaximumPlaintext + len(Magic) + 32 + 12 + 16
	MaximumRecords   = 10_000
)

var ErrInvalid = errors.New("archive is invalid, unsupported, too large, or its password is incorrect")

type Attachment struct {
	ID          string `json:"id"`
	ItemID      string `json:"itemId"`
	Revision    uint64 `json:"revision"`
	Filename    string `json:"filename"`
	MediaType   string `json:"mediaType"`
	AgentPolicy string `json:"agentPolicy"`
	SHA256      string `json:"sha256"`
	Data        []byte `json:"data"`
}

type Backup struct {
	SchemaVersion int               `json:"schemaVersion"`
	Kind          string            `json:"kind"`
	ArchiveID     string            `json:"archiveId"`
	CreatedAt     string            `json:"createdAt"`
	Items         []typedvault.Item `json:"items"`
	Attachments   []Attachment      `json:"attachments"`
}

func ValidPassword(password []byte) bool {
	return len(password) >= 16 && len(password) <= 1024 && utf8.Valid(password)
}

func Seal(plaintext, password []byte, random io.Reader) ([]byte, error) {
	if !ValidPassword(password) || len(plaintext) > MaximumPlaintext || random == nil {
		return nil, ErrInvalid
	}
	header := make([]byte, len(Magic)+32)
	copy(header, Magic)
	if _, err := io.ReadFull(random, header[len(Magic):]); err != nil {
		return nil, ErrInvalid
	}
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, ErrInvalid
	}
	gcm, err := box(password, header[len(Magic):])
	if err != nil {
		return nil, ErrInvalid
	}
	out := append(append([]byte(nil), header...), nonce...)
	return gcm.Seal(out, nonce, plaintext, header), nil
}

func Open(encrypted, password []byte) ([]byte, error) {
	const headerSize = len(Magic) + 32
	if !ValidPassword(password) || len(encrypted) < headerSize+28 || len(encrypted) > MaximumFile || !bytes.HasPrefix(encrypted, []byte(Magic)) {
		return nil, ErrInvalid
	}
	gcm, err := box(password, encrypted[len(Magic):headerSize])
	if err != nil {
		return nil, ErrInvalid
	}
	plain, err := gcm.Open(nil, encrypted[headerSize:headerSize+12], encrypted[headerSize+12:], encrypted[:headerSize])
	if err != nil {
		return nil, ErrInvalid
	}
	return plain, nil
}

func box(password, salt []byte) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, string(password), salt, Iterations, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Decode rejects duplicate keys as well as unknown fields and trailing documents.
func Decode(data []byte, target any) error {
	if len(data) > MaximumPlaintext || !utf8.Valid(data) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if uniqueJSON(d, 0) != nil {
		return ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalid
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 64 {
		return ErrInvalid
	}
	token, err := d.Token()
	if err != nil {
		return ErrInvalid
	}
	delim, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	if delim != '{' && delim != '[' {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			keyToken, err := d.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || seen[key] {
				return ErrInvalid
			}
			seen[key] = true
		}
		if uniqueJSON(d, depth+1) != nil {
			return ErrInvalid
		}
	}
	end, err := d.Token()
	if err != nil || (delim == '{' && end != json.Delim('}')) || (delim == '[' && end != json.Delim(']')) {
		return ErrInvalid
	}
	return nil
}

func (b Backup) Validate() error {
	if b.SchemaVersion != 1 || b.Kind != "personal_backup" || !isHex(b.ArchiveID, 16) || len(b.Items) > MaximumRecords || len(b.Attachments) > MaximumRecords {
		return ErrInvalid
	}
	if _, err := time.Parse(time.RFC3339, b.CreatedAt); err != nil {
		return ErrInvalid
	}
	items := map[string]bool{}
	for _, item := range b.Items {
		if items[item.ID] || !ValidID(item.ID, "itm_") || item.Revision == 0 || item.Revision > 1<<53-1 ||
			item.Title == "" || len(item.Title) > 256 || item.Kind == "" || len(item.Kind) > 64 || len(item.Sections) > 32 {
			return ErrInvalid
		}
		items[item.ID] = true
		if item.SortIndex != nil && (*item.SortIndex < 0 || *item.SortIndex > 10_000) {
			return ErrInvalid
		}
		sections, fields := map[string]bool{}, map[string]bool{}
		for _, section := range item.Sections {
			if section.ID == "" || len(section.ID) > 128 || sections[section.ID] || len(section.Title) > 128 {
				return ErrInvalid
			}
			sections[section.ID] = true
			for _, f := range section.Fields {
				if f.ID == "" || len(f.ID) > 128 || fields[f.ID] || len(f.Label) > 128 || len(f.Kind) > 64 || f.Kind == "" ||
					len(f.Role) > 128 || len(f.Value) > 65_536 || len(f.OTPCodePolicy) > 64 || (f.Sensitivity != "secret" && f.Sensitivity != "protected") || !ValidPolicy(f.AgentPolicy) {
					return ErrInvalid
				}
				fields[f.ID] = true
				if f.Kind == "totp_seed" {
					if f.AgentPolicy != "never_agent" || f.Sensitivity != "secret" {
						return ErrInvalid
					}
					if _, err := totp.ParseValue(f.Value); err != nil {
						return ErrInvalid
					}
				}
			}
		}
		if len(fields) > 128 {
			return ErrInvalid
		}
	}
	files := map[string]bool{}
	for _, f := range b.Attachments {
		if !items[f.ItemID] || files[f.ID] || !ValidID(f.ID, "att_") || f.Revision == 0 || f.Revision > 1<<53-1 ||
			!ValidFilename(f.Filename) || len(f.MediaType) > 255 || !ValidPolicy(f.AgentPolicy) ||
			len(f.Data) > attachmentcrypto.MaximumCiphertextBytes-28 || !isHex(f.SHA256, 32) || Digest(f.Data) != f.SHA256 {
			return ErrInvalid
		}
		files[f.ID] = true
	}
	return nil
}

func ValidID(id, prefix string) bool {
	return len(id) == len(prefix)+26 && strings.HasPrefix(id, prefix) && strings.Trim(id[len(prefix):], "0123456789ABCDEFGHJKMNPQRSTVWXYZ") == ""
}

func ValidPolicy(p string) bool {
	return p == "reference_only" || p == "approved_injection" || p == "never_agent"
}

func ValidFilename(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= 255 && !strings.ContainsAny(name, "/\\:\x00\r\n")
}

func Digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

func isHex(value string, size int) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == size && value == strings.ToLower(value)
}

func RestoredID(archiveID, sourceID, prefix string) string {
	sum := sha256.Sum256([]byte("c6s.archive.restore." + prefix + ".v1\x00" + archiveID + "\x00" + sourceID))
	encoding := base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)
	return prefix + encoding.EncodeToString(sum[:16])
}

func ReadFile(path string) ([]byte, error) {
	data, err := privatefile.Read(path, int64(MaximumFile), false)
	if err != nil {
		return nil, ErrInvalid
	}
	return data, nil
}

// WriteNew publishes complete ciphertext through the OS no-clobber boundary.
func WriteNew(path string, ciphertext []byte) error {
	if path == "" || path == "-" || len(ciphertext) > MaximumFile || !bytes.HasPrefix(ciphertext, []byte(Magic)) {
		return ErrInvalid
	}
	return privatefile.WriteNew(path, ciphertext)
}

func (b *Backup) Clear() {
	for i := range b.Items {
		for j := range b.Items[i].Sections {
			for k := range b.Items[i].Sections[j].Fields {
				b.Items[i].Sections[j].Fields[k].Value = ""
			}
		}
	}
	for i := range b.Attachments {
		clear(b.Attachments[i].Data)
		b.Attachments[i].Data = nil
	}
}
