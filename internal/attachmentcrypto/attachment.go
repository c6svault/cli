package attachmentcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/c6svault/cli/internal/directwrite"
)

const (
	MaximumCiphertextBytes = 16 << 20
	metadataDomain         = "c6s.attachment.metadata.v1\x00"
	metadataKeyDomain      = "c6s.vault.attachment-metadata-key.v1\x00"
)

var ErrInvalidAttachment = errors.New("invalid encrypted attachment")

type Context struct {
	OrganizationID string
	VaultID        string
	ItemID         string
	AttachmentID   string
	Revision       uint64
}

type Metadata struct {
	Filename        string
	MediaType       string
	PlaintextLength int
	PlaintextSHA256 string
	AgentPolicy     string
	contentKey      []byte
}

type metadataPayload struct {
	SchemaVersion   int    `json:"schemaVersion"`
	Filename        string `json:"filename"`
	MediaType       string `json:"mediaType"`
	PlaintextLength int    `json:"plaintextLength"`
	PlaintextSHA256 string `json:"plaintextSHA256"`
	ContentKey      string `json:"contentKey"`
	AgentPolicy     string `json:"agentPolicy,omitempty"`
}

// Seal uses the existing cross-client attachment v2 metadata/v1 content contract.
func Seal(root, plaintext []byte, filename, mediaType, policy string, context Context, random io.Reader) ([]byte, []byte, string, error) {
	if len(root) != 32 {
		return nil, nil, "", ErrInvalidAttachment
	}
	return SealWith(plaintext, filename, mediaType, policy, context, random, func(payload []byte) ([]byte, error) {
		key, err := hkdf.Key(sha256.New, root, nil, metadataKeyDomain, 32)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		metadata, err := sealGCM(key, payload, associatedData(context), random)
		return append([]byte(metadataDomain), metadata...), err
	})
}

// SealWith leaves the envelope of the file's details to sealDetails, which also gets the
// content key in that payload.
func SealWith(plaintext []byte, filename, mediaType, policy string, context Context, random io.Reader, sealDetails func([]byte) ([]byte, error)) ([]byte, []byte, string, error) {
	if random == nil || validateContext(context) != nil || len(plaintext) > MaximumCiphertextBytes-28 ||
		filename == "" || filename == "." || filename == ".." || len(filename) > 255 || strings.ContainsAny(filename, "/\\:\x00\r\n") || len(mediaType) > 255 ||
		(policy != "reference_only" && policy != "approved_injection" && policy != "never_agent") {
		return nil, nil, "", ErrInvalidAttachment
	}
	contentKey := make([]byte, 32)
	if _, err := io.ReadFull(random, contentKey); err != nil {
		return nil, nil, "", ErrInvalidAttachment
	}
	defer clear(contentKey)
	content, err := sealGCM(contentKey, plaintext, associatedData(context), random)
	if err != nil {
		return nil, nil, "", ErrInvalidAttachment
	}
	digest := sha256.Sum256(plaintext)
	payload := metadataPayload{SchemaVersion: 2, Filename: filename, MediaType: mediaType, PlaintextLength: len(plaintext),
		PlaintextSHA256: hex.EncodeToString(digest[:]), ContentKey: base64.StdEncoding.EncodeToString(contentKey), AgentPolicy: policy}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, "", ErrInvalidAttachment
	}
	defer clear(encoded)
	metadata, err := sealDetails(encoded)
	if err != nil {
		return nil, nil, "", ErrInvalidAttachment
	}
	cipherDigest := sha256.Sum256(content)
	return metadata, content, hex.EncodeToString(cipherDigest[:]), nil
}

func sealGCM(key, plaintext, aad []byte, random io.Reader) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func openDetails(root, envelope []byte, context Context) ([]byte, error) {
	if directwrite.IsDirect(envelope) {
		return directwrite.OpenFile(root, context.OrganizationID, context.VaultID, context.ItemID, context.AttachmentID, context.Revision, envelope)
	}
	if len(envelope) < len(metadataDomain)+28 || !strings.HasPrefix(string(envelope), metadataDomain) {
		return nil, ErrInvalidAttachment
	}
	key, err := hkdf.Key(sha256.New, root, nil, metadataKeyDomain, 32)
	if err != nil {
		return nil, err
	}
	return openGCM(key, envelope[len(metadataDomain):], associatedData(context))
}

func MetadataOnly(root, envelope []byte, context Context) (Metadata, error) {
	if len(root) != 32 || validateContext(context) != nil {
		return Metadata{}, ErrInvalidAttachment
	}
	plaintext, err := openDetails(root, envelope, context)
	if err != nil {
		return Metadata{}, ErrInvalidAttachment
	}
	var payload metadataPayload
	decoder := json.NewDecoder(strings.NewReader(string(plaintext)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&payload) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return Metadata{}, ErrInvalidAttachment
	}
	contentKey, err := base64.StdEncoding.DecodeString(payload.ContentKey)
	if err != nil || len(contentKey) != 32 || payload.Filename == "" || len(payload.Filename) > 255 ||
		strings.ContainsAny(payload.Filename, "/:") || len(payload.MediaType) > 255 || payload.PlaintextLength < 0 ||
		payload.PlaintextLength > MaximumCiphertextBytes-28 || len(payload.PlaintextSHA256) != 64 {
		return Metadata{}, ErrInvalidAttachment
	}
	if _, err := hex.DecodeString(payload.PlaintextSHA256); err != nil {
		return Metadata{}, ErrInvalidAttachment
	}
	policy := payload.AgentPolicy
	switch payload.SchemaVersion {
	case 1:
		if policy != "" {
			return Metadata{}, ErrInvalidAttachment
		}
		policy = "never_agent"
	case 2:
		if policy != "reference_only" && policy != "approved_injection" && policy != "never_agent" {
			return Metadata{}, ErrInvalidAttachment
		}
	default:
		return Metadata{}, ErrInvalidAttachment
	}
	return Metadata{Filename: payload.Filename, MediaType: payload.MediaType,
		PlaintextLength: payload.PlaintextLength, PlaintextSHA256: strings.ToLower(payload.PlaintextSHA256),
		AgentPolicy: policy, contentKey: contentKey}, nil
}

func Open(root, metadataEnvelope, ciphertext []byte, ciphertextSHA256 string, context Context) (Metadata, []byte, error) {
	if len(ciphertext) < 28 || len(ciphertext) > MaximumCiphertextBytes || len(ciphertextSHA256) != 64 {
		return Metadata{}, nil, ErrInvalidAttachment
	}
	digest := sha256.Sum256(ciphertext)
	expected, err := hex.DecodeString(ciphertextSHA256)
	if err != nil || len(expected) != 32 || subtle.ConstantTimeCompare(digest[:], expected) != 1 {
		return Metadata{}, nil, ErrInvalidAttachment
	}
	metadata, err := MetadataOnly(root, metadataEnvelope, context)
	if err != nil {
		return Metadata{}, nil, err
	}
	plaintext, err := openGCM(metadata.contentKey, ciphertext, associatedData(context))
	if err != nil || len(plaintext) != metadata.PlaintextLength {
		return Metadata{}, nil, ErrInvalidAttachment
	}
	plaintextDigest := sha256.Sum256(plaintext)
	expectedPlaintext, _ := hex.DecodeString(metadata.PlaintextSHA256)
	if subtle.ConstantTimeCompare(plaintextDigest[:], expectedPlaintext) != 1 {
		return Metadata{}, nil, ErrInvalidAttachment
	}
	return metadata, plaintext, nil
}

// OpenApproved opens one file with the content key an approver released. It needs
// neither the vault root nor the file's metadata.
func OpenApproved(contentKey []byte, plaintextLength int, plaintextSHA256 string, ciphertext []byte, ciphertextSHA256 string, context Context) ([]byte, error) {
	if len(contentKey) != 32 || validateContext(context) != nil || len(ciphertext) < 28 || len(ciphertext) > MaximumCiphertextBytes {
		return nil, ErrInvalidAttachment
	}
	digest := sha256.Sum256(ciphertext)
	expected, err := hex.DecodeString(ciphertextSHA256)
	if err != nil || subtle.ConstantTimeCompare(digest[:], expected) != 1 {
		return nil, ErrInvalidAttachment
	}
	plaintext, err := openGCM(contentKey, ciphertext, associatedData(context))
	if err != nil || len(plaintext) != plaintextLength {
		return nil, ErrInvalidAttachment
	}
	digest = sha256.Sum256(plaintext)
	expected, err = hex.DecodeString(plaintextSHA256)
	if err != nil || subtle.ConstantTimeCompare(digest[:], expected) != 1 {
		clear(plaintext)
		return nil, ErrInvalidAttachment
	}
	return plaintext, nil
}

func openGCM(key, sealed, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrInvalidAttachment
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], aad)
}

func associatedData(context Context) []byte {
	result := []byte("c6s/attachment/v1")
	for _, value := range []string{context.OrganizationID, context.VaultID, context.ItemID, context.AttachmentID} {
		result = binary.BigEndian.AppendUint32(result, uint32(len(value)))
		result = append(result, value...)
	}
	return binary.BigEndian.AppendUint64(result, context.Revision)
}

func validateContext(context Context) error {
	if context.OrganizationID == "" || context.VaultID == "" || context.ItemID == "" ||
		!strings.HasPrefix(context.AttachmentID, "att_") || len(context.AttachmentID) != 30 || context.Revision == 0 {
		return ErrInvalidAttachment
	}
	return nil
}
