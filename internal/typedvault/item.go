// Package typedvault implements the shared c6s typed-item document contract.
package typedvault

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/c6svault/cli/internal/cryptobox"
	"github.com/c6svault/cli/internal/directwrite"
)

var ErrInvalidItem = errors.New("invalid typed vault item")
var ErrAuthenticationFailed = errors.New("typed vault item authentication failed")

type Field struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	Kind          string `json:"kind"`
	Sensitivity   string `json:"sensitivity"`
	AgentPolicy   string `json:"agentPolicy"`
	OTPCodePolicy string `json:"otpCodePolicy,omitempty"`
	Role          string `json:"role,omitempty"`
	Value         string `json:"value,omitempty"`
}

type Section struct {
	ID     string  `json:"id"`
	Title  string  `json:"title"`
	Fields []Field `json:"fields"`
}

type Item struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Kind      string    `json:"kind"`
	Sections  []Section `json:"sections"`
	Favorite  bool      `json:"favorite"`
	SortIndex *int      `json:"sortIndex,omitempty"`
	Revision  uint64    `json:"revision"`
}

type Summary struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Kind       string `json:"kind"`
	Favorite   bool   `json:"favorite"`
	Revision   uint64 `json:"revision"`
	FieldCount int    `json:"fieldCount"`
}

type metadataDocument struct {
	SchemaVersion int    `json:"schemaVersion"`
	Title         string `json:"title"`
	Kind          string `json:"kind"`
	Favorite      bool   `json:"favorite"`
	SortIndex     *int   `json:"sortIndex,omitempty"`
	// ValuesDigest is present only in version 3 (RFC 0025).
	ValuesDigest string            `json:"valuesDigest,omitempty"`
	Sections     []metadataSection `json:"sections"`
}

type metadataSection struct {
	ID     string          `json:"id"`
	Title  string          `json:"title"`
	Fields []metadataField `json:"fields"`
}

type metadataField struct {
	ID            string  `json:"id"`
	Label         string  `json:"label"`
	Kind          string  `json:"kind"`
	Sensitivity   string  `json:"sensitivity"`
	AgentPolicy   string  `json:"agentPolicy"`
	OTPCodePolicy string  `json:"otpCodePolicy,omitempty"`
	Role          *string `json:"role"`
}

type secretDocument struct {
	SchemaVersion int               `json:"schemaVersion"`
	Values        map[string]string `json:"values"`
}

func Seal(root []byte, organizationID, vaultID string, item Item, random io.Reader) ([]byte, []byte, error) {
	if len(root) != 32 {
		return nil, nil, ErrInvalidItem
	}
	metadataKey, err := derive(root, "c6s.vault.metadata-key.v1\x00")
	if err != nil {
		return nil, nil, ErrInvalidItem
	}
	secretKey, err := derive(root, "c6s.vault.secret-key.v1\x00")
	if err != nil {
		return nil, nil, ErrInvalidItem
	}
	metadataEnvelope, secretJSON, err := SealMetadataWithKey(metadataKey, organizationID, vaultID, item, random)
	if err != nil {
		return nil, nil, err
	}
	secretEnvelope, err := cryptobox.SealWithRandom(secretKey, context(organizationID, vaultID, item.ID, item.Revision, cryptobox.ClassificationSecret), secretJSON, random)
	if err != nil {
		return nil, nil, ErrInvalidItem
	}
	return metadataEnvelope, secretEnvelope, nil
}

// SealMetadataWithKey needs only the item-metadata key. It returns the secret payload in
// plain text, for a CLI that seals it to the vault's public write key.
func SealMetadataWithKey(key []byte, organizationID, vaultID string, item Item, random io.Reader) (metadataEnvelope, secretPayload []byte, err error) {
	if len(key) != 32 || organizationID == "" || vaultID == "" || item.Revision == 0 || random == nil || validate(item) != nil {
		return nil, nil, ErrInvalidItem
	}
	metadata := metadataDocument{SchemaVersion: 2, Title: item.Title, Kind: item.Kind, Favorite: item.Favorite, SortIndex: item.SortIndex}
	secret := secretDocument{SchemaVersion: 2, Values: map[string]string{}}
	for _, section := range item.Sections {
		// Fieldless items still carry an array in the typed document.
		metadataSection := metadataSection{ID: section.ID, Title: section.Title, Fields: make([]metadataField, 0, len(section.Fields))}
		for _, field := range section.Fields {
			var role *string
			if field.Role != "" {
				value := field.Role
				role = &value
			}
			metadataSection.Fields = append(metadataSection.Fields, metadataField{
				ID: field.ID, Label: field.Label, Kind: field.Kind, Sensitivity: field.Sensitivity,
				AgentPolicy: field.AgentPolicy, OTPCodePolicy: field.OTPCodePolicy, Role: role,
			})
			secret.Values[field.ID] = field.Value
		}
		metadata.Sections = append(metadata.Sections, metadataSection)
	}
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return nil, nil, ErrInvalidItem
	}
	secretJSON, err := json.Marshal(secret)
	if err != nil {
		return nil, nil, ErrInvalidItem
	}
	metadataEnvelope, err = cryptobox.SealWithRandom(key, context(organizationID, vaultID, item.ID, item.Revision, cryptobox.ClassificationMetadata), metadataJSON, random)
	if err != nil {
		return nil, nil, ErrInvalidItem
	}
	return metadataEnvelope, secretJSON, nil
}

func Open(root []byte, organizationID, vaultID, itemID string, revision uint64, metadataEnvelope, secretEnvelope []byte) (Item, error) {
	if len(root) != 32 || organizationID == "" || vaultID == "" || itemID == "" || revision == 0 {
		return Item{}, ErrInvalidItem
	}
	metadataKey, err := derive(root, "c6s.vault.metadata-key.v1\x00")
	if err != nil {
		return Item{}, ErrInvalidItem
	}
	secretKey, err := derive(root, "c6s.vault.secret-key.v1\x00")
	if err != nil {
		return Item{}, ErrInvalidItem
	}
	metadataJSON, err := cryptobox.Open(metadataKey, context(organizationID, vaultID, itemID, revision, cryptobox.ClassificationMetadata), metadataEnvelope)
	if err != nil {
		return Item{}, ErrAuthenticationFailed
	}
	var secretJSON []byte
	if directwrite.IsDirect(secretEnvelope) {
		secretJSON, err = directwrite.OpenItem(root, organizationID, vaultID, itemID, revision, metadataEnvelope, secretEnvelope)
	} else {
		secretJSON, err = cryptobox.Open(secretKey, context(organizationID, vaultID, itemID, revision, cryptobox.ClassificationSecret), secretEnvelope)
	}
	if err != nil {
		return Item{}, ErrAuthenticationFailed
	}
	var metadata metadataDocument
	var secret secretDocument
	metadataDecoder := json.NewDecoder(strings.NewReader(string(metadataJSON)))
	metadataDecoder.DisallowUnknownFields()
	secretDecoder := json.NewDecoder(strings.NewReader(string(secretJSON)))
	secretDecoder.DisallowUnknownFields()
	if metadataDecoder.Decode(&metadata) != nil || secretDecoder.Decode(&secret) != nil || metadata.SchemaVersion != 2 || metadata.ValuesDigest != "" || secret.SchemaVersion != 2 {
		return Item{}, ErrInvalidItem
	}
	item := Item{ID: itemID, Title: metadata.Title, Kind: metadata.Kind, Favorite: metadata.Favorite, SortIndex: metadata.SortIndex, Revision: revision}
	fieldIDs := map[string]bool{}
	for _, section := range metadata.Sections {
		// Normalize legacy null and empty arrays for scoped upload comparisons.
		output := Section{ID: section.ID, Title: section.Title, Fields: make([]Field, 0, len(section.Fields))}
		for _, field := range section.Fields {
			value, ok := secret.Values[field.ID]
			if !ok || fieldIDs[field.ID] {
				return Item{}, ErrInvalidItem
			}
			fieldIDs[field.ID] = true
			role := ""
			if field.Role != nil {
				role = *field.Role
			}
			output.Fields = append(output.Fields, Field{
				ID: field.ID, Label: field.Label, Kind: field.Kind, Sensitivity: field.Sensitivity,
				AgentPolicy: field.AgentPolicy, OTPCodePolicy: field.OTPCodePolicy, Role: role, Value: value,
			})
		}
		item.Sections = append(item.Sections, output)
	}
	if len(secret.Values) != len(fieldIDs) || validate(item) != nil {
		return Item{}, ErrInvalidItem
	}
	return item, nil
}

// Summary is intentionally value-free. The former optional JSON context is
// omitted, never inferred from arbitrary protected field values.
func (item Item) Summary() Summary {
	return Summary{ID: item.ID, Title: item.Title, Kind: item.Kind, Favorite: item.Favorite, Revision: item.Revision, FieldCount: len(item.Fields())}
}

// FieldMetadata is a read-only descriptor, deliberately incapable of carrying
// any field value. It is not an Item or a mutation input.
type FieldMetadata struct {
	ID, Label, Kind, Sensitivity, AgentPolicy, OTPCodePolicy string
	// Group marks the reserved group field, whose name is not metadata.
	Group bool
}

// ItemMetadata is a read-only projection of an authenticated metadata envelope.
// GroupState is role classification only; group values never enter this type.
type ItemMetadata struct {
	Summary
	Fields     []FieldMetadata
	GroupState string
	layout     Item
}

// Layout is the item with every value empty, for a caller that supplies all of them again.
func (m ItemMetadata) Layout() Item { return withoutValues(m.layout) }

func withoutValues(item Item) Item {
	item.Sections = slices.Clone(item.Sections)
	for index := range item.Sections {
		item.Sections[index].Fields = slices.Clone(item.Sections[index].Fields)
		for field := range item.Sections[index].Fields {
			item.Sections[index].Fields[field].Value = ""
		}
	}
	return item
}

func (item Item) Metadata() ItemMetadata {
	fields := item.Fields()
	out := ItemMetadata{Summary: item.Summary(), Fields: make([]FieldMetadata, 0, len(fields)), GroupState: groupState(fields), layout: withoutValues(item)}
	for _, field := range fields {
		out.Fields = append(out.Fields, FieldMetadata{ID: field.ID, Label: field.Label, Kind: field.Kind, Sensitivity: field.Sensitivity, AgentPolicy: field.AgentPolicy, OTPCodePolicy: field.OTPCodePolicy, Group: IsGroupRole(field.Role)})
	}
	return out
}

func (item Item) Fields() []Field {
	var fields []Field
	for _, section := range item.Sections {
		fields = append(fields, section.Fields...)
	}
	return fields
}

func derive(root []byte, info string) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, root, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("derive typed vault key: %w", err)
	}
	return key, nil
}

func context(organizationID, vaultID, itemID string, revision uint64, classification cryptobox.Classification) cryptobox.ItemContext {
	return cryptobox.ItemContext{OrganizationID: organizationID, VaultID: vaultID, ItemID: itemID, Revision: revision, Classification: classification}
}

func validate(item Item) error {
	if item.Title == "" || len([]byte(item.Title)) > 256 || len(item.Sections) > 32 || item.Kind == "" || len(item.Kind) > 64 {
		return ErrInvalidItem
	}
	if item.SortIndex != nil && (*item.SortIndex < 0 || *item.SortIndex > 10_000) {
		return ErrInvalidItem
	}
	sectionIDs := map[string]bool{}
	fieldCount := 0
	for _, section := range item.Sections {
		if section.ID == "" || sectionIDs[section.ID] || len(section.Title) > 128 {
			return ErrInvalidItem
		}
		sectionIDs[section.ID] = true
		fieldCount += len(section.Fields)
		for _, field := range section.Fields {
			if field.ID == "" || len(field.Label) > 128 || len(field.Kind) > 64 || len(field.Value) > 65_536 || len(field.OTPCodePolicy) > 64 ||
				(field.Sensitivity != "protected" && field.Sensitivity != "secret") {
				return ErrInvalidItem
			}
		}
	}
	if fieldCount > 128 {
		return ErrInvalidItem
	}
	return nil
}
