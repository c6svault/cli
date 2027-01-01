package typedvault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"

	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/cryptobox"
	"github.com/c6svault/cli/internal/secretfields"
	"github.com/c6svault/cli/internal/totp"
)

// ErrValuesChanged means that the values are not the ones that the item's authenticated
// metadata names. A CLI never writes on top of such an item.
var ErrValuesChanged = errors.New("item values do not match the item metadata")

// SealedItem is a stored item of RFC 0025. Its values stay opaque to a CLI.
type SealedItem struct {
	Revision                 uint64
	MetadataEnvelope, Values []byte
	// MetadataKey opens an item that was sealed before the key that the sealer writes with.
	MetadataKey []byte
}

// ItemSealer writes RFC 0025 items with the metadata key and the vault's public key.
type ItemSealer struct {
	OrganizationID, VaultID string
	MetadataKey             []byte
	Writer                  *secretfields.Writer
	Random                  io.Reader
}

// Apply creates or edits an item without opening a value. It copies every record that the
// change does not touch and keeps the replaced one beside the new one.
func (s ItemSealer) Apply(current *SealedItem, change actionintent.ItemChange) (SealedItem, error) {
	document := metadataDocument{SchemaVersion: 3, Sections: []metadataSection{{ID: "sec_main", Fields: []metadataField{}}}}
	records := map[string]secretfields.Entry{}
	switch {
	case change.Op == "create" && current == nil && change.Title != nil && change.Kind != nil:
	case change.Op == "edit" && current != nil && change.Revision != nil && *change.Revision == current.Revision && current.Revision < math.MaxInt64:
		var err error
		if document, records, err = s.open(change.ItemID, *current); err != nil {
			return SealedItem{}, err
		}
	default:
		return SealedItem{}, ErrInvalidItem
	}
	if change.Title != nil {
		document.Title = *change.Title
	}
	if change.Kind != nil {
		document.Kind = *change.Kind
	}
	put := func(field metadataField, value string) error {
		record, err := s.Writer.SealField(change.ItemID, secretfields.Field{ID: field.ID, ItemTitle: document.Title, Label: field.Label, Kind: field.Kind, Value: value}, s.Random)
		if err != nil {
			return ErrInvalidItem
		}
		if existing, ok := records[field.ID]; ok {
			records[field.ID] = existing.Replace(record)
		} else {
			records[field.ID] = secretfields.Entry{Record: record}
		}
		return nil
	}
	for _, entry := range change.Fields {
		if err := changeField(&document, entry, put); err != nil {
			return SealedItem{}, err
		}
	}
	if change.Group != nil {
		// A stored group name cannot be read here, so even an equal one is refused.
		role := ItemGroupRole
		field := metadataField{ID: change.Group.FieldID, Label: "Group", Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent", Role: &role}
		for _, section := range document.Sections {
			for _, existing := range section.Fields {
				if existing.ID == field.ID || (existing.Role != nil && IsGroupRole(*existing.Role)) {
					return SealedItem{}, ErrGroupUnavailable
				}
			}
		}
		if !isFreshFieldID(field.ID) {
			return SealedItem{}, ErrInvalidItem
		}
		if err := put(field, change.Group.Name); err != nil {
			return SealedItem{}, err
		}
		appendField(&document, field)
	}
	return s.seal(change.ItemID, change.ResultRevision(), document, records)
}

func changeField(document *metadataDocument, entry actionintent.FieldChange, put func(metadataField, string) error) error {
	var existing *metadataField
	for i := range document.Sections {
		for j := range document.Sections[i].Fields {
			if document.Sections[i].Fields[j].ID == entry.ID {
				existing = &document.Sections[i].Fields[j]
			}
		}
	}
	field := metadataField{ID: entry.ID, Sensitivity: "protected", AgentPolicy: "reference_only"}
	if existing != nil {
		field = *existing
		if field.Role != nil && IsGroupRole(*field.Role) {
			return ErrGroupUnavailable
		}
	} else if !isFreshFieldID(entry.ID) || entry.Label == nil || entry.Kind == nil || entry.Value == nil {
		return ErrInvalidItem
	}
	wasSeed := field.Kind == "totp_seed"
	if entry.Label != nil {
		field.Label = *entry.Label
	}
	if entry.Kind != nil {
		field.Kind = *entry.Kind
		if field.Kind == "concealed" || field.Kind == "private_key" || field.Kind == "totp_seed" {
			field.Sensitivity = "secret"
		}
		if existing == nil && field.Kind == "totp_seed" {
			field.AgentPolicy = "never_agent"
		}
	}
	if entry.AgentPolicy != nil {
		field.AgentPolicy = *entry.AgentPolicy
	}
	if field.Kind == "totp_seed" {
		// The stored value cannot be read, so it only becomes a seed together with a new value.
		if field.AgentPolicy != "never_agent" || (entry.Value == nil && !wasSeed) {
			return ErrInvalidItem
		}
		if entry.Value != nil {
			if _, err := totp.ParseValue(*entry.Value); err != nil {
				return ErrInvalidItem
			}
		}
	} else if field.OTPCodePolicy != "" {
		return ErrInvalidItem
	}
	if entry.Value != nil {
		if err := put(field, *entry.Value); err != nil {
			return err
		}
	}
	if existing != nil {
		*existing = field
	} else {
		appendField(document, field)
	}
	return nil
}

// isFreshFieldID reports whether a new field may use the ID.
func isFreshFieldID(id string) bool {
	digits, ok := strings.CutPrefix(id, "fld_")
	raw, err := hex.DecodeString(digits)
	return ok && err == nil && len(raw) == 12 && digits == strings.ToLower(digits)
}

func appendField(document *metadataDocument, field metadataField) {
	if len(document.Sections) == 0 {
		document.Sections = []metadataSection{{ID: "sec_main"}}
	}
	document.Sections[0].Fields = append(document.Sections[0].Fields, field)
}

func (s ItemSealer) open(itemID string, item SealedItem) (metadataDocument, map[string]secretfields.Entry, error) {
	fail := func(err error) (metadataDocument, map[string]secretfields.Entry, error) {
		return metadataDocument{}, nil, err
	}
	key := item.MetadataKey
	if key == nil {
		key = s.MetadataKey
	}
	raw, err := cryptobox.Open(key, context(s.OrganizationID, s.VaultID, itemID, item.Revision, cryptobox.ClassificationMetadata), item.MetadataEnvelope)
	if err != nil {
		return fail(ErrAuthenticationFailed)
	}
	document, err := decodeMetadata(raw)
	if err != nil || document.SchemaVersion != 3 {
		return fail(ErrInvalidItem)
	}
	if digest := sha256.Sum256(item.Values); hex.EncodeToString(digest[:]) != document.ValuesDigest {
		return fail(ErrValuesChanged)
	}
	entries, err := secretfields.DecodeValues(item.Values)
	if err != nil {
		return fail(ErrInvalidItem)
	}
	records, index := map[string]secretfields.Entry{}, 0
	for _, section := range document.Sections {
		for _, field := range section.Fields {
			if _, repeated := records[field.ID]; repeated || index == len(entries) {
				return fail(ErrInvalidItem)
			}
			records[field.ID] = entries[index]
			index++
		}
	}
	if index != len(entries) {
		return fail(ErrInvalidItem)
	}
	return document, records, nil
}

func (s ItemSealer) seal(itemID string, revision uint64, document metadataDocument, records map[string]secretfields.Entry) (SealedItem, error) {
	item, err := document.item(itemID, revision)
	if err != nil || validate(item) != nil {
		return SealedItem{}, ErrInvalidItem
	}
	var entries []secretfields.Entry
	for _, field := range item.Fields() {
		entries = append(entries, records[field.ID])
	}
	values, err := secretfields.EncodeValues(entries)
	if err != nil {
		return SealedItem{}, ErrInvalidItem
	}
	digest := sha256.Sum256(values)
	document.ValuesDigest = hex.EncodeToString(digest[:])
	raw, err := json.Marshal(document)
	if err != nil {
		return SealedItem{}, ErrInvalidItem
	}
	envelope, err := cryptobox.SealWithRandom(s.MetadataKey, context(s.OrganizationID, s.VaultID, itemID, revision, cryptobox.ClassificationMetadata), raw, s.Random)
	if err != nil {
		return SealedItem{}, ErrInvalidItem
	}
	return SealedItem{Revision: revision, MetadataEnvelope: envelope, Values: values}, nil
}

// decodeMetadata reads version 2, and version 3 of RFC 0025 with its values digest.
func decodeMetadata(raw []byte) (metadataDocument, error) {
	var document metadataDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || decoder.Decode(new(any)) != io.EOF {
		return metadataDocument{}, ErrInvalidItem
	}
	digest, err := hex.DecodeString(document.ValuesDigest)
	switch {
	case document.SchemaVersion == 2 && document.ValuesDigest == "":
	case document.SchemaVersion == 3 && err == nil && len(digest) == sha256.Size && document.ValuesDigest == strings.ToLower(document.ValuesDigest):
	default:
		return metadataDocument{}, ErrInvalidItem
	}
	return document, nil
}

// item is the document without values.
func (m metadataDocument) item(id string, revision uint64) (Item, error) {
	item := Item{ID: id, Title: m.Title, Kind: m.Kind, Favorite: m.Favorite, SortIndex: m.SortIndex, Revision: revision}
	seen := map[string]bool{}
	for _, section := range m.Sections {
		output := Section{ID: section.ID, Title: section.Title, Fields: make([]Field, 0, len(section.Fields))}
		for _, f := range section.Fields {
			if seen[f.ID] {
				return Item{}, ErrInvalidItem
			}
			seen[f.ID] = true
			role := ""
			if f.Role != nil {
				role = *f.Role
			}
			output.Fields = append(output.Fields, Field{ID: f.ID, Label: f.Label, Kind: f.Kind, Sensitivity: f.Sensitivity, AgentPolicy: f.AgentPolicy, OTPCodePolicy: f.OTPCodePolicy, Role: role})
		}
		item.Sections = append(item.Sections, output)
	}
	return item, nil
}
