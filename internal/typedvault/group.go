package typedvault

import (
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/c6svault/cli/internal/cryptobox"
)

const ItemGroupRole = "item_group"
const (
	GroupUngrouped = "ungrouped"
	GroupAssigned  = "assigned"
	GroupInvalid   = "invalid"
)

var ErrGroupUnavailable = errors.New("item group unavailable or already assigned; use native Group editor")

// IsGroupRole reserves the exact role and conservatively protects malformed
// case/whitespace aliases without interpreting them as valid groups.
func IsGroupRole(role string) bool { return strings.EqualFold(strings.TrimSpace(role), ItemGroupRole) }

// GroupSummary carries only ordinary item metadata and group-field presence,
// not any encrypted field value, including Context or the group name.
type GroupSummary struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Kind       string `json:"kind"`
	Revision   uint64 `json:"revision"`
	GroupState string `json:"groupState"`
}

// GroupSummaries keeps only what the grouping commands show.
func GroupSummaries(items []ItemMetadata) []GroupSummary {
	out := make([]GroupSummary, 0, len(items))
	for _, item := range items {
		out = append(out, GroupSummary{ID: item.ID, Title: item.Title, Kind: item.Kind, Revision: item.Revision, GroupState: item.GroupState})
	}
	return out
}

func groupState(fields []Field) string {
	count := 0
	valid := false
	for _, f := range fields {
		if !IsGroupRole(f.Role) {
			continue
		}
		count++
		valid = f.Role == ItemGroupRole && f.Kind == "text" && f.Sensitivity == "protected" && f.AgentPolicy == "never_agent" && f.OTPCodePolicy == ""
	}
	if count == 0 {
		return GroupUngrouped
	}
	if count == 1 && valid {
		return GroupAssigned
	}
	return GroupInvalid
}

// OpenItemMetadata authenticates only the existing metadata envelope. No secret
// key derivation, value decryption or context/group name projection occurs.
func OpenItemMetadata(root []byte, org, vault, id string, revision uint64, envelope []byte) (ItemMetadata, error) {
	if len(root) != 32 || org == "" || vault == "" || id == "" || revision == 0 {
		return ItemMetadata{}, ErrInvalidItem
	}
	key, e := derive(root, "c6s.vault.metadata-key.v1\x00")
	if e != nil {
		return ItemMetadata{}, ErrInvalidItem
	}
	defer clear(key)
	return OpenItemMetadataWithKey(key, org, vault, id, revision, envelope)
}

// OpenItemMetadataWithKey needs only the item-metadata key, which a rootless CLI
// holds without being able to derive the root or any value.
func OpenItemMetadataWithKey(key []byte, org, vault, id string, revision uint64, envelope []byte) (ItemMetadata, error) {
	if len(key) != 32 || org == "" || vault == "" || id == "" || revision == 0 {
		return ItemMetadata{}, ErrInvalidItem
	}
	raw, e := cryptobox.Open(key, context(org, vault, id, revision, cryptobox.ClassificationMetadata), envelope)
	if e != nil {
		return ItemMetadata{}, ErrAuthenticationFailed
	}
	defer clear(raw)
	m, e := decodeMetadata(raw)
	if e != nil {
		return ItemMetadata{}, ErrInvalidItem
	}
	item, e := m.item(id, revision)
	if e != nil {
		return ItemMetadata{}, ErrInvalidItem
	}
	if validate(item) != nil {
		return ItemMetadata{}, ErrInvalidItem
	}
	return item.Metadata(), nil
}

// OpenGroupSummary preserves the narrow grouping wire projection.
func OpenGroupSummary(root []byte, org, vault, id string, revision uint64, envelope []byte) (GroupSummary, error) {
	item, err := OpenItemMetadata(root, org, vault, id, revision, envelope)
	if err != nil {
		return GroupSummary{}, err
	}
	return GroupSummary{ID: item.ID, Title: item.Title, Kind: item.Kind, Revision: item.Revision, GroupState: item.GroupState}, nil
}

// NormalizeGroupName accepts a conservative single-line Unicode scalar/UTF-8
// bound. The owner-supplied input is never included in an error or result.
func NormalizeGroupName(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\u2028\u2029") {
		return "", ErrGroupUnavailable
	}
	v := strings.TrimSpace(raw)
	if !utf8.ValidString(v) || v == "" || len(v) > 128 || utf8.RuneCountInString(v) > 40 {
		return "", ErrGroupUnavailable
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return "", ErrGroupUnavailable
		}
	}
	return v, nil
}

// AssignUngrouped creates one canonical protected never-agent field. Existing
// assignments (including malformed, duplicate and unknown reserved aliases)
// are never replaced, even when caller chooses the same name.
func AssignUngrouped(source Item, expected uint64, name string, random io.Reader) (Item, error) {
	v, e := NormalizeGroupName(name)
	if e != nil || random == nil || expected == 0 || source.Revision != expected || expected >= 1<<63-1 || groupState(source.Fields()) != GroupUngrouped || validate(source) != nil || len(source.Fields()) >= 128 {
		return Item{}, ErrGroupUnavailable
	}
	raw := make([]byte, 12)
	if _, e = io.ReadFull(random, raw); e != nil {
		return Item{}, ErrGroupUnavailable
	}
	id := "fld_" + hex.EncodeToString(raw)
	seen := map[string]bool{}
	for _, f := range source.Fields() {
		if f.ID == id || seen[f.ID] {
			return Item{}, ErrGroupUnavailable
		}
		seen[f.ID] = true
	}
	item := source
	item.Sections = append([]Section(nil), source.Sections...)
	for i := range item.Sections {
		item.Sections[i].Fields = append([]Field(nil), source.Sections[i].Fields...)
	}
	if len(item.Sections) == 0 {
		item.Sections = []Section{{ID: "sec_main", Fields: []Field{}}}
	}
	item.Sections[0].Fields = append(item.Sections[0].Fields, Field{ID: id, Label: "Group", Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent", Role: ItemGroupRole, Value: v})
	item.Revision++
	if validate(item) != nil {
		return Item{}, ErrGroupUnavailable
	}
	return item, nil
}
