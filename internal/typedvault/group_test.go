package typedvault

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestItemGroupAssignmentAndMetadataOnly(t *testing.T) {
	source := Item{ID: "itm_test", Title: "Synthetic item", Kind: "login", Revision: 3, Sections: []Section{{ID: "sec", Fields: []Field{{ID: "fld_original", Label: "Context", Kind: "text", Sensitivity: "protected", AgentPolicy: "reference_only", Value: "synthetic-context"}}}}}
	before, _ := json.Marshal(source)
	out, e := AssignUngrouped(source, 3, "  Build services  ", bytes.NewReader(bytes.Repeat([]byte{8}, 12)))
	if e != nil || out.Revision != 4 || len(out.Fields()) != 2 || !reflect.DeepEqual(out.Fields()[0], source.Fields()[0]) {
		t.Fatal("assignment changed unrelated field")
	}
	g := out.Fields()[1]
	if g.Role != ItemGroupRole || g.Kind != "text" || g.Sensitivity != "protected" || g.AgentPolicy != "never_agent" || g.Value != "Build services" {
		t.Fatal("canonical group")
	}
	after, _ := json.Marshal(source)
	if !bytes.Equal(before, after) {
		t.Fatal("source mutated")
	}
	root := bytes.Repeat([]byte{9}, 32)
	m, s, e := Seal(root, "org", "vault", out, bytes.NewReader(bytes.Repeat([]byte{3}, 24)))
	if e != nil {
		t.Fatal("seal")
	}
	summary, e := OpenGroupSummary(root, "org", "vault", out.ID, out.Revision, m)
	if e != nil || summary.GroupState != GroupAssigned {
		t.Fatal("metadata state")
	}
	b, _ := json.Marshal(summary)
	if strings.Contains(string(b), "Build services") || strings.Contains(string(b), "synthetic-context") || strings.Contains(string(b), "context") {
		t.Fatal("protected value exposed")
	}
	decoded, e := Open(root, "org", "vault", out.ID, out.Revision, m, s)
	if e != nil || !reflect.DeepEqual(out, decoded) {
		t.Fatal("encrypted roundtrip")
	}
	// Existing generic summary must not treat a group as ordinary context.
	only := out
	only.Sections = []Section{{ID: "sec", Fields: []Field{g}}}
	raw, _ := json.Marshal(only.Summary())
	if strings.Contains(string(raw), `"context"`) || strings.Contains(string(raw), g.Value) {
		t.Fatal("reserved group became context")
	}
}
func TestItemGroupRefusesExistingMalformedAndStale(t *testing.T) {
	base := Item{ID: "itm_test", Title: "Synthetic item", Kind: "login", Revision: 3, Sections: []Section{{ID: "sec", Fields: []Field{}}}}
	for _, fields := range [][]Field{
		{{ID: "a", Label: "Group", Role: ItemGroupRole, Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent", Value: "Existing"}},
		{{ID: "a", Label: "Group", Role: ItemGroupRole, Kind: "text", Sensitivity: "protected", AgentPolicy: "approved_injection", Value: "Malformed"}},
		{{ID: "a", Label: "Group", Role: "ITEM_GROUP", Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent"}},
		{{ID: "a", Label: "Group", Role: ItemGroupRole, Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent"}, {ID: "b", Label: "Group", Role: ItemGroupRole, Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent"}},
	} {
		item := base
		item.Sections = []Section{{ID: "sec", Fields: fields}}
		if _, e := AssignUngrouped(item, 3, "New", bytes.NewReader(make([]byte, 12))); e == nil {
			t.Fatal("existing role replaced")
		}
	}
	for _, name := range []string{"", "a\nb", "a\u2028b", strings.Repeat("a", 41), strings.Repeat("🙂", 33), string([]byte{0xff})} {
		if _, e := NormalizeGroupName(name); e == nil {
			t.Fatal("invalid group accepted")
		}
	}
	if _, e := AssignUngrouped(base, 2, "New", bytes.NewReader(make([]byte, 12))); e == nil {
		t.Fatal("stale revision accepted")
	}
}
