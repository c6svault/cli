package command

import (
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/typedvault"
)

// directItems returns the items that a CLI without the vault root may write without
// approval (RFC 0024): new ones, and existing ones for which every value is given again.
// It reports false when any change needs the owner, who then approves all of them at once.
func directItems(changes []actionintent.ItemChange, current []typedvault.ItemMetadata) ([]typedvault.Item, bool) {
	var items []typedvault.Item
	for _, change := range changes {
		if change.Op == "create" {
			items = append(items, newItem(change))
			continue
		}
		item, ok := replacedItem(change, current)
		if !ok {
			return nil, false
		}
		items = append(items, item)
	}
	return items, true
}

// newItem builds the item exactly as an approving app does.
func newItem(change actionintent.ItemChange) typedvault.Item {
	section := typedvault.Section{ID: "sec_main", Fields: []typedvault.Field{}}
	for _, entry := range change.Fields {
		field := typedvault.Field{ID: entry.ID, Label: *entry.Label, Kind: *entry.Kind, Sensitivity: "protected", AgentPolicy: "reference_only", Value: *entry.Value}
		if secretFieldKind(field.Kind) {
			field.Sensitivity = "secret"
		}
		if field.Kind == "totp_seed" {
			field.AgentPolicy = "never_agent"
		}
		if entry.AgentPolicy != nil {
			field.AgentPolicy = *entry.AgentPolicy
		}
		section.Fields = append(section.Fields, field)
	}
	if change.Group != nil {
		section.Fields = append(section.Fields, typedvault.Field{ID: change.Group.FieldID, Label: "Group", Kind: "text", Sensitivity: "protected",
			AgentPolicy: "never_agent", Role: typedvault.ItemGroupRole, Value: change.Group.Name})
	}
	return typedvault.Item{ID: change.ItemID, Title: *change.Title, Kind: *change.Kind, Sections: []typedvault.Section{section}, Revision: 1}
}

// replacedItem refuses anything but new values. The title, labels, kinds and policies help
// the owner to judge later approvals, and a two-factor setup key must not be lost. A field
// that got no value is left to the approver, which knows the current one.
func replacedItem(change actionintent.ItemChange, current []typedvault.ItemMetadata) (typedvault.Item, bool) {
	if change.Title != nil || change.Kind != nil || change.Group != nil {
		return typedvault.Item{}, false
	}
	values := map[string]string{}
	for _, entry := range change.Fields {
		if entry.Label != nil || entry.Kind != nil || entry.AgentPolicy != nil || entry.Value == nil {
			return typedvault.Item{}, false
		}
		values[entry.ID] = *entry.Value
	}
	for _, metadata := range current {
		if metadata.ID != change.ItemID || change.Revision == nil || metadata.Revision != *change.Revision {
			continue
		}
		item := metadata.Layout()
		if item.ID != change.ItemID {
			return typedvault.Item{}, false
		}
		count := 0
		for section := range item.Sections {
			fields := item.Sections[section].Fields
			for index := range fields {
				value, given := values[fields[index].ID]
				if !given || fields[index].Kind == "totp_seed" || fields[index].OTPCodePolicy != "" || typedvault.IsGroupRole(fields[index].Role) {
					return typedvault.Item{}, false
				}
				fields[index].Value = value
				count++
			}
		}
		item.Revision = change.ResultRevision()
		return item, count == len(values)
	}
	return typedvault.Item{}, false
}
