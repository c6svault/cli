package actionintent

import (
	"bytes"
	"encoding/json/jsontext"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maximumItemChanges = 8

var (
	changeItemID  = regexp.MustCompile(`^itm_[0-9A-HJKMNP-TV-Z]{26}$`)
	changeFieldID = regexp.MustCompile(`^fld_[0-9a-f]{24}$`)
	itemKinds     = names("login", "api_credential", "secure_note", "identity", "certificate", "ssh_key", "database", "custom")
	fieldKinds    = names("text", "concealed", "multiline", "url", "email", "phone", "date", "boolean", "public_key", "private_key", "totp_seed")
	agentPolicies = names("reference_only", "approved_injection", "never_agent")
)

func names(values ...string) map[string]bool {
	result := map[string]bool{}
	for _, value := range values {
		result[value] = true
	}
	return result
}

// ItemChange asks the approver to create or edit one item (RFC 0023). A nil member
// stays as it is. New values travel only inside the encrypted request.
type ItemChange struct {
	Op       string        `json:"op"`
	ItemID   string        `json:"itemId"`
	Revision *uint64       `json:"revision,omitempty"`
	Title    *string       `json:"title,omitempty"`
	Kind     *string       `json:"kind,omitempty"`
	Group    *ItemGroup    `json:"group,omitempty"`
	Fields   []FieldChange `json:"fields,omitempty"`
}

type ItemGroup struct {
	FieldID string `json:"fieldId"`
	Name    string `json:"name"`
}

type FieldChange struct {
	ID          string  `json:"id"`
	Label       *string `json:"label,omitempty"`
	Kind        *string `json:"kind,omitempty"`
	AgentPolicy *string `json:"agentPolicy,omitempty"`
	Value       *string `json:"value,omitempty"`
}

// ResultRevision is the revision the item has once the request is approved.
func (c ItemChange) ResultRevision() uint64 {
	if c.Revision == nil {
		return 1
	}
	return *c.Revision + 1
}

func validateItemChanges(intent Intent) error {
	if intent.Delivery != nil || intent.OTPSession != nil || intent.Share != nil || intent.OrganizationActions != nil || !emptyProcess(intent.Process) ||
		len(intent.Changes) < 1 || len(intent.Changes) > maximumItemChanges ||
		intent.ApprovalTTLSeconds < 1 || intent.ApprovalTTLSeconds > 86400 || intent.ExecutionTTLSeconds < 1 || intent.ExecutionTTLSeconds > 86400 {
		return ErrInvalidIntent
	}
	items := map[string]bool{}
	for _, change := range intent.Changes {
		if items[change.ItemID] || !validItemChange(change) {
			return ErrInvalidIntent
		}
		items[change.ItemID] = true
	}
	return nil
}

func emptyProcess(process Process) bool {
	return process.Executable == "" && process.WorkingDirectory == "" && process.Arguments == nil && process.Secrets == nil && process.Attachments == nil && process.Files == nil
}

func validItemChange(change ItemChange) bool {
	creating := change.Op == "create"
	if (!creating && change.Op != "edit") || !changeItemID.MatchString(change.ItemID) ||
		(change.Title != nil && !validName(*change.Title, 256)) || (change.Kind != nil && !itemKinds[*change.Kind]) {
		return false
	}
	if creating {
		if change.Revision != nil || change.Title == nil || change.Kind == nil {
			return false
		}
	} else if change.Revision == nil || *change.Revision < 1 || *change.Revision >= 1<<63-1 ||
		(change.Title == nil && change.Kind == nil && change.Group == nil && len(change.Fields) == 0) {
		return false
	}
	ids := map[string]bool{}
	if change.Group != nil {
		if !changeFieldID.MatchString(change.Group.FieldID) || !validGroupName(change.Group.Name) {
			return false
		}
		ids[change.Group.FieldID] = true
	}
	return validFieldChanges(change.Fields, creating, ids)
}

// validFieldChanges checks the entries of one item. ids holds the field IDs already used.
func validFieldChanges(fields []FieldChange, creating bool, ids map[string]bool) bool {
	if len(fields) > 128 {
		return false
	}
	for _, field := range fields {
		if field.ID == "" || len(field.ID) > 128 || ids[field.ID] ||
			(field.Label == nil && field.Kind == nil && field.AgentPolicy == nil && field.Value == nil) ||
			(field.Label != nil && !validName(*field.Label, 128)) || (field.Kind != nil && !fieldKinds[*field.Kind]) ||
			(field.AgentPolicy != nil && !agentPolicies[*field.AgentPolicy]) ||
			(field.Value != nil && (len(*field.Value) > 65_536 || !utf8.ValidString(*field.Value))) ||
			(creating && !field.complete()) {
			return false
		}
		ids[field.ID] = true
	}
	return true
}

// complete reports whether the entry can add a field rather than edit one.
func (f FieldChange) complete() bool {
	return changeFieldID.MatchString(f.ID) && f.Label != nil && f.Kind != nil && f.Value != nil
}

func validName(value string, maximum int) bool {
	return len(value) <= maximum && utf8.ValidString(value) && strings.TrimSpace(value) != ""
}

func validGroupName(value string) bool {
	return validName(value, 128) && value == strings.TrimSpace(value) && utf8.RuneCountInString(value) <= 40 &&
		!strings.ContainsFunc(value, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' })
}

// containsNull separates an explicit null, which no member allows, from an omitted
// member, which means unchanged.
func containsNull(document []byte) bool {
	decoder := jsontext.NewDecoder(bytes.NewReader(document))
	for {
		token, err := decoder.ReadToken()
		if err != nil {
			return err != io.EOF
		}
		if token.Kind() == 'n' {
			return true
		}
	}
}
