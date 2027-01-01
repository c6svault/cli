package actionintent

import (
	"encoding/json/v2"
	"regexp"
	"slices"
	"strings"
)

// OrganizationResultName is the one value an approved organization request returns.
const OrganizationResultName = "result"

// The actions of RFC 0029, and those of RFC 0034 for teams.
const (
	OrganizationCreateVault  = "createVault"
	OrganizationRenameVault  = "renameVault"
	OrganizationRemovePerson = "removePerson"
	OrganizationMoveItem     = "moveItem"

	OrganizationCreateTeam     = "createTeam"
	OrganizationRenameTeam     = "renameTeam"
	OrganizationDeleteTeam     = "deleteTeam"
	OrganizationAddToTeam      = "addToTeam"
	OrganizationRemoveFromTeam = "removeFromTeam"
	OrganizationGiveTeamVault  = "giveTeamVault"
	OrganizationTakeTeamVault  = "takeTeamVault"
)

const maximumOrganizationActions = 8

var (
	organizationID = regexp.MustCompile(`^org_[0-9A-HJKMNP-TV-Z]{26}$`)
	vaultID        = regexp.MustCompile(`^vlt_[0-9A-HJKMNP-TV-Z]{26}$`)
	teamID         = regexp.MustCompile(`^grp_[0-9A-HJKMNP-TV-Z]{26}$`)
	userID         = regexp.MustCompile(`^usr_[0-9A-HJKMNP-TV-Z]{26}$`)
)

// VaultReference names one vault. The Personal vault has one too.
type VaultReference struct {
	OrganizationID string `json:"organizationId"`
	VaultID        string `json:"vaultId"`
}

func (v VaultReference) Valid() bool {
	return organizationID.MatchString(v.OrganizationID) && vaultID.MatchString(v.VaultID)
}

func (v VaultReference) String() string { return v.OrganizationID + "/" + v.VaultID }

// NameItemID is the item that holds the vault's name (RFC 0028).
func (v VaultReference) NameItemID() string { return "itm_" + strings.TrimPrefix(v.VaultID, "vlt_") }

// OrganizationAction is one thing the approver does in an organization (RFC 0029 and 0034).
// Which members belong to an Op is fixed, so each is a pointer that tells absent
// from empty.
type OrganizationAction struct {
	Op             string          `json:"op"`
	OrganizationID *string         `json:"organizationId,omitempty"`
	Vault          *VaultReference `json:"vault,omitempty"`
	TeamID         *string         `json:"teamId,omitempty"`
	Name           *string         `json:"name,omitempty"`
	UserID         *string         `json:"userId,omitempty"`
	Role           *string         `json:"role,omitempty"`
	ItemID         *string         `json:"itemId,omitempty"`
	Revision       *uint64         `json:"revision,omitempty"`
	Target         *VaultReference `json:"target,omitempty"`
	NewItemID      *string         `json:"newItemId,omitempty"`
}

// organizationShapes lists the members of each action. One that is alone is the only
// action of its request.
var organizationShapes = map[string]struct {
	members []string
	alone   bool
}{
	OrganizationCreateVault:  {[]string{"organizationId", "name"}, true},
	OrganizationRenameVault:  {[]string{"vault", "name"}, true},
	OrganizationRemovePerson: {[]string{"vault", "userId"}, true},
	OrganizationMoveItem:     {[]string{"vault", "itemId", "revision", "target", "newItemId"}, false},

	OrganizationCreateTeam:     {[]string{"organizationId", "name"}, true},
	OrganizationRenameTeam:     {[]string{"organizationId", "teamId", "name"}, true},
	OrganizationDeleteTeam:     {[]string{"organizationId", "teamId"}, true},
	OrganizationAddToTeam:      {[]string{"organizationId", "teamId", "userId"}, true},
	OrganizationRemoveFromTeam: {[]string{"organizationId", "teamId", "userId"}, true},
	OrganizationGiveTeamVault:  {[]string{"vault", "teamId", "role"}, true},
	OrganizationTakeTeamVault:  {[]string{"vault", "teamId"}, true},
}

func (a OrganizationAction) members() []string {
	var present []string
	for _, member := range []struct {
		name string
		set  bool
	}{
		{"organizationId", a.OrganizationID != nil}, {"vault", a.Vault != nil}, {"teamId", a.TeamID != nil}, {"name", a.Name != nil},
		{"userId", a.UserID != nil}, {"role", a.Role != nil},
		{"itemId", a.ItemID != nil}, {"revision", a.Revision != nil}, {"target", a.Target != nil}, {"newItemId", a.NewItemID != nil},
	} {
		if member.set {
			present = append(present, member.name)
		}
	}
	return present
}

func validateOrganizationActions(intent Intent) error {
	if intent.OTPSession != nil || intent.Changes != nil || intent.Share != nil || !emptyProcess(intent.Process) ||
		intent.ApprovalTTLSeconds < 1 || intent.ApprovalTTLSeconds > 86400 || intent.ExecutionTTLSeconds < 1 || intent.ExecutionTTLSeconds > 86400 ||
		len(intent.OrganizationActions) < 1 || len(intent.OrganizationActions) > maximumOrganizationActions {
		return ErrInvalidIntent
	}
	items := map[string]bool{}
	for _, action := range intent.OrganizationActions {
		if !validOrganizationAction(action) || (organizationShapes[action.Op].alone && len(intent.OrganizationActions) > 1) {
			return ErrInvalidIntent
		}
		for _, id := range []*string{action.ItemID, action.NewItemID} {
			if id == nil {
				continue
			}
			if items[*id] {
				return ErrInvalidIntent
			}
			items[*id] = true
		}
	}
	return nil
}

func validOrganizationAction(a OrganizationAction) bool {
	shape, known := organizationShapes[a.Op]
	if !known {
		return false
	}
	if !slices.Equal(a.members(), shape.members) ||
		(a.OrganizationID != nil && !organizationID.MatchString(*a.OrganizationID)) ||
		(a.TeamID != nil && !teamID.MatchString(*a.TeamID)) ||
		(a.Name != nil && !ValidVaultName(*a.Name)) ||
		(a.Role != nil && !ValidVaultRole(*a.Role)) ||
		(a.UserID != nil && !userID.MatchString(*a.UserID)) ||
		(a.Revision != nil && (*a.Revision < 1 || *a.Revision >= 1<<63-1)) ||
		(a.Target != nil && *a.Target == *a.Vault) {
		return false
	}
	for _, vault := range []*VaultReference{a.Vault, a.Target} {
		if vault == nil {
			continue
		}
		if !vault.Valid() {
			return false
		}
		for _, id := range []*string{a.ItemID, a.NewItemID} {
			if id != nil && (!changeItemID.MatchString(*id) || *id == vault.NameItemID()) {
				return false
			}
		}
	}
	return true
}

// AllowsPersonalVault checks what the intent alone can't show: only a move may name
// the Personal vault, and nothing else in its organization.
func AllowsPersonalVault(actions []OrganizationAction, personal VaultReference) bool {
	for _, action := range actions {
		if action.OrganizationID != nil && *action.OrganizationID == personal.OrganizationID {
			return false
		}
		for _, vault := range []*VaultReference{action.Vault, action.Target} {
			if vault != nil && vault.OrganizationID == personal.OrganizationID && (action.Op != OrganizationMoveItem || *vault != personal) {
				return false
			}
		}
	}
	return true
}

// ValidTeamID checks the ID that an iPhone chose for a team.
func ValidTeamID(value string) bool { return teamID.MatchString(value) }

// ValidVaultRole accepts what a person or a team can be in a vault.
func ValidVaultRole(value string) bool {
	return value == "view" || value == "edit" || value == "manage"
}

// ValidVaultName follows RFC 0028, also for teams and people: 1 to 256 bytes, one line, no space at either end.
func ValidVaultName(value string) bool {
	return validName(value, 256) && value == strings.TrimSpace(value) && value == strings.Trim(value, "\ufeff") &&
		!strings.ContainsAny(value, "\n\r\v\f\u0085\u2028\u2029")
}

// ParseOrganizationResult accepts only the exact answer that the action has: the ID of a
// new vault or team, and nothing for anything else.
func ParseOrganizationResult(action OrganizationAction, text string) (string, error) {
	closed := json.RejectUnknownMembers(true)
	if containsNull([]byte(text)) {
		return "", ErrInvalidIntent
	}
	var id string
	var err error
	valid := true
	switch action.Op {
	case OrganizationCreateVault:
		var created struct {
			VaultID string `json:"vaultId"`
		}
		err = json.Unmarshal([]byte(text), &created, closed)
		id, valid = created.VaultID, vaultID.MatchString(created.VaultID)
	case OrganizationCreateTeam:
		var created struct {
			TeamID string `json:"teamId"`
		}
		err = json.Unmarshal([]byte(text), &created, closed)
		id, valid = created.TeamID, teamID.MatchString(created.TeamID)
	default:
		err = json.Unmarshal([]byte(text), &struct{}{}, closed)
	}
	if err != nil || !valid {
		return "", ErrInvalidIntent
	}
	return id, nil
}
