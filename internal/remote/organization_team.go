package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"net/http"
	"net/url"
	"regexp"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
)

const (
	ErrOrganizationTeamsMissing  OrganizationVaultError = "the teams were not found; this account may not be in that organization"
	ErrPersonalOrganizationTeams OrganizationVaultError = "this is the Personal organization, which has no teams"
)

const (
	maximumDirectory       = 256 << 10
	maximumDirectoryPeople = 1024
	maximumTeams           = 64
)

// OrganizationTeams is what the server stores about teams (RFC 0034). This CLI can't check
// who signed it, so it is for reading only.
type OrganizationTeams struct {
	Teams []OrganizationTeam `json:"teams"`
	// People are those who can be put in a team.
	People []OrganizationTeamPerson `json:"people"`
}

type OrganizationTeam struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	UserIDs []string `json:"userIds"`
	// Vaults are only those that the owner can open.
	Vaults []OrganizationTeamVault `json:"vaults"`
}

type OrganizationTeamVault struct {
	VaultID string `json:"vaultId"`
	Role    string `json:"role"`
}

type OrganizationTeamPerson struct {
	UserID string `json:"userId"`
	Name   string `json:"name"`
}

// OrganizationTeams reads the teams of one organization and who is in them now.
func (s *VaultService) OrganizationTeams(ctx context.Context, profile account.Profile, token, organizationID string) (OrganizationTeams, error) {
	fail := func(err error) (OrganizationTeams, error) { return OrganizationTeams{}, err }
	if err := validateInputs(profile, token, s.now()); err != nil {
		return fail(err)
	}
	if organizationID == profile.OrganizationID {
		return fail(ErrPersonalOrganizationTeams)
	}
	if !validIdentifier(organizationID, "org_") {
		return fail(ErrRemoteRejected)
	}
	type published struct {
		VaultID   string `json:"vaultId"`
		Document  string `json:"document"`
		Signature string `json:"signature"`
		SignerKey string `json:"signerKey"`
	}
	var state struct {
		Chain   []published `json:"chain"`
		Members []struct {
			UserID string `json:"userId"`
			Role   string `json:"role"`
			Left   bool   `json:"left"`
		} `json:"members"`
		Vaults  []published `json:"vaults"`
		Waiting []struct {
			VaultID  string   `json:"vaultId"`
			UserID   string   `json:"userId"`
			Role     string   `json:"role"`
			Managers []string `json:"managers"`
		} `json:"waiting"`
	}
	err := s.organizationCall(ctx, profile, token, http.MethodGet, "/v1/organizations/"+organizationID+"/directory", url.Values{"basis": {"0"}}, nil, &state)
	if errors.Is(err, ErrOrganizationVaultMissing) {
		err = ErrOrganizationTeamsMissing
	}
	if err != nil {
		return fail(err)
	}
	teams := OrganizationTeams{Teams: []OrganizationTeam{}, People: []OrganizationTeamPerson{}}
	if len(state.Chain) == 0 {
		return teams, nil
	}
	document, err := base64.RawURLEncoding.DecodeString(state.Chain[len(state.Chain)-1].Document)
	if err != nil {
		return fail(ErrInvalidResponse)
	}
	directory, ok := parseDirectory(document, organizationID)
	if !ok {
		return fail(ErrInvalidResponse)
	}
	// Someone who left is in no team, whatever the signed list still says.
	present, inTeams := map[string]bool{}, map[string]bool{}
	for _, member := range state.Members {
		present[member.UserID] = true
		inTeams[member.UserID] = !member.Left
	}
	for _, person := range directory.people {
		if present[person.UserID] {
			teams.People = append(teams.People, person)
		}
	}
	at := map[string]int{}
	for _, group := range directory.groups {
		team := OrganizationTeam{ID: group.id, Name: group.name, UserIDs: []string{}, Vaults: []OrganizationTeamVault{}}
		for _, index := range group.members {
			if userID := directory.people[index].UserID; inTeams[userID] {
				team.UserIDs = append(team.UserIDs, userID)
			}
		}
		at[team.ID] = len(teams.Teams)
		teams.Teams = append(teams.Teams, team)
	}
	for _, vault := range state.Vaults {
		document, err := base64.RawURLEncoding.DecodeString(vault.Document)
		if err != nil {
			return fail(ErrInvalidResponse)
		}
		roles, ok := parseVaultGroups(document, actionintent.VaultReference{OrganizationID: organizationID, VaultID: vault.VaultID})
		if !ok {
			return fail(ErrInvalidResponse)
		}
		for _, given := range roles {
			// A deleted team can still be in a vault's list.
			if index, exists := at[given.groupID]; exists {
				teams.Teams[index].Vaults = append(teams.Teams[index].Vaults, OrganizationTeamVault{vault.VaultID, given.role})
			}
		}
	}
	return teams, nil
}

type directoryGroup struct {
	id, name string
	members  []int
}

type organizationDirectory struct {
	people []OrganizationTeamPerson
	groups []directoryGroup
}

type groupRole struct{ groupID, role string }

var directoryUser = regexp.MustCompile(`^usr_[0-9A-Za-z]{1,64}$`)

// directoryReader reads the canonical bytes of RFC 0013. After the first mistake failed
// stays true and every value is empty.
type directoryReader struct {
	rest   []byte
	failed bool
}

func (r *directoryReader) take(size int) []byte {
	if r.failed || len(r.rest) < size {
		r.failed = true
		return make([]byte, size)
	}
	value := r.rest[:size]
	r.rest = r.rest[size:]
	return value
}

func (r *directoryReader) expect(ok bool)   { r.failed = r.failed || !ok }
func (r *directoryReader) literal(s string) { r.expect(string(r.take(len(s))) == s) }
func (r *directoryReader) u8() int          { return int(r.take(1)[0]) }
func (r *directoryReader) u16() int         { return int(binary.BigEndian.Uint16(r.take(2))) }
func (r *directoryReader) u64() uint64      { return binary.BigEndian.Uint64(r.take(8)) }
func (r *directoryReader) text() string     { return string(r.take(r.u16())) }

func (r *directoryReader) name() string {
	name := r.text()
	r.expect(actionintent.ValidVaultName(name))
	return name
}

func (r *directoryReader) user() string {
	id := r.text()
	r.expect(directoryUser.MatchString(id))
	return id
}

// previous reads the digest of the version at sequence, which is zero only when there is none.
func (r *directoryReader) previous(sequence uint64) {
	empty := bytes.Equal(r.take(32), make([]byte, 32))
	r.expect(empty == (sequence == 0))
}

func (r *directoryReader) sequence() uint64 {
	value := r.u64()
	r.expect(value > 0 && value <= math.MaxInt64)
	return value
}

func parseDirectory(document []byte, organizationID string) (organizationDirectory, bool) {
	r := &directoryReader{rest: document, failed: len(document) > maximumDirectory}
	var directory organizationDirectory
	r.literal("c6s.organization-directory.v1\x00\x01")
	r.expect(r.text() != "")
	r.expect(r.text() == organizationID)
	sequence := r.sequence()
	r.previous(sequence - 1)
	basis := r.u64()
	r.expect(basis < sequence)
	r.previous(basis)
	r.user()
	editors, last := 0, ""
	count := r.u16()
	r.expect(count <= maximumDirectoryPeople)
	for range count {
		if r.failed {
			break
		}
		person := OrganizationTeamPerson{UserID: r.user(), Name: r.name()}
		r.take(64)
		editor := r.u8()
		r.expect(editor <= 1 && person.UserID > last)
		editors += editor
		last = person.UserID
		directory.people = append(directory.people, person)
	}
	r.expect(editors > 0)
	last = ""
	count = r.u8()
	r.expect(count <= maximumTeams)
	for range count {
		if r.failed {
			break
		}
		group := directoryGroup{id: r.text(), name: r.name()}
		r.expect(actionintent.ValidTeamID(group.id) && group.id > last)
		last = group.id
		members, before := r.u16(), -1
		r.expect(members <= len(directory.people))
		for range members {
			if r.failed {
				break
			}
			index := r.u16()
			r.expect(index > before && index < len(directory.people))
			before = index
			group.members = append(group.members, index)
		}
		directory.groups = append(directory.groups, group)
	}
	return directory, !r.failed && len(r.rest) == 0
}

func parseVaultGroups(document []byte, vault actionintent.VaultReference) ([]groupRole, bool) {
	r := &directoryReader{rest: document, failed: len(document) > maximumDirectory}
	r.literal("c6s.vault-groups.v1\x00\x01")
	r.expect(r.text() != "")
	r.expect(r.text() == vault.OrganizationID)
	r.expect(r.text() == vault.VaultID)
	r.previous(r.sequence() - 1)
	r.user()
	count, last := r.u8(), ""
	r.expect(count <= maximumTeams)
	var roles []groupRole
	for range count {
		id, role := r.text(), r.u8()
		r.expect(actionintent.ValidTeamID(id) && id > last && role >= 1 && role <= 3)
		if r.failed {
			break
		}
		last = id
		roles = append(roles, groupRole{id, []string{"view", "edit", "manage"}[role-1]})
	}
	return roles, !r.failed && len(r.rest) == 0
}
