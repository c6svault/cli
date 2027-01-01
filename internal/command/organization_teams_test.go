package command

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/remote"
)

type organizationTeamsFixture struct {
	teams remote.OrganizationTeams
	err   error
}

func (f organizationTeamsFixture) OrganizationTeams(context.Context, account.Profile, string, string) (remote.OrganizationTeams, error) {
	return f.teams, f.err
}

func TestOrganizationTeamListIsQuotedAndNeedsNoApproval(t *testing.T) {
	runtime, _ := itemChangeFixture(t, "approved", false)
	run := func(fixture organizationTeamsFixture, args ...string) (int, string, string) {
		var out, stderr bytes.Buffer
		code := runOrganizationTeamList(append([]string{teamOrganization}, args...), &out, &stderr, runtime.profiles, runtime.tokens, fixture)
		return code, out.String(), stderr.String()
	}
	_, vaultID, _ := strings.Cut(teamVault, "/")
	teams := remote.OrganizationTeams{
		Teams:  []remote.OrganizationTeam{{ID: teamID, Name: "개발", UserIDs: []string{teamPerson}, Vaults: []remote.OrganizationTeamVault{{VaultID: vaultID, Role: "edit"}}}},
		People: []remote.OrganizationTeamPerson{{UserID: teamPerson, Name: "Bad \x1b[31m"}, {UserID: otherTeamPerson, Name: "Kim"}},
	}
	want := team + "  \"개발\"\n" +
		"  person " + teamPerson + "  \"Bad \\x1b[31m\"\n" +
		"  vault " + teamVault + "  edit\n" +
		"People who can be put in a team\n" +
		"  " + teamPerson + "  \"Bad \\x1b[31m\"\n" +
		"  " + otherTeamPerson + "  \"Kim\"\n"
	if code, out, message := run(organizationTeamsFixture{teams: teams}); code != 0 || out != want || message != "" {
		t.Fatal(code, out, message)
	}
	var listed remote.OrganizationTeams
	if code, out, _ := run(organizationTeamsFixture{teams: teams}, "--json"); code != 0 || json.Unmarshal([]byte(out), &listed) != nil || !reflect.DeepEqual(listed, teams) {
		t.Fatal(code, out)
	}
	if code, out, message := run(organizationTeamsFixture{}); code != 0 || out != "" || !strings.Contains(message, "no teams yet") {
		t.Fatal(code, out, message)
	}
	if code, out, message := run(organizationTeamsFixture{err: remote.ErrOrganizationTeamsMissing}); code != 1 || out != "" || !strings.Contains(message, "teams were not found") {
		t.Fatal(code, out, message)
	}
}
