package command

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
)

const (
	teamOrganization = "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	teamVault        = teamOrganization + "/vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	otherTeamVault   = teamOrganization + "/vlt_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	teamItem         = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAA"
	teamPerson       = "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	otherTeamPerson  = "usr_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	teamID           = "grp_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	team             = teamOrganization + "/" + teamID
	personalVaultID  = "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAP"
	personalOrg      = "org_01ARZ3NDEKTSV4RRFFQ69G5FAP"
)

type personalVault struct{ inputVaultFixture }

func (personalVault) Status(string) (remote.VaultConnection, error) {
	return remote.VaultConnection{Connected: true, VaultID: personalVaultID, DeviceID: "dev_test"}, nil
}

func organizationFixture(t *testing.T, answer string) (organizationRuntime, *lifecycleActions) {
	t.Helper()
	r, actions := itemShareFixture(t)
	profile, err := r.profiles.Upsert("https://c6s.example.invalid", "google", "personal", "usr_personal", personalOrg, time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.profiles.Select("personal")
	r.tokens = &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic token")}}
	r.vault = personalVault{r.vault.(inputVaultFixture)}
	actions.value = answer
	r.actions = approvingActions{actions}
	return organizationRuntime(r), actions
}

func runOrganizationFixture(t *testing.T, r organizationRuntime, args ...string) (int, string, string) {
	t.Helper()
	machine, args := takeFlag(args, "--json")
	command, err := parseOrganizationCommand(args, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(args, err)
	}
	var out, stderr bytes.Buffer
	code := r.run(command, machine, &out, &stderr)
	return code, out.String(), stderr.String()
}

func TestOrganizationCommandsAskForOneAction(t *testing.T) {
	for name, test := range map[string]struct {
		args   []string
		answer string
		output string
		want   string
	}{
		"create vault": {[]string{"vault", "create", teamOrganization, "개발"}, `{"vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAX"}`, "Made vault " + teamOrganization + `/vlt_01ARZ3NDEKTSV4RRFFQ69G5FAX "개발"`,
			`{"op":"createVault","organizationId":"` + teamOrganization + `","name":"개발"}`},
		"rename vault": {[]string{"vault", "rename", teamVault, "Finance"}, `{}`, "Named vault " + teamVault,
			`{"op":"renameVault","vault":{"organizationId":"` + teamOrganization + `","vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"},"name":"Finance"}`},
		"remove person": {[]string{"vault", "remove-person", teamVault, teamPerson}, `{}`, "Removed " + teamPerson,
			`{"op":"removePerson","vault":{"organizationId":"` + teamOrganization + `","vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"},"userId":"` + teamPerson + `"}`},
		"create team": {[]string{"team", "create", teamOrganization, "개발"}, `{"teamId":"grp_01ARZ3NDEKTSV4RRFFQ69G5FAX"}`, "Made team " + teamOrganization + `/grp_01ARZ3NDEKTSV4RRFFQ69G5FAX "개발"`,
			`{"op":"createTeam","organizationId":"` + teamOrganization + `","name":"개발"}`},
		"rename team": {[]string{"team", "rename", team, "Platform"}, `{}`, "Named team " + team + ` "Platform"`,
			`{"op":"renameTeam","organizationId":"` + teamOrganization + `","teamId":"` + teamID + `","name":"Platform"}`},
		"delete team": {[]string{"team", "delete", team}, `{}`, "Deleted team " + team,
			`{"op":"deleteTeam","organizationId":"` + teamOrganization + `","teamId":"` + teamID + `"}`},
		"add to team": {[]string{"team", "add-person", team, teamPerson}, `{}`, "Added " + teamPerson + " to team " + team,
			`{"op":"addToTeam","organizationId":"` + teamOrganization + `","teamId":"` + teamID + `","userId":"` + teamPerson + `"}`},
		"remove from team": {[]string{"team", "remove-person", team, teamPerson}, `{}`, "Removed " + teamPerson + " from team " + team,
			`{"op":"removeFromTeam","organizationId":"` + teamOrganization + `","teamId":"` + teamID + `","userId":"` + teamPerson + `"}`},
		"give a team a vault": {[]string{"vault", "add-team", teamVault, teamID, "--role", "edit"}, `{}`, "Gave team " + teamID + " edit access to vault " + teamVault,
			`{"op":"giveTeamVault","vault":{"organizationId":"` + teamOrganization + `","vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"},"teamId":"` + teamID + `","role":"edit"}`},
		"take a vault from a team": {[]string{"vault", "remove-team", teamVault, teamID}, `{}`, "Removed team " + teamID + " from vault " + teamVault,
			`{"op":"takeTeamVault","vault":{"organizationId":"` + teamOrganization + `","vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"},"teamId":"` + teamID + `"}`},
	} {
		r, actions := organizationFixture(t, test.answer)
		code, out, message := runOrganizationFixture(t, r, test.args...)
		if code != 0 || !strings.Contains(out, test.output) || len(actions.forgotten) != 1 {
			t.Errorf("%s: %d %s %s", name, code, out, message)
			continue
		}
		intent := actions.intents[actions.requests[0].ID]
		sent, _ := json.Marshal(intent.OrganizationActions)
		if string(sent) != "["+test.want+"]" || intent.ExecutionTTLSeconds != 3600 || intent.ApprovalTTLSeconds != 900 {
			t.Errorf("%s sent %s", name, sent)
		}
		if view, _ := json.Marshal(mapActionRequestView(actions.requests[0], intent)); !strings.Contains(string(view), `"organizationActions"`) {
			t.Errorf("%s view: %s", name, view)
		}
	}
}

func TestOrganizationMoveChoosesAFreshID(t *testing.T) {
	r, actions := organizationFixture(t, `{}`)
	personal := actionintent.VaultReference{OrganizationID: personalOrg, VaultID: personalVaultID}
	code, out, message := runOrganizationFixture(t, r, "move", shareItem, "--revision", "4", "--from", "personal", "--to", otherTeamVault)
	if code != 0 || !strings.Contains(out, "Moved item "+shareItem+" to vault "+otherTeamVault) {
		t.Fatal(code, out, message)
	}
	moved := actions.intents[actions.requests[0].ID].OrganizationActions[0]
	if *moved.Vault != personal || moved.Target.String() != otherTeamVault || *moved.NewItemID == *moved.ItemID || !strings.Contains(out, *moved.NewItemID) {
		t.Fatalf("moved %+v", moved)
	}
	if code, _, message = runOrganizationFixture(t, r, "move", teamItem, "--revision", "1", "--from", teamVault, "--to", "personal"); code != 0 {
		t.Fatal(message)
	}
	if moved = actions.intents[actions.requests[1].ID].OrganizationActions[0]; *moved.Target != personal {
		t.Fatalf("moved %+v", moved)
	}

	// None of these reaches the owner.
	for want, args := range map[string][]string{
		"is at revision 4":      {"move", shareItem, "--revision", "3", "--from", "personal", "--to", teamVault},
		"was not found":         {"move", teamItem, "--revision", "3", "--from", "personal", "--to", teamVault},
		"different vaults":      {"move", shareItem, "--revision", "4", "--from", "personal", "--to", personal.String()},
		"Personal organization": {"vault", "create", personalOrg, "Name"},
		"use `c6s item`":        {"vault", "rename", personal.String(), "Name"},
	} {
		if code, out, message := runOrganizationFixture(t, r, args...); code != 1 || out != "" || !strings.Contains(message, want) {
			t.Errorf("%v: %d %s", args, code, message)
		}
	}
	if len(actions.requests) != 2 {
		t.Fatal("a refused command still made a request")
	}
}

func TestOrganizationRequestFailuresSayWhatMayBeDone(t *testing.T) {
	// The answer of another action is not shown as this one's.
	r, _ := organizationFixture(t, `{"vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"}`)
	if code, out, message := runOrganizationFixture(t, r, "vault", "remove-person", teamVault, teamPerson); code != 1 || out != "" || !strings.Contains(message, "did what was asked") {
		t.Fatal(code, out, message)
	}
	for state, want := range map[string]string{"rejected": organizationRejected, "expired": organizationChangesMayRemain} {
		r, actions := organizationFixture(t, `{}`)
		r.actions = &decidingActions{lifecycleActions: lifecycleActions{intents: actions.intents}, state: state}
		if code, out, message := runOrganizationFixture(t, r, "vault", "remove-person", teamVault, teamPerson); code != 1 || out != "" || !strings.Contains(message, want) {
			t.Error(state, code, out, message)
		}
	}
}

func TestOrganizationInvalidUsageFailsBeforeCredentials(t *testing.T) {
	for _, args := range [][]string{
		{"org", "vault", "add-person"}, {"org", "vault", "list", "Synthetic"}, {"org", "vault", "create", teamOrganization}, {"org", "vault", "create", teamOrganization, " x"},
		{"org", "vault", "rename", "personal", "x"}, {"org", "vault", "rename", teamOrganization, "x"}, {"org", "vault", "remove-person", teamVault, "person@example.com"},
		{"org", "team", "list"}, {"org", "team", "list", teamVault}, {"org", "team", "create", teamOrganization}, {"org", "team", "rename", teamID, "x"}, {"org", "team", "delete", team, "x"},
		{"org", "team", "add-person", team, "person@example.com"}, {"org", "team", "invite", team}, {"org", "team", "create", teamOrganization, "x", "--role", "view"},
		{"org", "vault", "add-team", teamVault, teamID}, {"org", "vault", "add-team", teamVault, teamID, "--role", "owner"}, {"org", "vault", "remove-team", teamVault, team},
		{"org", "item", "create", teamVault, "--title", "x", "--kind", "login"},
		{"item", "list", "--remote", "--vault", teamOrganization}, {"item", "create", "--remote", "--vault", "personal", "--title", "x", "--kind", "login"}, {"item", "inspect", teamOrganization + "/" + teamItem, "--remote"},
		{"item", "move", teamItem, "--revision", "1", "--from", teamVault}, {"item", "move", teamItem, "--revision", "1", "--from", teamVault, "--to", teamVault}, {"item", "move", "x", "--revision", "1", "--from", teamVault, "--to", "personal"},
		{"org", "result"}, {"org", "result", teamItem},
	} {
		var out, stderr bytes.Buffer
		if code := Run(args, &out, &stderr, "test"); code != 2 || out.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("%v: %d %s", args, code, stderr.String())
		}
	}
}
