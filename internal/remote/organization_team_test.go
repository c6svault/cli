package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"testing"

	"github.com/c6svault/cli/internal/actionintent"
)

type directoryHTTP struct {
	HTTPClient
	status int
	body   any
}

func (h *directoryHTTP) Do(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.Path != "/v1/organizations/"+teamListOrganization+"/directory" || r.URL.RawQuery != "basis=0" {
		return nil, errors.New("unexpected request")
	}
	body, err := json.Marshal(h.body)
	return &http.Response{StatusCode: h.status, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, err
}

const teamListOrganization = "org_01ARZ3NDEKTSV4RRFFQ69G5FAW"

func TestOrganizationTeamsReadTheSharedDocuments(t *testing.T) {
	var fixture struct {
		Directories        []string `json:"directories"`
		VaultGroups        string   `json:"vaultGroups"`
		RefusedDirectories []struct {
			Name      string `json:"name"`
			Directory string `json:"directory"`
		} `json:"refusedDirectories"`
		RefusedVaultGroups []struct {
			Name        string `json:"name"`
			VaultGroups string `json:"vaultGroups"`
		} `json:"refusedVaultGroups"`
	}
	raw, err := os.ReadFile("testdata/organization-group-documents-v1.json")
	if err != nil || json.Unmarshal(raw, &fixture) != nil || len(fixture.Directories) != 3 || len(fixture.RefusedDirectories) == 0 || len(fixture.RefusedVaultGroups) == 0 {
		t.Fatal("read fixture", err)
	}
	decode := func(text string) []byte {
		value, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	vault := actionintent.VaultReference{OrganizationID: teamListOrganization, VaultID: "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAX"}
	for _, document := range fixture.Directories {
		if _, ok := parseDirectory(decode(document), teamListOrganization); !ok {
			t.Error("refused a directory")
		}
	}
	for _, refused := range fixture.RefusedDirectories {
		if _, ok := parseDirectory(decode(refused.Directory), teamListOrganization); ok {
			t.Error("accepted", refused.Name)
		}
	}
	for _, refused := range fixture.RefusedVaultGroups {
		if _, ok := parseVaultGroups(decode(refused.VaultGroups), vault); ok {
			t.Error("accepted", refused.Name)
		}
	}
	if _, ok := parseDirectory(decode(fixture.Directories[0]), vault.VaultID); ok {
		t.Error("accepted the list of another organization")
	}

	service, _, profile, token, _ := organizationVaultFixture(t)
	published := func(document, vaultID string) map[string]any {
		value := map[string]any{"document": base64.RawURLEncoding.EncodeToString(decode(document)), "signature": "AA", "signerKey": "AA"}
		if vaultID != "" {
			value["vaultId"] = vaultID
		}
		return value
	}
	member := func(id string, left bool) map[string]any {
		return map[string]any{"userId": id, "role": "member", "left": left}
	}
	h := &directoryHTTP{status: 200}
	service.http = h
	read := func(members ...any) (OrganizationTeams, error) {
		h.body = map[string]any{"chain": []any{published(fixture.Directories[1], ""), published(fixture.Directories[2], "")}, "members": members,
			"vaults":  []any{published(fixture.VaultGroups, vault.VaultID)},
			"waiting": []any{map[string]any{"vaultId": vault.VaultID, "userId": "usr_bob", "role": "view", "managers": []string{"usr_alice"}}}}
		return service.OrganizationTeams(context.Background(), profile, token, teamListOrganization)
	}
	first, second := "grp_01ARZ3NDEKTSV4RRFFQ69G5FA1", "grp_01ARZ3NDEKTSV4RRFFQ69G5FA2"
	want := OrganizationTeams{
		Teams: []OrganizationTeam{{first, "개발", []string{"usr_alice", "usr_bob"}, []OrganizationTeamVault{{vault.VaultID, "view"}}},
			{second, "Finance", []string{"usr_bob"}, []OrganizationTeamVault{{vault.VaultID, "edit"}}}},
		People: []OrganizationTeamPerson{{"usr_alice", "Alice Kim"}, {"usr_bob", "Bob Park"}},
	}
	if teams, err := read(member("usr_alice", false), member("usr_bob", false)); err != nil || !reflect.DeepEqual(teams, want) {
		t.Fatalf("%+v %v", teams, err)
	}
	// Someone who came back is listed but in no team, and someone who is gone is neither.
	want.Teams[0].UserIDs, want.Teams[1].UserIDs = []string{"usr_alice"}, []string{}
	if teams, err := read(member("usr_alice", false), member("usr_bob", true)); err != nil || !reflect.DeepEqual(teams, want) {
		t.Fatalf("%+v %v", teams, err)
	}
	want.People = want.People[:1]
	if teams, err := read(member("usr_alice", false)); err != nil || !reflect.DeepEqual(teams, want) {
		t.Fatalf("%+v %v", teams, err)
	}

	h.body = map[string]any{"chain": []any{}, "members": []any{member("usr_alice", false)}, "vaults": []any{}, "waiting": []any{}}
	if teams, err := service.OrganizationTeams(context.Background(), profile, token, teamListOrganization); err != nil || len(teams.Teams)+len(teams.People) != 0 {
		t.Fatal(teams, err)
	}
	h.status = 404
	if _, err := service.OrganizationTeams(context.Background(), profile, token, teamListOrganization); !errors.Is(err, ErrOrganizationTeamsMissing) {
		t.Fatal(err)
	}
	if _, err := service.OrganizationTeams(context.Background(), profile, token, profile.OrganizationID); !errors.Is(err, ErrPersonalOrganizationTeams) {
		t.Fatal(err)
	}
}
