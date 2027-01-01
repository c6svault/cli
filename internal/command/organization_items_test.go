package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
)

// organizationItemsFixture is the service behind teamVault.
type organizationItemsFixture struct {
	organizationVaults
	changes  []actionintent.ItemChange
	deleted  string
	writeErr error
}

func (f *organizationItemsFixture) ApplyOrganizationChanges(_ context.Context, _ account.Profile, _ string, vault actionintent.VaultReference, changes []actionintent.ItemChange) (int, error) {
	if vault.String() != teamVault || f.writeErr != nil {
		return 0, f.writeErr
	}
	f.changes = changes
	return len(changes), nil
}

func (f *organizationItemsFixture) DeleteOrganizationItem(_ context.Context, _ account.Profile, _ string, vault actionintent.VaultReference, itemID string, revision uint64) error {
	if f.writeErr == nil {
		f.deleted = actionintent.ItemPath(&vault, itemID)
	}
	return f.writeErr
}

// runOrganizationItem does what Run does after it opened the stores.
func runOrganizationItem(t *testing.T, service *organizationItemsFixture, stdin string, args ...string) (int, string, string) {
	t.Helper()
	runtime, actions := itemChangeFixture(t, "approved", false)
	vault, rest, err := takeItemVault(args)
	if err != nil || vault == nil {
		t.Fatal(args, err)
	}
	runtime.vault = organizationItemVault{service, *vault}
	var out, stderr bytes.Buffer
	code, handled := runtime.runItemChange(rest, strings.NewReader(stdin), &out, &stderr)
	if !handled {
		code = runRemoteItemsWithInput(rest, strings.NewReader(stdin), &out, &stderr, runtime.profiles, runtime.tokens, organizationItemVault{service, *vault})
	}
	if len(actions.requests) != 0 {
		t.Errorf("%v asked for an approval", args)
	}
	return code, out.String(), stderr.String()
}

func TestOrganizationItemCommandsNeedNoApproval(t *testing.T) {
	path := teamVault + "/" + teamItem
	for name, test := range map[string]struct {
		args   []string
		stdin  string
		output string
		check  func(*organizationItemsFixture) bool
	}{
		"list":    {[]string{"list", "--remote", "--vault", teamVault}, "", path, nil},
		"states":  {[]string{"list", "--remote", "--vault", teamVault, "--group-state"}, "", path, nil},
		"inspect": {[]string{"inspect", "--remote", path}, "", "ID: " + path, nil},
		"delete":  {[]string{"delete", path, "--remote", "--yes"}, "", "Deleted remote item " + path, func(f *organizationItemsFixture) bool { return f.deleted == path }},
		"create": {[]string{"create", "--remote", "--vault", teamVault, "--title", "New", "--kind", "login"}, "", "Created remote item " + teamVault + "/itm_", func(f *organizationItemsFixture) bool {
			return f.changes[0].Op == "create" && *f.changes[0].Title == "New"
		}},
		"edit": {[]string{"edit", path, "--remote", "--title", "Renamed"}, "", "Updated remote item " + path + " at revision 5", func(f *organizationItemsFixture) bool {
			return *f.changes[0].Title == "Renamed" && *f.changes[0].Revision == 4
		}},
		"set": {[]string{"set", path, "--remote", "--field", "password", "--value-stdin"}, changedValue, "Updated remote item " + path, func(f *organizationItemsFixture) bool {
			return f.changes[0].ItemID == teamItem && *f.changes[0].Fields[0].Value == changedValue
		}},
		"policy": {[]string{"policy", path, "--remote", "--field", "password", "--agent-policy", "approved_injection"}, "", "Updated remote item " + path, func(f *organizationItemsFixture) bool {
			return *f.changes[0].Fields[0].AgentPolicy == "approved_injection"
		}},
		"change": {[]string{"change", "--remote", "--vault", teamVault, "--input-stdin"}, `{"changes":[{"itemId":"` + teamItem + `","fields":[{"label":"Port","kind":"text","value":"` + changedValue + `"}]},{"title":"Two","kind":"login"}]}`, "Created remote item", func(f *organizationItemsFixture) bool {
			return len(f.changes) == 2
		}},
	} {
		service := &organizationItemsFixture{organizationVaults: organizationVaults{team: teamItems()}}
		code, out, message := runOrganizationItem(t, service, test.stdin, test.args...)
		if code != 0 || !strings.Contains(out, test.output) || strings.Contains(out+message, changedValue) || (test.check != nil && !test.check(service)) {
			t.Errorf("%s: %d %s %s", name, code, out, message)
		}
	}
}

func TestOrganizationItemFailuresAreExplained(t *testing.T) {
	path := teamVault + "/" + teamItem
	unreadable := &organizationItemsFixture{organizationVaults: organizationVaults{err: remote.ErrNoOrganizationKey}}
	for _, args := range [][]string{{"list", "--remote", "--vault", teamVault}, {"list", "--remote", "--ungrouped", "--vault", teamVault}, {"inspect", path, "--remote"}, {"edit", path, "--remote", "--title", "x"}, {"delete", path, "--remote", "--yes"}} {
		if code, out, message := runOrganizationItem(t, unreadable, "", args...); code != 1 || out != "" || !strings.Contains(message, "on your iPhone once") {
			t.Errorf("%v: %d %s", args, code, message)
		}
	}
	for want, err := range map[string]error{
		"does not allow changes": &remote.UnsealedChangeError{ItemID: teamItem, Err: remote.ErrOrganizationVaultRole},
		"changed meanwhile":      remote.ErrOrganizationItemChanged,
		"new key meanwhile":      remote.ErrOrganizationKeyChanged,
	} {
		service := &organizationItemsFixture{organizationVaults: organizationVaults{team: teamItems()}, writeErr: err}
		if code, out, message := runOrganizationItem(t, service, "", "edit", path, "--remote", "--title", "x"); code != 1 || out != "" || !strings.Contains(message, want) {
			t.Errorf("%v: %d %s", err, code, message)
		}
	}
}

type organizationVaultsFixture struct {
	organizationReaderStub
	vaults map[string][]remote.OrganizationVault
}

type organizationReaderStub struct{ organizations []remote.OrganizationSummary }

func (f organizationReaderStub) List(context.Context, account.Profile, string) ([]remote.OrganizationSummary, error) {
	return f.organizations, nil
}

func (organizationReaderStub) Members(context.Context, account.Profile, string, string) ([]remote.OrganizationMembership, error) {
	return nil, errors.New("unexpected synthetic member read")
}

func (f organizationVaultsFixture) OrganizationVaults(_ context.Context, _ account.Profile, _, organizationID string) ([]remote.OrganizationVault, error) {
	return f.vaults[organizationID], nil
}

func TestOrganizationVaultListIsQuotedAndNeedsNoApproval(t *testing.T) {
	runtime, _ := itemChangeFixture(t, "approved", false)
	name := "Bad \x1b[31m"
	fixture := organizationVaultsFixture{organizationReaderStub{[]remote.OrganizationSummary{
		{ID: personalOrg, Kind: "personal", Role: "owner", CreatedAt: time.Now(), UpdatedAt: time.Now()}, {ID: teamOrganization, Kind: "team", Name: "개발", Role: "member"}}},
		map[string][]remote.OrganizationVault{teamOrganization: {
			{ID: strings.TrimPrefix(teamVault, teamOrganization+"/"), Name: &name, Role: "manage", Readable: true, People: []remote.OrganizationPerson{{UserID: teamPerson, Role: "view", DirectRole: "view"}, {UserID: otherTeamPerson, Role: "edit"}}},
			{ID: strings.TrimPrefix(otherTeamVault, teamOrganization+"/"), Role: "edit"},
		}}}
	run := func(args ...string) (int, string, string) {
		var out, stderr bytes.Buffer
		code := runOrganizationVaultList(args, &out, &stderr, runtime.profiles, runtime.tokens, fixture, fixture)
		return code, out.String(), stderr.String()
	}
	code, out, message := run()
	if code != 0 || strings.Contains(out, "\x1b") || strings.Contains(out, personalOrg) {
		t.Fatal(code, out, message)
	}
	for _, line := range []string{teamOrganization + `  "개발"`, "  " + teamVault + `  manage  "Bad \x1b[31m"`, "    person " + teamPerson + "  view\n", "    person " + otherTeamPerson + "  edit  through a team\n", "  " + otherTeamVault + "  edit  (open this vault in c6s"} {
		if !strings.Contains(out, line) {
			t.Errorf("missing %q in\n%s", line, out)
		}
	}
	var listed struct {
		Organizations []struct {
			ID     string
			Vaults []struct {
				ID, Role string
				Readable bool
			}
		}
	}
	if code, out, _ = run(teamOrganization, "--json"); code != 0 || json.Unmarshal([]byte(out), &listed) != nil || len(listed.Organizations) != 1 || len(listed.Organizations[0].Vaults) != 2 || listed.Organizations[0].Vaults[1].Readable {
		t.Fatal(code, out)
	}
	if code, out, message = run(personalOrg); code != 1 || out != "" || !strings.Contains(message, "org list") {
		t.Fatal(code, out, message)
	}
	if text := describeOrganizationVaults([]listedOrganization{{teamOrganization, "x", []remote.OrganizationVault{{ID: "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV", Role: "manage", Readable: true, People: []remote.OrganizationPerson{{UserID: teamPerson, Role: "view"}}}}}}); strings.Contains(text, "through a team") {
		t.Fatal("a server without teams", text)
	}
	if text := describeOrganizationVaults([]listedOrganization{{teamOrganization, "x", []remote.OrganizationVault{{ID: "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV", Role: "view", Readable: true}}}}); !strings.Contains(text, "Everyone") || strings.Contains(text, "only you") {
		t.Fatal(text)
	}
	own := remote.OrganizationVault{ID: "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAW", Role: "manage", Readable: true, Employee: true}
	if text := describeOrganizationVaults([]listedOrganization{{teamOrganization, "x", []remote.OrganizationVault{own, {ID: "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV", Role: "edit", Readable: true}}}}); !strings.Contains(text, "manage  Employee  only you\n") || !strings.Contains(text, "edit  Everyone\n") {
		t.Fatal(text)
	}
}
