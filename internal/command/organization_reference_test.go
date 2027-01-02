package command

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

// organizationVaults is a Personal vault with teamVault beside it.
type organizationVaults struct {
	inputVaultFixture
	team []typedvault.ItemMetadata
	err  error
}

func (v organizationVaults) OrganizationItemMetadata(_ context.Context, _ account.Profile, _ string, vault actionintent.VaultReference, _ []string) ([]typedvault.ItemMetadata, error) {
	if v.err != nil || vault.String() != teamVault {
		return nil, cmp.Or(v.err, error(remote.ErrOrganizationVaultMissing))
	}
	return v.team, nil
}

func (v organizationVaults) OrganizationItems(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference) ([]typedvault.ItemMetadata, error) {
	return v.OrganizationItemMetadata(ctx, profile, token, vault, nil)
}

func teamItems() []typedvault.ItemMetadata {
	items := fieldFixture(teamItem, "password", "concealed", "reference_only", 4)
	items[0].Fields[0].Label = "Password"
	items[0].Fields = append(items[0].Fields, typedvault.FieldMetadata{ID: "otp", Label: "Code", Kind: "totp_seed", Sensitivity: "secret", AgentPolicy: "never_agent"})
	return items
}

func TestOrganizationItemsInProcessRequests(t *testing.T) {
	intent, vault := syntheticInput()
	const mine = "itm_synthetic:fld_synthetic:1:C6S_SYNTHETIC_SHORT"
	create := func(injections ...string) (int, *lifecycleActions, string) {
		actions := &lifecycleActions{intents: map[string]actionintent.Intent{}}
		args := []string{"--summary", intent.Summary, "--json"}
		for _, injection := range injections {
			args = append(args, "--inject", injection)
		}
		args = append(args, "--", "/usr/bin/true")
		if runtime.GOOS == "windows" {
			args[len(args)-1] = os.Args[0]
		}
		var out, stderr bytes.Buffer
		code := createActionRequest(context.Background(), args, &out, &stderr, account.Profile{OrganizationID: personalOrg}, "synthetic", vault, actions)
		return code, actions, out.String() + stderr.String()
	}
	code, actions, out := create(teamVault+"/"+teamItem+":password:4:TEAM", mine)
	var view actionRequestView
	if code != 0 || len(actions.requests) != 1 || json.Unmarshal([]byte(out), &view) != nil || len(view.SecretBindings) != 2 {
		t.Fatalf("code %d: %s", code, out)
	}
	if team := view.SecretBindings[0]; team.Vault == nil || team.Vault.String() != teamVault || team.ItemID != teamItem || team.Revision != 4 || view.SecretBindings[1].Vault != nil {
		t.Fatalf("bindings = %+v", view.SecretBindings)
	}
	for name, injection := range map[string]string{
		"Personal organization": personalOrg + "/" + personalVaultID + "/" + teamItem + ":password:4:TEAM",
		"no vault":              teamOrganization + "/" + teamItem + ":password:4:TEAM",
		"bad item":              teamVault + "/itm_short:password:4:TEAM",
	} {
		if code, actions, out := create(injection, mine); code != 2 || len(actions.requests) != 0 {
			t.Errorf("%s: code %d: %s", name, code, out)
		}
	}
}

func TestOrganizationReferencesAreCheckedBeforeAsking(t *testing.T) {
	run := func(vault organizationVaults, injection string) (int, int, string) {
		actions := &lifecycleActions{intents: map[string]actionintent.Intent{}}
		executable := "/usr/bin/true"
		if runtime.GOOS == "windows" {
			executable = os.Args[0]
		}
		var out, stderr bytes.Buffer
		code := createActionRequest(context.Background(), []string{"--summary", "Synthetic", "--inject", injection, "--", executable}, &out, &stderr, account.Profile{OrganizationID: personalOrg}, "synthetic", vault, actions)
		return code, len(actions.requests), stderr.String()
	}
	vault := organizationVaults{inputVaultFixture: inputVaultFixture{reads: new(int)}, team: teamItems()}
	path := teamVault + "/" + teamItem
	if code, asked, message := run(vault, path+":password:4:TEAM"); code != 0 || asked != 1 {
		t.Fatal(code, message)
	}
	for want, injection := range map[string]string{
		"request_item_revision_unavailable": path + ":password:3:TEAM",
		"request_field_unavailable":         path + ":missing:4:TEAM",
		"request_input_use_invalid":         path + ":otp:4:TEAM",
		"no access to it":                   otherTeamVault + "/" + teamItem + ":password:4:TEAM",
	} {
		if code, asked, message := run(vault, injection); code == 0 || asked != 0 || !strings.Contains(message, want) {
			t.Errorf("%s: code %d: %s", injection, code, message)
		}
	}
}

func TestOTPSessionOfAnOrganizationItem(t *testing.T) {
	run := func(vault organizationVaults, args ...string) (int, *otpSessionActions, string) {
		actions, profiles, tokens := otpSessionFixture(t)
		actions.requests = nil
		vault.reads = new(int)
		var out, stderr bytes.Buffer
		code := runOTPSession(append([]string{"session"}, args...), &out, &stderr, profiles, tokens, vault, actions, requestsettings.Builtin())
		return code, actions, out.String() + stderr.String()
	}
	path := teamVault + "/" + teamItem
	readable, unreadable := organizationVaults{team: teamItems()}, organizationVaults{err: remote.ErrNoOrganizationKey}
	for _, test := range []struct {
		vault organizationVaults
		args  []string
	}{
		{readable, []string{path, "--json"}},
		{readable, []string{path, "--field", "otp", "--revision", "4", "--json"}},
		// The iPhone alone checks what this CLI can't read yet.
		{unreadable, []string{path, "--field", "otp", "--revision", "4", "--json"}},
	} {
		code, actions, out := run(test.vault, test.args...)
		var view actionRequestView
		if code != 0 || len(actions.requests) != 1 || json.Unmarshal([]byte(out), &view) != nil || view.OTPSession == nil ||
			actionintent.ItemPath(view.OTPSession.Vault, view.OTPSession.ItemID) != path || view.OTPSession.FieldID != "otp" || view.OTPSession.Revision != 4 {
			t.Fatalf("%v: code %d: %s", test.args, code, out)
		}
	}
	for want, args := range map[string][]string{"revision 4": {path, "--revision", "3"}, "No matching": {path, "--field", "missing"}} {
		if code, actions, out := run(readable, args...); code != 1 || len(actions.requests) != 0 || !strings.Contains(out, want) {
			t.Errorf("%v: code %d: %s", args, code, out)
		}
	}
	if code, actions, out := run(unreadable, path); code != 1 || len(actions.requests) != 0 || !strings.Contains(out, "on your iPhone once") {
		t.Errorf("unreadable: code %d: %s", code, out)
	}
	for _, args := range [][]string{{path, "--revision", "18446744073709551616"}, {path, "--revision", "0"}, {lifecycleItem, "--revision", "3"}, {path, "--field", "", "--revision", "3"}} {
		if code, actions, out := run(readable, args...); code != 2 || len(actions.requests) != 0 || !strings.Contains(out, "otp session") {
			t.Errorf("%v: code %d: %s", args, code, out)
		}
	}
}
