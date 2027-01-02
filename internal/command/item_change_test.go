package command

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

// decidingActions answers each new request the way an owner would.
type decidingActions struct {
	lifecycleActions
	state string
}

func (a *decidingActions) List(ctx context.Context, p account.Profile, token, state string) ([]remote.ActionRequest, error) {
	requests, err := a.lifecycleActions.List(ctx, p, token, state)
	for index := range requests {
		requests[index].State = a.state
	}
	return requests, err
}

type rootlessVault struct {
	inputVaultFixture
	rootless bool
	direct   *directWrites
	// converted is a vault of RFC 0025, whose changes go to direct as they are.
	converted bool
}

// directWrites stands in for a vault whose write key an app has published.
type directWrites struct {
	items   []typedvault.Item
	changes []actionintent.ItemChange
	saved   int
	err     error
}

func (v rootlessVault) Converted(string) (bool, error) { return v.converted, nil }

func (v rootlessVault) ApplyChanges(_ context.Context, _ account.Profile, _ string, changes []actionintent.ItemChange) (int, error) {
	if v.direct == nil {
		return 0, remote.ErrNoWriteKey
	}
	v.direct.changes = changes
	if v.direct.err != nil {
		return v.direct.saved, v.direct.err
	}
	return len(changes), nil
}

func (v rootlessVault) PutDirect(_ context.Context, _ account.Profile, _ string, items []typedvault.Item) (int, error) {
	if v.direct == nil {
		return 0, remote.ErrNoWriteKey
	}
	v.direct.items = items
	if v.direct.err != nil {
		return v.direct.saved, v.direct.err
	}
	return len(items), nil
}

func (v rootlessVault) Status(string) (remote.VaultConnection, error) {
	return remote.VaultConnection{Connected: true, VaultID: "vlt_test", DeviceID: "dev_test", Rootless: v.rootless}, nil
}

func itemChangeFixture(t *testing.T, state string, rootless bool) (itemChangeRuntime, *decidingActions) {
	t.Helper()
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	p, err := profiles.Upsert("https://c6s.example.invalid", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	items := []typedvault.ItemMetadata{{
		Summary: typedvault.Summary{ID: lifecycleItem, Title: "Database", Kind: "database", Revision: 4}, GroupState: typedvault.GroupAssigned,
		Fields: []typedvault.FieldMetadata{
			{ID: "password", Label: "Password", Kind: "concealed", Sensitivity: "secret", AgentPolicy: "reference_only"},
			{ID: "code", Label: "Code", Kind: "totp_seed", Sensitivity: "secret", AgentPolicy: "never_agent"},
			{ID: "group", Label: "Group", Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent", Group: true},
		},
	}}
	actions := &decidingActions{lifecycleActions: lifecycleActions{intents: map[string]actionintent.Intent{}}, state: state}
	var sleeps []time.Duration
	return itemChangeRuntime{profiles: profiles, tokens: &remotePolicyTokenStore{values: map[string][]byte{p.ID: []byte("synthetic token")}},
		vault: rootlessVault{inputVaultFixture{items: items, reads: new(int)}, rootless, nil, false}, actions: actions,
		defaults: requestsettings.Builtin(), wait: instantApprovalRuntime(t, &sleeps), random: rand.Reader}, actions
}

const changedValue = "synthetic-new-protected-value"

func TestRootlessItemCommandsAskForApproval(t *testing.T) {
	for name, test := range map[string]struct {
		args  []string
		stdin string
		check func(actionintent.ItemChange) bool
	}{
		"set": {[]string{"set", lifecycleItem, "--remote", "--field", "password", "--value-stdin"}, changedValue, func(c actionintent.ItemChange) bool {
			return len(c.Fields) == 1 && c.Fields[0].ID == "password" && *c.Fields[0].Value == changedValue && c.Fields[0].Label == nil && c.Fields[0].Kind == nil
		}},
		"set new field": {[]string{"set", lifecycleItem, "--remote", "--field", "Port", "--kind", "text", "--create-field", "--value-stdin"}, "5432", func(c actionintent.ItemChange) bool {
			return *c.Fields[0].Label == "Port" && *c.Fields[0].Kind == "text" && strings.HasPrefix(c.Fields[0].ID, "fld_")
		}},
		"edit": {[]string{"edit", lifecycleItem, "--remote", "--title", "Renamed", "--kind", "database"}, "", func(c actionintent.ItemChange) bool {
			return *c.Title == "Renamed" && c.Kind == nil && c.Fields == nil
		}},
		"policy": {[]string{"policy", lifecycleItem, "--remote", "--field", "Password", "--agent-policy", "approved_injection"}, "", func(c actionintent.ItemChange) bool {
			return *c.Fields[0].AgentPolicy == "approved_injection" && c.Fields[0].Value == nil
		}},
		"create": {[]string{"create", "--remote", "--yes", "--title", "New", "--kind", "login"}, "", func(c actionintent.ItemChange) bool {
			return c.Op == "create" && c.Revision == nil && c.ItemID != lifecycleItem
		}},
	} {
		t.Run(name, func(t *testing.T) {
			runtime, actions := itemChangeFixture(t, "approved", true)
			var out, stderr bytes.Buffer
			if code, handled := runtime.runItemChange(append(test.args, "--json"), strings.NewReader(test.stdin), &out, &stderr); !handled || code != 0 {
				t.Fatal(handled, code, stderr.String())
			}
			var result itemChangeResult
			if json.Unmarshal(out.Bytes(), &result) != nil || result.State != "approved" || len(result.Items) != 1 || !result.Items[0].Changed {
				t.Fatal(out.String())
			}
			intent := actions.intents[result.RequestID]
			if len(intent.Changes) != 1 || !test.check(intent.Changes[0]) || result.Items[0].Revision != intent.Changes[0].ResultRevision() || result.Items[0].ID != intent.Changes[0].ItemID {
				t.Fatalf("unexpected change: %+v", result)
			}
			view, _ := json.Marshal(mapActionRequestView(actions.requests[0], intent))
			if strings.Contains(out.String()+stderr.String()+string(view), changedValue) {
				t.Fatal("a new value was printed")
			}
		})
	}
}

func TestItemChangeBatchIsOneRequest(t *testing.T) {
	runtime, actions := itemChangeFixture(t, "pending", false)
	input := `{"changes":[{"title":"New","kind":"login","group":"Work","fields":[{"label":"Password","kind":"concealed","value":"` + changedValue + `"}]},
		{"itemId":"` + lifecycleItem + `","revision":4,"fields":[{"field":"code","label":"One-time code"}]}]}`
	var out, stderr bytes.Buffer
	if code, handled := runtime.runItemChange([]string{"change", "--remote", "--input-stdin", "--no-wait"}, strings.NewReader(input), &out, &stderr); !handled || code != 0 {
		t.Fatal(stderr.String())
	}
	if len(actions.requests) != 1 || len(actions.intents[actions.requests[0].ID].Changes) != 2 || !strings.Contains(out.String(), "Nothing changes before that") {
		t.Fatal(out.String())
	}
}

func TestItemChangeStopsBeforeAsking(t *testing.T) {
	change := func(members string) string { return `{"changes":[{"itemId":"` + lifecycleItem + `",` + members + `}]}` }
	for name, input := range map[string]string{
		"not JSON":            changedValue,
		"unknown member":      `{"changes":[],"approve":true}`,
		"no changes":          `{"changes":[]}`,
		"unknown item":        `{"changes":[{"itemId":"itm_other","title":"x"}]}`,
		"stale revision":      change(`"revision":3,"title":"x"`),
		"unknown field":       change(`"fields":[{"field":"nope","value":"` + changedValue + `"}]`),
		"incomplete field":    change(`"fields":[{"label":"x","value":"` + changedValue + `"}]`),
		"group field":         change(`"fields":[{"field":"group","value":"x"}]`),
		"assigned group":      change(`"group":"Other"`),
		"usable seed":         change(`"fields":[{"field":"code","agentPolicy":"approved_injection"}]`),
		"invalid seed":        change(`"fields":[{"field":"code","value":"` + changedValue + `"}]`),
		"one field twice":     change(`"fields":[{"field":"password","value":"a"},{"field":"Password","value":"b"}]`),
		"new item without ID": `{"changes":[{"title":"x"}]}`,
		"too large":           change(`"fields":[{"field":"password","value":"` + strings.Repeat("a", 65_000) + `"},{"label":"b","kind":"text","value":"` + strings.Repeat("a", 1_000) + `"}]`),
	} {
		runtime, actions := itemChangeFixture(t, "approved", true)
		var out, stderr bytes.Buffer
		code, handled := runtime.runItemChange([]string{"change", "--remote", "--input-stdin"}, strings.NewReader(input), &out, &stderr)
		if !handled || code == 0 || len(actions.requests) != 0 || strings.Contains(stderr.String(), changedValue) {
			t.Errorf("%s: code=%d requests=%d %s", name, code, len(actions.requests), stderr.String())
		}
	}
}

func TestItemChangeLimitComesBeforeReading(t *testing.T) {
	change := `{"itemId":"` + lifecycleItem + `","title":"x"}`
	for _, changes := range []string{"", change + strings.Repeat(","+change, 8)} {
		runtime, _ := itemChangeFixture(t, "approved", true)
		var out, stderr bytes.Buffer
		code, _ := runtime.runItemChange([]string{"change", "--remote", "--input-stdin"}, strings.NewReader(`{"changes":[`+changes+`]}`), &out, &stderr)
		if reads := *runtime.vault.(rootlessVault).reads; code == 0 || reads != 0 || !strings.Contains(stderr.String(), "1 to 8") {
			t.Fatal(code, reads, stderr.String())
		}
	}
}

func TestItemChangeOutcomes(t *testing.T) {
	runtime, actions := itemChangeFixture(t, "rejected", true)
	var out, stderr bytes.Buffer
	edit := []string{"edit", lifecycleItem, "--remote", "--title", "Renamed"}
	if code, _ := runtime.runItemChange(edit, nil, &out, &stderr); code != 1 || out.Len() != 0 {
		t.Fatal("a rejected change reported success", out.String())
	}
	if code, _ := runtime.runItemChange([]string{"edit", lifecycleItem, "--remote", "--title", "Database"}, nil, &out, &stderr); code != 0 || len(actions.requests) != 1 || !strings.Contains(out.String(), "Unchanged") {
		t.Fatal("an unchanged title asked for approval", out.String())
	}
	runtime, actions = itemChangeFixture(t, "approved", false)
	if _, handled := runtime.runItemChange(edit, nil, &out, &stderr); handled || len(actions.requests) != 0 {
		t.Fatal("a CLI that holds the root must keep writing directly")
	}
	if _, handled := runtime.runItemChange([]string{"delete", lifecycleItem, "--yes"}, nil, &out, &stderr); handled {
		t.Fatal("delete has no approval request")
	}
}

func TestConvertedVaultNeedsNoApprovalForChanges(t *testing.T) {
	edit := []string{"set", lifecycleItem, "--remote", "--field", "password", "--value-stdin", "--json"}
	run := func(direct *directWrites) (itemChangeResult, *decidingActions, string, int) {
		runtime, actions := itemChangeFixture(t, "approved", true)
		vault := runtime.vault.(rootlessVault)
		vault.converted, vault.direct = true, direct
		runtime.vault = vault
		var out, stderr bytes.Buffer
		code, handled := runtime.runItemChange(edit, strings.NewReader(changedValue), &out, &stderr)
		if !handled || strings.Contains(out.String()+stderr.String(), changedValue) {
			t.Fatal("not handled, or a new value was printed")
		}
		var result itemChangeResult
		if code == 0 && json.Unmarshal(out.Bytes(), &result) != nil {
			t.Fatal(out.String())
		}
		return result, actions, stderr.String(), code
	}
	direct := &directWrites{}
	if result, actions, stderr, code := run(direct); code != 0 || result.State != "saved" || len(actions.requests) != 0 || len(direct.changes) != 1 || direct.items != nil || result.Items[0].Revision != 5 {
		t.Fatal(result, code, stderr)
	}
	// Without the vault's key the owner decides, as before.
	if result, actions, stderr, code := run(nil); code != 0 || result.State != "approved" || len(actions.requests) != 1 {
		t.Fatal(result, code, stderr)
	}
	refused := &directWrites{err: &remote.UnsealedChangeError{ItemID: lifecycleItem, Err: typedvault.ErrValuesChanged}}
	if _, actions, stderr, code := run(refused); code != 1 || len(actions.requests) != 0 || !strings.Contains(stderr, lifecycleItem) || !strings.Contains(stderr, "Nothing was saved") {
		t.Fatal(code, stderr)
	}
}
