package command

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

// directFixture has one item with only plain and secret values, beside the usual one
// that also holds a two-factor setup key and a group.
func directFixture(t *testing.T) (itemChangeRuntime, *decidingActions, *directWrites) {
	t.Helper()
	runtime, actions := itemChangeFixture(t, "approved", true)
	vault := runtime.vault.(rootlessVault)
	vault.direct = &directWrites{}
	plain := typedvault.Item{ID: directItem, Title: "Server", Kind: "login", Revision: 2, Sections: []typedvault.Section{{ID: "sec_main", Fields: []typedvault.Field{
		{ID: "user", Label: "Username", Kind: "text", Sensitivity: "protected", AgentPolicy: "reference_only", Role: "username"},
		{ID: "password", Label: "Password", Kind: "concealed", Sensitivity: "secret", AgentPolicy: "never_agent", Role: "password"},
	}}}}
	vault.items = append(vault.items, plain.Metadata())
	runtime.vault = vault
	return runtime, actions, vault.direct
}

const directItem = "itm_01ARZ3NDEKTSV4RRFFQ69G5FB0"

func TestCompleteChangesAreSavedWithoutApproval(t *testing.T) {
	runtime, actions, direct := directFixture(t)
	input := `{"changes":[
		{"title":"New","kind":"login","group":"Work","fields":[{"label":"Password","kind":"concealed","value":"` + changedValue + `"},{"label":"Port","kind":"text","value":"","agentPolicy":"never_agent"}]},
		{"itemId":"` + directItem + `","revision":2,"fields":[{"field":"Username","value":"dana"},{"field":"password","value":"` + changedValue + `"}]}]}`
	var out, stderr bytes.Buffer
	if code, _ := runtime.runItemChange([]string{"change", "--remote", "--input-stdin", "--json"}, strings.NewReader(input), &out, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	var result itemChangeResult
	if json.Unmarshal(out.Bytes(), &result) != nil || result.State != "saved" || result.RequestID != "" || len(result.Items) != 2 || len(actions.requests) != 0 || len(direct.items) != 2 {
		t.Fatal(out.String())
	}
	created, replaced := direct.items[0], direct.items[1]
	fields := created.Fields()
	if created.ID != result.Items[0].ID || created.Revision != 1 || len(fields) != 3 || fields[0].Sensitivity != "secret" || fields[0].AgentPolicy != "reference_only" ||
		fields[1].Sensitivity != "protected" || fields[1].AgentPolicy != "never_agent" || fields[2].Role != typedvault.ItemGroupRole || fields[2].Value != "Work" {
		t.Fatalf("unexpected new item %+v", created)
	}
	fields = replaced.Fields()
	if replaced.ID != directItem || replaced.Title != "Server" || replaced.Revision != 3 || result.Items[1].Revision != 3 || fields[0].Value != "dana" || fields[0].Role != "username" ||
		fields[1].Value != changedValue || fields[1].AgentPolicy != "never_agent" {
		t.Fatalf("unexpected replacement %+v", replaced)
	}
	if strings.Contains(out.String()+stderr.String(), changedValue) {
		t.Fatal("a value was printed")
	}
}

func TestEverythingElseStillAsks(t *testing.T) {
	replace := `{"field":"Username","value":"dana"},{"field":"password","value":"new"}`
	change := func(id, members string) string { return `{"itemId":"` + id + `",` + members + `}` }
	for name, changes := range map[string]string{
		"one value of two":     change(directItem, `"fields":[{"field":"password","value":"new"}]`),
		"title":                change(directItem, `"title":"Bank","fields":[`+replace+`]`),
		"kind":                 change(directItem, `"kind":"database","fields":[`+replace+`]`),
		"group":                change(directItem, `"group":"Work","fields":[`+replace+`]`),
		"label":                change(directItem, `"fields":[{"field":"Username","label":"User","value":"dana"},{"field":"password","value":"new"}]`),
		"agent policy":         change(directItem, `"fields":[{"field":"Username","value":"dana"},{"field":"password","agentPolicy":"approved_injection","value":"new"}]`),
		"field type":           change(directItem, `"fields":[{"field":"Username","value":"dana"},{"field":"password","kind":"text","value":"new"}]`),
		"another field":        change(directItem, `"fields":[`+replace+`,{"label":"Port","kind":"text","value":"1"}]`),
		"two-factor and group": change(lifecycleItem, `"fields":[{"field":"password","value":"new"},{"field":"code","value":"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}]`),
		"one of several":       `{"title":"New","kind":"login"},` + change(directItem, `"title":"Bank"`),
	} {
		runtime, actions, direct := directFixture(t)
		var out, stderr bytes.Buffer
		code, _ := runtime.runItemChange([]string{"change", "--remote", "--input-stdin"}, strings.NewReader(`{"changes":[`+changes+`]}`), &out, &stderr)
		if code != 0 || len(actions.requests) != 1 || direct.items != nil {
			t.Errorf("%s: code=%d requests=%d written=%d %s", name, code, len(actions.requests), len(direct.items), stderr.String())
		}
	}
}

func TestInterruptedDirectChangeSaysWhatIsSaved(t *testing.T) {
	runtime, actions, direct := directFixture(t)
	direct.saved, direct.err = 1, &remote.Rejection{StatusCode: 409}
	input := `{"changes":[{"title":"One","kind":"login"},{"title":"Two","kind":"login"}]}`
	var out, stderr bytes.Buffer
	code, _ := runtime.runItemChange([]string{"change", "--remote", "--input-stdin"}, strings.NewReader(input), &out, &stderr)
	if code != 1 || out.Len() != 0 || len(actions.requests) != 0 || !strings.Contains(stderr.String(), "saved remote item "+direct.items[0].ID) || !strings.Contains(stderr.String(), direct.items[1].ID+" changed meanwhile") {
		t.Fatal(code, stderr.String())
	}
}
