package command

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

const (
	shareItem = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	shareURL  = "https://share.c6svault.com/share/#AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func itemShareFixture(t *testing.T) (itemShareRuntime, *lifecycleActions) {
	t.Helper()
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	p, err := profiles.Upsert("https://c6s.example.invalid", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	items := fieldFixture(shareItem, "fld_a", "concealed", "never_agent", 4)
	items[0].Fields[0].Label = "Password"
	items[0].Fields = append(items[0].Fields, typedvault.FieldMetadata{ID: "fld_b", Label: "Note"}, typedvault.FieldMetadata{ID: "fld_c", Label: "note"}, typedvault.FieldMetadata{ID: "fld_g", Label: "Group", Group: true})
	actions := &lifecycleActions{intents: map[string]actionintent.Intent{}, value: shareURL}
	return itemShareRuntime{profiles: profiles, tokens: &remotePolicyTokenStore{values: map[string][]byte{p.ID: []byte("synthetic token")}},
		vault: inputVaultFixture{items: items, reads: new(int)}, actions: actions, defaults: requestsettings.Builtin(), wait: instantApprovalRuntime(t, new([]time.Duration))}, actions
}

func TestItemShareAsksAndCollectsTheLinkOnce(t *testing.T) {
	r, actions := itemShareFixture(t)
	var out, stderr bytes.Buffer
	if r.run([]string{"share", shareItem, "--email", "B@example.com", "--email", "a@example.com", "--email", "b@example.com", "--no-wait", "--json"}, &out, &stderr) != 0 {
		t.Fatal(stderr.String())
	}
	var asked itemShareResult
	if json.Unmarshal(out.Bytes(), &asked) != nil || asked.State != "pending" || asked.Link != "" {
		t.Fatalf("request = %s", out.String())
	}
	intent := actions.intents[asked.RequestID]
	share := intent.Share
	if intent.SchemaVersion != 7 || intent.ExecutionTTLSeconds != 3600 || share.ItemID != shareItem || share.Revision != 4 || share.FieldIDs != nil ||
		!slices.Equal(share.Recipients, []string{"a@example.com", "b@example.com"}) || *share.MaxViews != 1 || share.LifetimeSeconds != 86400 {
		t.Fatalf("intent = %+v %+v", intent, share)
	}
	// The fixture's IDs are not real request IDs, so these calls skip the argument check.
	collect := func() (int, string, string) {
		var out, stderr bytes.Buffer
		code := r.run([]string{"share-link", asked.RequestID}, &out, &stderr)
		return code, out.String(), stderr.String()
	}
	if code, out, message := collect(); code != 1 || out != "" || !strings.Contains(message, "not approved yet") {
		t.Fatal("pending", code, out, message)
	}
	actions.requests[0].State, actions.requests[0].GrantState = "approved", "available"
	actions.keyMissing = true
	if code, out, message := collect(); code != 1 || out != "" || actions.consumed != 0 || !strings.Contains(message, "does not hold the key") {
		t.Fatal("missing key", code, out, message)
	}
	actions.keyMissing = false
	if code, out, message := collect(); code != 0 || out != shareURL+"\n" || !strings.Contains(message, "a@example.com, b@example.com") || len(actions.forgotten) != 1 {
		t.Fatal("collect", code, out, message)
	}
	if code, out, message := collect(); code != 1 || out != "" || actions.consumed != 1 || !strings.Contains(message, "already collected") {
		t.Fatal("second collect", code, out, message)
	}
}

func TestItemShareWaitsAndPrintsTheLink(t *testing.T) {
	r, actions := itemShareFixture(t)
	r.actions = approvingActions{actions}
	var out, stderr bytes.Buffer
	if code := r.run([]string{"share", shareItem, "--email", "a@example.com", "--field", "password", "--field", "fld_b", "--views", "unlimited", "--expires-in", "7d", "--json"}, &out, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	var got itemShareResult
	if json.Unmarshal(out.Bytes(), &got) != nil || got.State != "approved" || got.Link != shareURL || got.Share.MaxViews != nil || got.Share.LifetimeSeconds != 604800 || !slices.Equal(got.Share.FieldIDs, []string{"fld_a", "fld_b"}) {
		t.Fatalf("result = %s", out.String())
	}

	// A link in another form is never printed.
	actions.value = "https://example.com/#\x1b[0m"
	out.Reset()
	stderr.Reset()
	if r.run([]string{"share", shareItem, "--email", "a@example.com"}, &out, &stderr) != 1 || out.Len() != 0 || strings.Contains(stderr.String(), "example.com/#") {
		t.Fatal("printed an unknown link", out.String(), stderr.String())
	}
	for _, selector := range []string{"note", "Group", "missing"} {
		stderr.Reset()
		if r.run([]string{"share", shareItem, "--email", "a@example.com", "--field", selector}, &out, &stderr) != 1 || !strings.Contains(stderr.String(), "exactly one field") {
			t.Error("selector", selector, stderr.String())
		}
	}
	if len(actions.requests) != 2 {
		t.Fatal("a refused field still made a request")
	}
}

type approvingActions struct{ *lifecycleActions }

func (a approvingActions) List(ctx context.Context, p account.Profile, token, state string) ([]remote.ActionRequest, error) {
	a.mu.Lock()
	for index := range a.requests {
		if a.requests[index].State == "pending" {
			a.requests[index].State, a.requests[index].GrantState = "approved", "available"
		}
	}
	a.mu.Unlock()
	return a.lifecycleActions.List(ctx, p, token, state)
}

func TestItemShareInvalidUsageFailsBeforeCredentials(t *testing.T) {
	for _, args := range [][]string{
		{"share"}, {"share", "Title", "--email", "a@example.com"}, {"share", shareItem}, {"share", shareItem, "--email", "a@b"}, {"share", shareItem, "--email", "a@example.com,b@example.com"},
		{"share", shareItem, "--email", "a@example.com", "--views", "0"}, {"share", shareItem, "--email", "a@example.com", "--views", "101"},
		{"share", shareItem, "--email", "a@example.com", "--expires-in", "4m"}, {"share", shareItem, "--email", "a@example.com", "--expires-in", "31d"},
		{"share", shareItem, "--email", "a@example.com", "--link-only"}, {"share-link"}, {"share-link", shareItem}, {"share-link", approvalWaitID, "--force"},
	} {
		var out, stderr bytes.Buffer
		if code := Run(append([]string{"item"}, args...), &out, &stderr, "test"); code != 2 || out.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("%v: %d %s", args, code, stderr.String())
		}
	}
}
