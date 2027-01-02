package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

type groupFixture struct {
	remoteEditService
	summaries []typedvault.GroupSummary
	selected  []typedvault.Item
	opened    []string
	writes    int
}

func (s *groupFixture) GroupingSummaries(context.Context, account.Profile, string) ([]typedvault.GroupSummary, error) {
	return s.summaries, nil
}
func (s *groupFixture) ItemMetadata(_ context.Context, _ account.Profile, _ string, itemIDs []string) ([]typedvault.ItemMetadata, error) {
	var out []typedvault.ItemMetadata
	for _, summary := range s.summaries {
		if slices.Contains(itemIDs, summary.ID) {
			out = append(out, typedvault.ItemMetadata{Summary: typedvault.Summary{ID: summary.ID, Revision: summary.Revision}, GroupState: summary.GroupState})
		}
	}
	return out, nil
}
func (s *groupFixture) ItemAtRevision(_ context.Context, _ account.Profile, _ string, itemID string, revision uint64) ([]typedvault.Item, error) {
	if len(s.selected) != 1 || s.selected[0].Revision != revision {
		return nil, nil
	}
	s.opened = append(s.opened, itemID)
	return s.selected, nil
}
func (s *groupFixture) Status(string) (remote.VaultConnection, error) {
	return remote.VaultConnection{Connected: true}, nil
}
func (s *groupFixture) PutForConnection(_ context.Context, _ account.Profile, _ string, item typedvault.Item, conn remote.VaultConnection) error {
	if !conn.Connected {
		return errors.New("unexpected")
	}
	s.writes++
	s.puts = append(s.puts, item)
	return nil
}

func TestRemoteGroupingExactMetadataAndWrite(t *testing.T) {
	id := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	item := typedvault.Item{ID: id, Title: "Synthetic item", Kind: "login", Revision: 7, Sections: []typedvault.Section{{ID: "sec", Fields: []typedvault.Field{{ID: "fld", Label: "Password", Kind: "concealed", Sensitivity: "secret", AgentPolicy: "never_agent", Value: "synthetic-value"}}}}}
	s := &groupFixture{selected: []typedvault.Item{item}, summaries: []typedvault.GroupSummary{{ID: id, Title: "Synthetic item", Kind: "login", Revision: 7, GroupState: typedvault.GroupUngrouped}, {ID: "itm_other", Title: "Other", Kind: "login", Revision: 2, GroupState: typedvault.GroupAssigned}, {ID: "itm_invalid", Title: "Invalid", Kind: "login", Revision: 2, GroupState: typedvault.GroupInvalid}}}
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	p, e := profiles.Upsert("https://c6s.example", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if e != nil {
		t.Fatal("fixture")
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{p.ID: []byte("synthetic-token")}}
	var out, diag bytes.Buffer
	run := func(args []string, input string) int {
		out.Reset()
		diag.Reset()
		return runRemoteItemsWithInput(args, strings.NewReader(input), &out, &diag, profiles, tokens, s)
	}
	if run([]string{"list", "--remote", "--ungrouped", "--json"}, "") != 0 {
		t.Fatal("list")
	}
	var rows []typedvault.GroupSummary
	if json.Unmarshal(out.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].ID != id || s.reads != 0 || strings.Contains(out.String(), "context") {
		t.Fatal("not metadata-only filter")
	}
	if run([]string{"group", id, "--remote", "--expected-revision", "7", "--name-stdin", "--json"}, "Build services\n") != 0 || s.writes != 1 || !slices.Equal(s.opened, []string{id}) {
		t.Fatal("exact scoped mutation")
	}
	if len(s.puts) != 1 || s.puts[0].Revision != 8 || s.puts[0].Fields()[1].Role != typedvault.ItemGroupRole || strings.Contains(out.String()+diag.String(), "Build services") || strings.Contains(out.String()+diag.String(), "synthetic-value") {
		t.Fatal("protected output or assignment drift")
	}
	s.selected = []typedvault.Item{s.puts[0]}
	s.summaries[0].Revision = 8
	s.summaries[0].GroupState = typedvault.GroupAssigned
	if run([]string{"group", id, "--remote", "--expected-revision", "8", "--name-stdin", "--json"}, "Other") != 1 || s.writes != 1 {
		t.Fatal("overwrite existing group")
	}
}
func TestGroupInvalidBeforeCredentials(t *testing.T) {
	var out, diag bytes.Buffer
	for _, args := range [][]string{{"group", "itm_test", "--remote", "--name-stdin"}, {"group", "itm_test", "--remote", "--expected-revision", "0", "--name-stdin"}, {"group", "itm_test", "--remote", "--expected-revision", "7", "--name-stdin", "--other"}, {"list", "--remote", "--ungrouped", "--group-state"}} {
		if runRemoteItemsWithInput(args, strings.NewReader("Synthetic"), &out, &diag, nil, nil, nil) != 2 {
			t.Fatal("invalid request reached credentials")
		}
	}
}

func TestGenericGroupRewriteDenied(t *testing.T) {
	item := remoteEditFixture()
	if _, _, err := changeRemoteFieldValue([]typedvault.Item{item}, item.ID, itemSetOptions{field: "fld_group", hasPolicy: true, policy: "approved_injection"}, "synthetic", bytes.NewReader(make([]byte, 12))); err == nil {
		t.Fatal("generic set changed group")
	}
	if _, _, err := changeRemoteAgentPolicy([]typedvault.Item{item}, item.ID, "fld_group", "approved_injection"); err == nil {
		t.Fatal("generic policy changed group")
	}
	var out, diag bytes.Buffer
	if runItem([]string{"group", "itm_test", "--expected-revision", "7", "--name-stdin"}, strings.NewReader("Synthetic"), &out, &diag, nil) != 2 {
		t.Fatal("legacy local group did not refuse")
	}
	if runItem([]string{"list", "--ungrouped"}, strings.NewReader(""), &out, &diag, nil) != 2 {
		t.Fatal("legacy local list inferred grouping")
	}
}
