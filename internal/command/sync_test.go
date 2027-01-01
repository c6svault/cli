package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

type syncLocalFixture struct {
	items    []localvault.Item
	bindings []string
	resolved []string
	exports  int
	selected []string
	bindErr  error
}

func (fixture *syncLocalFixture) Export() ([]localvault.Item, error) {
	fixture.exports++
	items := slices.Clone(fixture.items)
	for index := range items {
		items[index].Fields = slices.Clone(items[index].Fields)
	}
	return items, nil
}

func (fixture *syncLocalFixture) ExportItem(id string) (localvault.Item, error) {
	fixture.selected = append(fixture.selected, id)
	for _, item := range fixture.items {
		if item.ID == id {
			item.Fields = slices.Clone(item.Fields)
			return item, nil
		}
	}
	return localvault.Item{}, localvault.ErrItemNotFound
}

func (fixture *syncLocalFixture) RecordHostedBinding(id string, _ uint64, hostedID string, _ uint64, _ string) error {
	fixture.bindings = append(fixture.bindings, id+":"+hostedID)
	return fixture.bindErr
}

func (fixture *syncLocalFixture) ResolveKeepRemote(id string, _ uint64) (localvault.ItemSummary, error) {
	fixture.resolved = append(fixture.resolved, id)
	return localvault.ItemSummary{ID: "itm_preserved", SyncDisposition: localvault.SyncLocalOnlyConflictCopy}, nil
}

type syncTokenFixture struct{ values map[string][]byte }

func (fixture *syncTokenFixture) Get(accountID string) ([]byte, error) {
	return append([]byte(nil), fixture.values[accountID]...), nil
}

func (fixture *syncTokenFixture) Set(accountID string, value []byte) error {
	fixture.values[accountID] = append([]byte(nil), value...)
	return nil
}

func (fixture *syncTokenFixture) Delete(accountID string) error {
	delete(fixture.values, accountID)
	return nil
}

func (fixture *syncTokenFixture) Protection() string { return "memory_test" }

type syncRemoteFixture struct {
	snapshot remote.VaultSnapshot
	puts     []typedvault.Item
	reads    int
	readErr  error
	putErr   error
}

func (fixture *syncRemoteFixture) Snapshot(context.Context, account.Profile, string) (remote.VaultSnapshot, error) {
	fixture.reads++
	snapshot := remote.VaultSnapshot{Tombstones: slices.Clone(fixture.snapshot.Tombstones)}
	for _, item := range fixture.snapshot.Items {
		snapshot.Items = append(snapshot.Items, cloneSyncHostedItem(item))
	}
	return snapshot, fixture.readErr
}

func (fixture *syncRemoteFixture) Put(_ context.Context, _ account.Profile, _ string, item typedvault.Item) error {
	fixture.puts = append(fixture.puts, cloneSyncHostedItem(item))
	return fixture.putErr
}

func cloneSyncHostedItem(item typedvault.Item) typedvault.Item {
	item.Sections = slices.Clone(item.Sections)
	for index := range item.Sections {
		item.Sections[index].Fields = slices.Clone(item.Sections[index].Fields)
	}
	return item
}

func TestRemoteItemIDPreservesContractIDsAndMapsLegacyIDsDeterministically(t *testing.T) {
	valid := "itm_01K4Z1T7V8E9N2M3Q4R5S6T7V8"
	if got := remoteItemID(valid); got != valid {
		t.Fatalf("valid ID changed: %q", got)
	}
	legacy := "itm_0123456789abcdef01234567"
	first, second := remoteItemID(legacy), remoteItemID(legacy)
	if first != second {
		t.Fatalf("legacy ID mapping is not deterministic: %q != %q", first, second)
	}
	if !regexp.MustCompile(`^itm_[0-9A-HJKMNP-TV-Z]{26}$`).MatchString(first) {
		t.Fatalf("mapped ID does not satisfy the server contract: %q", first)
	}
	if first == remoteItemID("itm_1123456789abcdef01234567") {
		t.Fatal("different legacy IDs mapped to the same test identifier")
	}
}

func TestPlanInitialUploadSkipsIdenticalItemsAndRejectsConflicts(t *testing.T) {
	local := localvault.Item{
		ID: "itm_one", Title: "Login", Kind: "login", Revision: 1,
		Fields: []localvault.Field{{ID: "fld_one", Label: "Password", Kind: "concealed", Sensitive: true, AgentPolicy: "reference_only", Value: "secret"}},
	}
	candidate := mapLocalItem(local)
	queued, unchanged, err := planInitialUpload([]localvault.Item{local}, []typedvault.Item{candidate})
	if err != nil || len(queued) != 0 || unchanged != 1 {
		t.Fatalf("queued=%#v unchanged=%d error=%v", queued, unchanged, err)
	}
	candidate.Title = "Changed"
	if _, _, err := planInitialUpload([]localvault.Item{local}, []typedvault.Item{candidate}); err == nil {
		t.Fatal("different remote item was accepted")
	}
}

func TestPlanInitialUploadNormalizesIndependentLocalRevisions(t *testing.T) {
	local := localvault.Item{
		ID: "itm_one", Title: "API", Kind: "api_credential", Revision: 4,
		Fields: []localvault.Field{{ID: "fld_key", Label: "Key", Kind: "concealed", Sensitive: true, AgentPolicy: "approved_injection", Value: "secret"}},
	}
	queued, unchanged, err := planInitialUpload([]localvault.Item{local}, nil)
	if err != nil || unchanged != 0 || len(queued) != 1 || queued[0].Revision != 1 {
		t.Fatalf("queued=%#v unchanged=%d error=%v", queued, unchanged, err)
	}

	remote := queued[0]
	queued, unchanged, err = planInitialUpload([]localvault.Item{local}, []typedvault.Item{remote})
	if err != nil || len(queued) != 0 || unchanged != 1 {
		t.Fatalf("queued=%#v unchanged=%d error=%v", queued, unchanged, err)
	}

	remote.Title = "Changed remotely"
	if _, _, err := planInitialUpload([]localvault.Item{local}, []typedvault.Item{remote}); err == nil {
		t.Fatal("semantic remote conflict was accepted")
	} else {
		var conflict *activeItemConflict
		if !errors.As(err, &conflict) || conflict.LocalItemID != local.ID ||
			conflict.RemoteItemID != remote.ID || conflict.RemoteRevision != remote.Revision {
			t.Fatalf("conflict = %#v, error = %v", conflict, err)
		}
	}
}

func TestRunVaultUploadNamesActiveConflictBeforeWriting(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert("https://c6s.example", "google", "personal", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	local := localvault.Item{
		ID: "itm_one", Title: "API", Kind: "api_credential", Revision: 4,
		Fields: []localvault.Field{{ID: "fld_key", Label: "Key", Kind: "concealed", Sensitive: true, AgentPolicy: "approved_injection", Value: "never-print"}},
	}
	hosted := mapLocalItem(local)
	hosted.Title, hosted.Revision = "Different", 7
	remoteFixture := &syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{hosted}}}
	tokens := &syncTokenFixture{values: map[string][]byte{profile.ID: []byte("token")}}
	var stdout, stderr bytes.Buffer
	code := runVaultUpload(
		[]string{"upload", "--yes"}, &stdout, &stderr, profiles, tokens,
		&syncLocalFixture{items: []localvault.Item{local}}, remoteFixture,
	)
	output := stderr.String()
	if code != 1 || stdout.Len() != 0 || len(remoteFixture.puts) != 0 ||
		!strings.Contains(output, local.ID) || !strings.Contains(output, hosted.ID) ||
		!strings.Contains(output, "revision 7") || !strings.Contains(output, "Reconcile is unavailable") ||
		strings.Contains(output, "never-print") {
		t.Fatalf("code=%d puts=%d stdout=%q stderr=%q", code, len(remoteFixture.puts), stdout.String(), output)
	}

	stdout.Reset()
	stderr.Reset()
	code = runVaultUpload(
		[]string{"upload", "--yes", "--json"}, &stdout, &stderr, profiles, tokens,
		&syncLocalFixture{items: []localvault.Item{local}}, remoteFixture,
	)
	var structured activeItemConflictOutput
	if err := json.Unmarshal(stderr.Bytes(), &structured); err != nil {
		t.Fatal(err)
	}
	if code != 1 || stdout.Len() != 0 || len(remoteFixture.puts) != 0 ||
		structured.Code != "vault_active_item_conflict" || structured.LocalItemID != local.ID ||
		structured.HostedItemID != hosted.ID || structured.HostedRevision != 7 ||
		structured.ConflictKind != "active_item" || structured.WritesApplied != 0 ||
		structured.ReconcileAllowed || len(structured.NextCommands) != 2 ||
		!strings.Contains(structured.ResolutionCommands["keepRemote"], "--preserve-local-as-copy") ||
		strings.Contains(stderr.String(), "never-print") {
		t.Fatalf("code=%d puts=%d stdout=%q structured=%#v", code, len(remoteFixture.puts), stdout.String(), structured)
	}
}

func TestRunVaultResolveKeepsHostedAndPreservesLocalWithoutRemoteWrite(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert("https://c6s.example", "google", "personal", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	local := localvault.Item{
		ID: "itm_one", Title: "Signing", Kind: "certificate", Revision: 2,
		Fields: []localvault.Field{{ID: "fld_secret", Label: "Secret", Kind: "concealed", Sensitive: true, AgentPolicy: "reference_only", Value: "never-print"}},
	}
	hosted := mapLocalItem(local)
	hosted.Revision = 8
	hosted.Sections[0].Fields[0].AgentPolicy = "approved_injection"
	remoteFixture := &syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{hosted}}}
	localFixture := &syncLocalFixture{items: []localvault.Item{local}}
	tokens := &syncTokenFixture{values: map[string][]byte{profile.ID: []byte("token")}}
	var stdout, stderr bytes.Buffer
	code := runVaultResolve([]string{
		"resolve", local.ID, "--hosted-item-id", hosted.ID, "--hosted-revision", "8",
		"--keep-remote", "--preserve-local-as-copy", "--yes", "--json",
	}, &stdout, &stderr, profiles, tokens, localFixture, remoteFixture)
	var result activeResolutionOutput
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if code != 0 || stderr.Len() != 0 || len(remoteFixture.puts) != 0 || len(localFixture.resolved) != 1 ||
		result.Strategy != "keep_remote" || result.FormerLocalItemID != local.ID ||
		result.PreservedLocalItemID != "itm_preserved" || result.HostedItemID != hosted.ID ||
		result.HostedRevision != 8 || result.HostedWritesApplied != 0 ||
		result.PreservedSyncDisposition != localvault.SyncLocalOnlyConflictCopy ||
		strings.Contains(stdout.String()+stderr.String(), "never-print") {
		t.Fatalf("code=%d puts=%d resolved=%#v stdout=%q stderr=%q", code, len(remoteFixture.puts), localFixture.resolved, stdout.String(), stderr.String())
	}
}

func TestRunVaultResolveRejectsMovedHostedRevisionWithoutLocalChange(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert("https://c6s.example", "google", "personal", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	local := localvault.Item{ID: "itm_one", Title: "Signing", Kind: "certificate", Revision: 2}
	hosted := mapLocalItem(local)
	hosted.Title, hosted.Revision = "Moved", 9
	remoteFixture := &syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{hosted}}}
	localFixture := &syncLocalFixture{items: []localvault.Item{local}}
	tokens := &syncTokenFixture{values: map[string][]byte{profile.ID: []byte("token")}}
	var stdout, stderr bytes.Buffer
	code := runVaultResolve([]string{
		"resolve", local.ID, "--hosted-item-id", hosted.ID, "--hosted-revision", "8",
		"--keep-remote", "--preserve-local-as-copy", "--yes",
	}, &stdout, &stderr, profiles, tokens, localFixture, remoteFixture)
	if code != 1 || stdout.Len() != 0 || len(remoteFixture.puts) != 0 || len(localFixture.resolved) != 0 ||
		!strings.Contains(stderr.String(), "expected") || !strings.Contains(stderr.String(), "revision 9") {
		t.Fatalf("code=%d resolved=%#v stdout=%q stderr=%q", code, localFixture.resolved, stdout.String(), stderr.String())
	}
}

func TestPlanUploadSkipsLocalOnlyConflictCopiesAndHostedReceipts(t *testing.T) {
	copy := localvault.Item{ID: "itm_copy", Title: "Copy", Kind: "custom", Revision: 1, SyncDisposition: localvault.SyncLocalOnlyConflictCopy}
	bound := localvault.Item{ID: "itm_bound", Title: "Bound", Kind: "custom", Revision: 2}
	hosted := mapLocalItem(bound)
	hosted.Revision = 8
	bound.SyncDisposition = localvault.SyncHosted
	bound.HostedItemID = hosted.ID
	bound.HostedRevision = 2
	bound.HostedContentDigest = localContentDigest(bound)
	queued, unchanged, conflicts, err := planUploadSnapshot([]localvault.Item{copy, bound}, remote.VaultSnapshot{Items: []typedvault.Item{hosted}})
	if err != nil || len(queued) != 0 || unchanged != 2 || len(conflicts) != 0 {
		t.Fatalf("queued=%#v unchanged=%d conflicts=%#v error=%v", queued, unchanged, conflicts, err)
	}
}

func TestPlanInitialUploadMapsSensitivityWithoutPrintingValues(t *testing.T) {
	local := localvault.Item{
		ID: "itm_one", Title: "API", Kind: "api_credential", Revision: 1,
		Fields: []localvault.Field{
			{ID: "fld_url", Label: "URL", Kind: "url", Sensitive: false, AgentPolicy: "reference_only", Value: "https://api.example"},
			{ID: "fld_key", Label: "Key", Kind: "concealed", Sensitive: true, AgentPolicy: "approved_injection", Value: "secret"},
		},
	}
	queued, unchanged, err := planInitialUpload([]localvault.Item{local}, nil)
	if err != nil || unchanged != 0 || len(queued) != 1 {
		t.Fatalf("queued=%#v unchanged=%d error=%v", queued, unchanged, err)
	}
	fields := queued[0].Fields()
	if fields[0].Sensitivity != "protected" || fields[1].Sensitivity != "secret" || fields[1].Value != "secret" {
		t.Fatalf("fields=%#v", fields)
	}
}

func TestPlanUploadSnapshotStopsBeforeWritesForMatchingTombstone(t *testing.T) {
	local := localvault.Item{ID: "itm_one", Title: "API", Kind: "api_credential", Revision: 13}
	remoteID := remoteItemID(local.ID)
	queued, unchanged, conflicts, err := planUploadSnapshot([]localvault.Item{local}, remote.VaultSnapshot{
		Tombstones: []remote.VaultTombstone{{ID: remoteID, Revision: 2}},
	})
	if err != nil || len(queued) != 0 || unchanged != 0 || len(conflicts) != 1 {
		t.Fatalf("queued=%#v unchanged=%d conflicts=%#v error=%v", queued, unchanged, conflicts, err)
	}
	if conflicts[0].LocalItemID != local.ID || conflicts[0].RemoteItemID != remoteID || conflicts[0].TombstoneRevision != 2 {
		t.Fatalf("conflict=%#v", conflicts[0])
	}
}

func TestRunVaultReconcileRequiresExactTombstoneRevisionAndRemapsWithoutPrintingSecret(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert("https://c6s.example", "google", "personal", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	local := localvault.Item{
		ID: "itm_one", Title: "API", Kind: "api_credential", Revision: 13,
		Fields: []localvault.Field{{ID: "fld_key", Label: "Key", Kind: "concealed", Sensitive: true, AgentPolicy: "approved_injection", Value: "super-secret"}},
	}
	remoteID := remoteItemID(local.ID)
	remoteFixture := &syncRemoteFixture{snapshot: remote.VaultSnapshot{
		Tombstones: []remote.VaultTombstone{{ID: remoteID, Revision: 2}},
	}}
	tokens := &syncTokenFixture{values: map[string][]byte{profile.ID: []byte("token")}}
	localFixture := &syncLocalFixture{items: []localvault.Item{local}}
	var stdout, stderr bytes.Buffer

	code := runVaultReconcile(
		[]string{"reconcile", local.ID, "--tombstone-revision", "3", "--keep-local-as-new", "--yes"},
		&stdout, &stderr, profiles, tokens, localFixture, remoteFixture,
	)
	if code != 1 || len(remoteFixture.puts) != 0 || !strings.Contains(stderr.String(), "expected 3, found 2") {
		t.Fatalf("code=%d puts=%d stderr=%q", code, len(remoteFixture.puts), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runVaultReconcile(
		[]string{"reconcile", local.ID, "--tombstone-revision", "2", "--keep-local-as-new", "--yes", "--json"},
		&stdout, &stderr, profiles, tokens, localFixture, remoteFixture,
	)
	if code != 0 || stderr.Len() != 0 || len(remoteFixture.puts) != 1 {
		t.Fatalf("code=%d puts=%d stdout=%q stderr=%q", code, len(remoteFixture.puts), stdout.String(), stderr.String())
	}
	replacement := remoteFixture.puts[0]
	if replacement.ID == remoteID || replacement.ID != remoteReplacementItemID(remoteID, 2) || replacement.Revision != 1 {
		t.Fatalf("replacement=%#v", replacement)
	}
	if strings.Contains(stdout.String()+stderr.String(), "super-secret") {
		t.Fatalf("secret was printed: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	queued, unchanged, conflicts, err := planUploadSnapshot([]localvault.Item{local}, remote.VaultSnapshot{
		Items: []typedvault.Item{replacement}, Tombstones: remoteFixture.snapshot.Tombstones,
	})
	if err != nil || len(queued) != 0 || unchanged != 1 || len(conflicts) != 0 {
		t.Fatalf("queued=%#v unchanged=%d conflicts=%#v error=%v", queued, unchanged, conflicts, err)
	}
}
