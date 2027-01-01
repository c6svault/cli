package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

const scopedUploadID = "itm_0123456789abcdef01234567"

func scopedUploadItem() localvault.Item {
	return localvault.Item{
		ID: scopedUploadID, Title: "Synthetic review login", Kind: "login", Revision: 7,
		Fields: []localvault.Field{
			{ID: "fld_username", Label: "Username", Kind: "email", AgentPolicy: "reference_only", Value: "review@example.invalid"},
			{ID: "fld_password", Label: "Password", Kind: "concealed", Sensitive: true, AgentPolicy: "reference_only", Value: ""},
			{ID: "fld_private", Label: "Private", Kind: "concealed", Sensitive: true, AgentPolicy: "never_agent", Value: "never-print-this-value"},
		},
	}
}

func runScopedUpload(t *testing.T, local *syncLocalFixture, hosted *syncRemoteFixture, machine bool) (int, string, string) {
	t.Helper()
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert("https://c6s.example", "google", "personal", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &syncTokenFixture{values: map[string][]byte{profile.ID: []byte("test-token")}}
	args := []string{"upload", "--item", scopedUploadID, "--yes"}
	if machine {
		args = append(args, "--json")
	}
	var out, errout bytes.Buffer
	code := runVaultUpload(args, &out, &errout, profiles, tokens, local, hosted)
	for _, forbidden := range []string{"review@example.invalid", "never-print-this-value", "backend-secret"} {
		if strings.Contains(out.String()+errout.String(), forbidden) {
			t.Fatal("upload output exposed protected input")
		}
	}
	if local.exports != 0 || !reflect.DeepEqual(local.selected, []string{scopedUploadID}) {
		t.Fatalf("scoped upload used bulk or incorrect local export: exports=%d selected=%q", local.exports, local.selected)
	}
	return code, out.String(), errout.String()
}

func TestScopedUploadRejectsInvalidArgumentsBeforeIO(t *testing.T) {
	for _, args := range [][]string{
		nil, {"upload"}, {"upload", "--item", scopedUploadID},
		{"upload", "--yes", "--item"}, {"upload", "--yes", "--item", ""},
		{"upload", "--yes", "--item", "*"}, {"upload", "--yes", "--item", "Login title"},
		{"upload", "--yes", "--item", "--json"}, {"upload", "--yes", "--item", scopedUploadID, "extra"},
		{"upload", "--yes", "--item", scopedUploadID, "--item", scopedUploadID},
		{"upload", "--yes", "--yes"}, {"upload", "--yes", "--json", "--json"},
		{"upload", "--yes", "upload"}, {"upload", "--yes", "--unknown"},
	} {
		var out, errout bytes.Buffer
		// Nil dependencies prove validation completes before any credential or vault I/O.
		if code := runVaultUpload(args, &out, &errout, nil, nil, nil, nil); code != 2 || out.Len() != 0 || !strings.Contains(errout.String(), vaultUploadUsage) {
			t.Fatalf("args=%q code=%d stdout=%q stderr=%q", args, code, out.String(), errout.String())
		}
	}
	for _, args := range [][]string{
		{"upload", "--yes"}, {"upload", "--json", "--item", scopedUploadID, "--yes"},
		{"upload", "--item", "itm_01K4Z1T7V8E9N2M3Q4R5S6T7V8", "--yes"},
	} {
		if _, _, ok := parseVaultUpload(args); !ok {
			t.Fatalf("valid arguments rejected: %q", args)
		}
	}
}

func TestScopedUploadCreatesOnlySelectedItemAndPreservesFields(t *testing.T) {
	for _, machine := range []bool{true, false} {
		selected := scopedUploadItem()
		other := localvault.Item{ID: "itm_other", Title: "Unrelated", Kind: "custom", Revision: 9}
		conflicting := mapLocalItem(other)
		conflicting.Title = "Different remotely"
		local := &syncLocalFixture{items: []localvault.Item{other, selected}}
		hosted := &syncRemoteFixture{snapshot: remote.VaultSnapshot{
			Items:      []typedvault.Item{conflicting},
			Tombstones: []remote.VaultTombstone{{ID: remoteItemID("itm_unrelated_deleted"), Revision: 2}},
		}}
		code, out, errout := runScopedUpload(t, local, hosted, machine)
		if code != 0 || errout != "" || len(hosted.puts) != 1 || hosted.reads != 1 ||
			!reflect.DeepEqual(local.bindings, []string{selected.ID + ":" + remoteItemID(selected.ID)}) {
			t.Fatalf("code=%d puts=%d bindings=%q stderr=%q", code, len(hosted.puts), local.bindings, errout)
		}
		want := mapLocalItem(selected)
		want.Revision = 1
		if !reflect.DeepEqual(hosted.puts[0], want) {
			t.Fatal("scoped upload changed identity, fields, values, policies, or initial revision")
		}
		if !reflect.DeepEqual(local.items, []localvault.Item{other, selected}) || hosted.snapshot.Items[0].Title != "Different remotely" {
			t.Fatal("unrelated or source content changed")
		}
		if machine {
			var result struct {
				LocalItemID                     string `json:"localItemId"`
				LocalItems, Uploaded, Unchanged int
			}
			if err := json.Unmarshal([]byte(out), &result); err != nil || result.LocalItemID != selected.ID || result.LocalItems != 1 || result.Uploaded != 1 || result.Unchanged != 0 {
				t.Fatalf("invalid scoped result: %q", out)
			}
		} else if !strings.Contains(out, "Encrypted item upload complete") {
			t.Fatalf("missing scoped human result: %q", out)
		}
	}
}

func TestScopedUploadIdenticalRetryDoesNotPutOrBindOtherItems(t *testing.T) {
	selected := scopedUploadItem()
	other := localvault.Item{ID: "itm_other", Title: "Other", Kind: "custom", Revision: 1}
	identical := mapLocalItem(selected)
	identical.Revision = 1
	local := &syncLocalFixture{items: []localvault.Item{selected, other}}
	hosted := &syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{identical, mapLocalItem(other)}}}
	code, out, errout := runScopedUpload(t, local, hosted, true)
	if code != 0 || errout != "" || len(hosted.puts) != 0 || len(local.bindings) != 1 || !strings.HasPrefix(local.bindings[0], selected.ID+":") || !strings.Contains(out, `"unchanged":1`) {
		t.Fatalf("retry: code=%d puts=%d bindings=%q output=%q error=%q", code, len(hosted.puts), local.bindings, out, errout)
	}
}

func TestScopedUploadPreservesCanonicalHostedEditsAndRejectsLocalEdits(t *testing.T) {
	for _, localEdited := range []bool{false, true} {
		selected := scopedUploadItem()
		canonical := mapLocalItem(selected)
		canonical.Revision = 4
		canonical.Title = "Owner edited hosted item"
		selected.SyncDisposition = localvault.SyncHosted
		selected.HostedItemID, selected.HostedRevision = canonical.ID, 1
		selected.HostedContentDigest = localContentDigest(selected)
		if localEdited {
			selected.Title = "Unsent local edit"
		}
		local := &syncLocalFixture{items: []localvault.Item{selected}}
		hosted := &syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{canonical}}}
		code, _, _ := runScopedUpload(t, local, hosted, true)
		if len(hosted.puts) != 0 || (!localEdited && (code != 0 || len(local.bindings) != 1)) ||
			(localEdited && (code != 1 || len(local.bindings) != 0)) {
			t.Fatalf("bound item: localEdited=%v code=%d puts=%d bindings=%q", localEdited, code, len(hosted.puts), local.bindings)
		}
	}
}

func TestScopedUploadRefusesConflictsAndFailuresWithoutBroadening(t *testing.T) {
	for _, scenario := range []string{"missing", "copy", "divergent", "tombstone", "snapshot", "put", "put-response-lost", "receipt"} {
		t.Run(scenario, func(t *testing.T) {
			selected := scopedUploadItem()
			local := &syncLocalFixture{items: []localvault.Item{selected}}
			hosted := &syncRemoteFixture{}
			wantPuts, wantBindings := 0, 0
			switch scenario {
			case "missing":
				local.items = nil
			case "copy":
				local.items[0].SyncDisposition = localvault.SyncLocalOnlyConflictCopy
			case "divergent":
				item := mapLocalItem(selected)
				item.Title, item.Revision = "Different", 3
				hosted.snapshot.Items = []typedvault.Item{item}
			case "tombstone":
				hosted.snapshot.Tombstones = []remote.VaultTombstone{{ID: remoteItemID(selected.ID), Revision: 2}}
			case "snapshot":
				hosted.readErr = errors.New("backend-secret")
			case "put":
				hosted.putErr = &remote.Rejection{StatusCode: 409, Code: "revision_conflict"}
				wantPuts = 1
			case "put-response-lost":
				hosted.putErr = errors.New("backend-secret")
				wantPuts = 1
			case "receipt":
				local.bindErr = errors.New("backend-secret")
				wantPuts, wantBindings = 1, 1
			}
			code, out, errout := runScopedUpload(t, local, hosted, true)
			if code != 1 || out != "" || errout == "" || len(hosted.puts) != wantPuts || len(local.bindings) != wantBindings {
				t.Fatalf("code=%d puts=%d bindings=%q stdout=%q stderr=%q", code, len(hosted.puts), local.bindings, out, errout)
			}
			if (scenario == "missing" || scenario == "copy") && hosted.reads != 0 {
				t.Fatal("invalid local selection accessed hosted state")
			}
			if scenario == "receipt" || scenario == "put-response-lost" {
				// A committed PUT with a lost response/receipt retries as an identical no-op.
				hosted.snapshot.Items = []typedvault.Item{hosted.puts[0]}
				hosted.puts, hosted.putErr = nil, nil
				local.bindErr, local.bindings, local.selected = nil, nil, nil
				code, _, errout = runScopedUpload(t, local, hosted, true)
				if code != 0 || errout != "" || len(hosted.puts) != 0 || len(local.bindings) != 1 {
					t.Fatal("receipt retry did not reuse the already registered item")
				}
			}
		})
	}
}

func TestScopedUploadHelpExplainsScopeWithoutCredentials(t *testing.T) {
	var out, errout bytes.Buffer
	if code := Run([]string{"help", "vault", "upload"}, &out, &errout, "test"); code != 0 || errout.Len() != 0 || !strings.Contains(out.String(), "--item <local-item-id>") || !strings.Contains(out.String(), "without --item") {
		t.Fatalf("help drift: stdout=%q stderr=%q", out.String(), errout.String())
	}
}
