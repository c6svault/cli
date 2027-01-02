package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

func TestUploadFollowupPinsResolvedProfile(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_work", "org_work", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	local := localvault.Item{ID: "itm_0123456789abcdef01234567", Title: "Local", Kind: "custom", Revision: 1}
	hosted := mapLocalItem(local)
	hosted.Title, hosted.Revision = "Remote", 7
	service := &syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{hosted}}}
	tokens := &syncTokenFixture{values: map[string][]byte{profile.ID: []byte("synthetic-token")}}
	var out, diagnostic bytes.Buffer
	if code := runVaultUpload([]string{"upload", "--yes", "--json"}, &out, &diagnostic, profiles, tokens, &syncLocalFixture{items: []localvault.Item{local}}, service); code != 1 {
		t.Fatalf("code=%d", code)
	}
	var result activeItemConflictOutput
	if err := json.Unmarshal(diagnostic.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	for _, command := range append(result.NextCommands, result.ResolutionCommands["keepRemote"]) {
		if !strings.Contains(command, "--profile "+profile.ID) {
			t.Errorf("follow-up lost selected profile: %s", command)
		}
	}
}

// Only this synthetic shell function runs; it captures argv without invoking c6s,
// credential stores, or a service. Every metacharacter must survive literally.
func followupArgv(t *testing.T, command string) []string {
	t.Helper()
	if runtime.GOOS == "windows" {
		shell, err := exec.LookPath("powershell.exe")
		if err != nil {
			t.Fatal("Windows shell fixture unavailable")
		}
		capture := exec.Command(shell, "-NoProfile", "-NonInteractive", "-Command", `[Console]::OutputEncoding = New-Object Text.UTF8Encoding; function c6s { foreach ($value in $args) { [Console]::Out.Write($value); [Console]::Out.Write([char]0) } }; `+command)
		output, err := capture.Output()
		if err != nil {
			t.Fatal("parse generated PowerShell command", err)
		}
		return strings.Split(strings.TrimSuffix(string(output), "\x00"), "\x00")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX shell unavailable")
	}
	capture := exec.Command(shell, "-c", `c6s() { printf '%s\000' "$@"; }; `+command)
	capture.Env = []string{"PATH=/usr/bin:/bin"}
	output, err := capture.Output()
	if err != nil {
		t.Fatalf("parse generated command: %v", err)
	}
	return strings.Split(strings.TrimSuffix(string(output), "\x00"), "\x00")
}

func TestProfileCommandQuotesExactArguments(t *testing.T) {
	for _, id := range []string{"profile-id", "work team", "work's \"team\"", "profile;$(printf synthetic)"} {
		args := []string{"attachment", "upload", "--resume", "/private/a 'quoted' \"journal\";$(printf synthetic).json"}
		got := followupArgv(t, profileCommand(id, args...))
		want := append([]string{"--profile", id}, args...)
		if !slices.Equal(got, want) {
			t.Fatalf("argv=%q want=%q", got, want)
		}
	}
	for _, id := range []string{"", " \t\n"} {
		if got := profileCommand(id, "vault", "upload", "--yes"); got != "" {
			t.Fatalf("unbound command=%q", got)
		}
	}
}

type followupAccounts struct {
	path            string
	profiles        *account.FileStore
	tokens          *syncTokenFixture
	original, other account.Profile
}

func newFollowupAccounts(t *testing.T) followupAccounts {
	t.Helper()
	path := filepath.Join(t.TempDir(), "accounts.json")
	profiles := account.NewFileStore(path)
	now := time.Now()
	original, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_work", "org_work", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := profiles.Upsert("https://other.example", "google", "personal", "usr_personal", "org_personal", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	return followupAccounts{path, profiles, &syncTokenFixture{values: map[string][]byte{original.ID: []byte("synthetic-work-token"), other.ID: []byte("synthetic-personal-token")}}, original, other}
}

func (f followupAccounts) replay(t *testing.T, command string) ([]string, *account.FileStore) {
	t.Helper()
	// The returned command is copied to a new process after BOTH selectors change.
	if _, err := f.profiles.SetDefault(f.other.ID); err != nil {
		t.Fatal(err)
	}
	args, selector, err := extractProfileSelector(followupArgv(t, command), f.other.Alias)
	if err != nil {
		t.Fatal(err)
	}
	if selector != f.original.ID {
		t.Fatalf("follow-up selector=%q, want original ID", selector)
	}
	profiles := account.NewFileStore(f.path)
	profiles.Select(selector)
	return args, profiles
}

type profileSyncFixture struct {
	syncRemoteFixture
	t       *testing.T
	profile account.Profile
	calls   int
}

func (s *profileSyncFixture) check(p account.Profile, token string) {
	s.t.Helper()
	s.calls++
	if p != s.profile || token != "synthetic-work-token" {
		s.t.Fatal("follow-up crossed account or credential binding")
	}
}
func (s *profileSyncFixture) Snapshot(ctx context.Context, p account.Profile, token string) (remote.VaultSnapshot, error) {
	s.check(p, token)
	return s.syncRemoteFixture.Snapshot(ctx, p, token)
}
func (s *profileSyncFixture) Items(ctx context.Context, p account.Profile, token string, _ ...string) ([]typedvault.Item, error) {
	snapshot, err := s.Snapshot(ctx, p, token)
	return snapshot.Items, err
}
func (s *profileSyncFixture) ItemMetadata(ctx context.Context, p account.Profile, token string, _ []string) ([]typedvault.ItemMetadata, error) {
	return s.MetadataItems(ctx, p, token)
}
func (s *profileSyncFixture) MetadataItems(ctx context.Context, p account.Profile, token string) ([]typedvault.ItemMetadata, error) {
	snapshot, err := s.Snapshot(ctx, p, token)
	if err != nil {
		return nil, err
	}
	out := make([]typedvault.ItemMetadata, 0, len(snapshot.Items))
	for _, item := range snapshot.Items {
		out = append(out, item.Metadata())
	}
	return out, nil
}
func (s *profileSyncFixture) Put(ctx context.Context, p account.Profile, token string, item typedvault.Item) error {
	s.check(p, token)
	return s.syncRemoteFixture.Put(ctx, p, token, item)
}
func (s *profileSyncFixture) Delete(context.Context, account.Profile, string, string, uint64) error {
	s.t.Fatal("unexpected delete")
	return nil
}

func TestUploadFollowupsReplayOriginalAccount(t *testing.T) {
	for _, selection := range []string{"explicit-alias", "explicit-id", "environment", "default", "sole-without-default", "shadowing-alias"} {
		t.Run(selection, func(t *testing.T) {
			f := newFollowupAccounts(t)
			initial := []string{"vault", "upload", "--yes", "--json"}
			environment := ""
			switch selection {
			case "explicit-alias":
				initial = append([]string{"--profile", f.original.Alias}, initial...)
				environment = f.other.Alias
			case "explicit-id":
				initial = append(initial, "--profile="+f.original.ID)
			case "environment":
				environment = f.original.Alias
			case "shadowing-alias":
				shadow, err := f.profiles.Upsert(f.other.Server, f.other.Provider, f.original.ID, f.other.UserID, f.other.OrganizationID, f.other.ExpiresAt, f.other.UpdatedAt)
				if err != nil {
					t.Fatal(err)
				}
				f.other = shadow
				initial = append(initial, "--profile", f.original.Alias)
			case "sole-without-default":
				doc, err := f.profiles.List()
				if err != nil {
					t.Fatal(err)
				}
				doc.DefaultProfileID = ""
				doc.Profiles = []account.Profile{f.original}
				if err := f.profiles.Save(doc); err != nil {
					t.Fatal(err)
				}
			}
			args, selector, err := extractProfileSelector(initial, environment)
			if err != nil {
				t.Fatal(err)
			}
			f.profiles.Select(selector)
			local := localvault.Item{ID: "itm_0123456789abcdef01234567", Title: "Local", Kind: "custom", Revision: 3}
			hosted := mapLocalItem(local)
			hosted.Title, hosted.Revision = "Remote", 7
			service := &profileSyncFixture{syncRemoteFixture: syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{hosted}}}, t: t, profile: f.original}
			var out, diagnostic bytes.Buffer
			if code := runVaultUpload(args[1:], &out, &diagnostic, f.profiles, f.tokens, &syncLocalFixture{items: []localvault.Item{local}}, service); code != 1 {
				t.Fatalf("code=%d", code)
			}
			var result activeItemConflictOutput
			if err := json.Unmarshal(diagnostic.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.HostedRevision != 7 || result.LocalItemID != local.ID || result.HostedItemID != hosted.ID || result.WritesApplied != 0 || out.Len() != 0 {
				t.Fatal("conflict metadata changed")
			}
			// Restore a second account for the sole-profile case, then change defaults.
			doc, err := f.profiles.List()
			if err != nil {
				t.Fatal(err)
			}
			doc.Profiles = []account.Profile{f.original, f.other}
			if err := f.profiles.Save(doc); err != nil {
				t.Fatal(err)
			}
			args, _ = f.replay(t, result.NextCommands[0])
			if !slices.Equal(args, []string{"item", "inspect", local.ID, "--json"}) {
				t.Fatalf("local inspect changed: %q", args)
			}
			args, profiles := f.replay(t, result.NextCommands[1])
			out.Reset()
			diagnostic.Reset()
			if !slices.Equal(args, []string{"item", "inspect", hosted.ID, "--remote", "--json"}) {
				t.Fatalf("remote inspect changed: %q", args)
			}
			if code := runRemoteItems(args[1:], &out, &diagnostic, profiles, f.tokens, service); code != 0 {
				t.Fatalf("inspect code=%d error=%s", code, &diagnostic)
			}
			args, profiles = f.replay(t, result.ResolutionCommands["keepRemote"])
			want := []string{"vault", "resolve", local.ID, "--hosted-item-id", hosted.ID, "--hosted-revision", "7", "--keep-remote", "--preserve-local-as-copy", "--yes"}
			if !slices.Equal(args, want) {
				t.Fatalf("resolution guards changed: %q", args)
			}
			localService := &syncLocalFixture{items: []localvault.Item{local}}
			out.Reset()
			diagnostic.Reset()
			if code := runVaultResolve(args[1:], &out, &diagnostic, profiles, f.tokens, localService, service); code != 0 || len(localService.resolved) != 1 || len(service.puts) != 0 {
				t.Fatalf("resolution code=%d error=%s", code, &diagnostic)
			}
			service.snapshot.Items[0].Revision = 8
			localService.resolved = nil
			out.Reset()
			diagnostic.Reset()
			if code := runVaultResolve(args[1:], &out, &diagnostic, profiles, f.tokens, localService, service); code != 1 || len(localService.resolved) != 0 {
				t.Fatal("stale hosted revision was accepted")
			}
			if service.calls != 4 {
				t.Fatalf("expected real fixture calls, got %d", service.calls)
			}
		})
	}
}

func TestUploadTombstoneFollowupReplaysOriginalAccount(t *testing.T) {
	f := newFollowupAccounts(t)
	local := localvault.Item{ID: "itm_0123456789abcdef01234567", Title: "Local", Kind: "custom", Revision: 3}
	hostedID := remoteItemID(local.ID)
	service := &profileSyncFixture{syncRemoteFixture: syncRemoteFixture{snapshot: remote.VaultSnapshot{Tombstones: []remote.VaultTombstone{{ID: hostedID, Revision: 9}}}}, t: t, profile: f.original}
	var out, diagnostic bytes.Buffer
	if code := runVaultUpload([]string{"upload", "--yes"}, &out, &diagnostic, f.profiles, f.tokens, &syncLocalFixture{items: []localvault.Item{local}}, service); code != 1 {
		t.Fatalf("code=%d", code)
	}
	pieces := strings.Split(diagnostic.String(), "`")
	if len(pieces) != 3 {
		t.Fatalf("no exact recovery command: %s", &diagnostic)
	}
	args, profiles := f.replay(t, pieces[1])
	want := []string{"vault", "reconcile", local.ID, "--tombstone-revision", "9", "--keep-local-as-new", "--yes"}
	if !slices.Equal(args, want) {
		t.Fatalf("reconcile guards changed: %q", args)
	}
	service.snapshot.Tombstones[0].Revision = 10
	out.Reset()
	diagnostic.Reset()
	if code := runVaultReconcile(args[1:], &out, &diagnostic, profiles, f.tokens, &syncLocalFixture{items: []localvault.Item{local}}, service); code != 1 || len(service.puts) != 0 {
		t.Fatal("stale tombstone accepted")
	}
	service.snapshot.Tombstones[0].Revision = 9
	out.Reset()
	diagnostic.Reset()
	if code := runVaultReconcile(args[1:], &out, &diagnostic, profiles, f.tokens, &syncLocalFixture{items: []localvault.Item{local}}, service); code != 0 || len(service.puts) != 1 || service.puts[0].ID != remoteReplacementItemID(hostedID, 9) {
		t.Fatalf("reconcile code=%d error=%s", code, &diagnostic)
	}
}

type profileUploadFixture struct {
	attachmentUploadFixture
	t       *testing.T
	profile account.Profile
}

func (s *profileUploadFixture) ApplyAttachmentUpload(ctx context.Context, p account.Profile, token string, plan remote.AttachmentUploadPlan) (remote.AttachmentUploadResult, error) {
	if p != s.profile || token != "synthetic-work-token" || plan.ProfileID != p.ID {
		s.t.Fatal("attachment upload crossed account/journal binding")
	}
	return s.attachmentUploadFixture.ApplyAttachmentUpload(ctx, p, token, plan)
}

type profilePolicyFixture struct {
	attachmentPolicyFixture
	t       *testing.T
	profile account.Profile
}

func (s *profilePolicyFixture) ApplyAttachmentPolicy(ctx context.Context, p account.Profile, token string, plan remote.AttachmentPolicyPlan) (remote.AttachmentPolicyResult, error) {
	if p != s.profile || token != "synthetic-work-token" || plan.ProfileID != p.ID {
		s.t.Fatal("attachment policy crossed account/journal binding")
	}
	return s.attachmentPolicyFixture.ApplyAttachmentPolicy(ctx, p, token, plan)
}

func TestAttachmentFollowupsReplayOriginalAccountAndJournal(t *testing.T) {
	for _, kind := range []string{"upload", "policy"} {
		t.Run(kind, func(t *testing.T) {
			f := newFollowupAccounts(t)
			dir := t.TempDir()
			journal := filepath.Join(dir, "a 'quoted' \"journal\";$(printf synthetic).json")
			if runtime.GOOS == "windows" {
				journal = filepath.Join(dir, "a 'quoted' journal;$(echo synthetic).json")
			}
			var out, diagnostic bytes.Buffer
			upload := &profileUploadFixture{attachmentUploadFixture: attachmentUploadFixture{journal: journal, err: errors.New("synthetic interruption")}, t: t, profile: f.original}
			policy := &profilePolicyFixture{attachmentPolicyFixture: attachmentPolicyFixture{journal: journal, err: errors.New("synthetic interruption")}, t: t, profile: f.original}
			var code int
			if kind == "upload" {
				source := filepath.Join(dir, "source file")
				if err := os.WriteFile(source, []byte("synthetic attachment"), 0600); err != nil {
					t.Fatal(err)
				}
				code = runAttachmentUpload([]string{commandUploadItem, "--file", source, "--journal", journal}, &out, &diagnostic, f.profiles, f.tokens, upload)
				if err := os.Remove(source); err != nil {
					t.Fatal(err)
				}
			} else {
				code = runAttachmentPolicy([]string{commandUploadItem, commandPolicyAttachment, "--revision", "4", "--agent-policy", "approved_injection", "--journal", journal}, &out, &diagnostic, f.profiles, f.tokens, policy)
			}
			if code != 1 || out.Len() != 0 {
				t.Fatalf("code=%d output=%s", code, &out)
			}
			const prefix = "Retry only when appropriate, with the same profile: "
			_, command, found := strings.Cut(diagnostic.String(), prefix)
			if !found {
				t.Fatalf("missing retry: %s", &diagnostic)
			}
			args, profiles := f.replay(t, strings.TrimSuffix(command, "\n"))
			if !slices.Equal(args, []string{"attachment", kind, "--resume", journal}) {
				t.Fatalf("journal command changed: %q", args)
			}
			before, err := os.ReadFile(journal)
			if err != nil {
				t.Fatal(err)
			}
			out.Reset()
			diagnostic.Reset()
			upload.err = nil
			policy.err = nil
			if kind == "upload" {
				code = runAttachmentUpload(args[2:], &out, &diagnostic, profiles, f.tokens, upload)
			} else {
				code = runAttachmentPolicy(args[2:], &out, &diagnostic, profiles, f.tokens, policy)
			}
			if code != 0 {
				t.Fatalf("resume code=%d error=%s", code, &diagnostic)
			}
			after, err := os.ReadFile(journal)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("retry journal changed")
			}
			if kind == "upload" && (upload.planCalls != 1 || upload.applyCalls != 2) || kind == "policy" && (policy.plans != 1 || policy.applies != 2) {
				t.Fatal("resume regenerated a plan or missed apply")
			}
			out.Reset()
			diagnostic.Reset()
			upload.err = remote.ErrAttachmentJournal
			policy.err = remote.ErrAttachmentJournal
			if kind == "upload" {
				code = runAttachmentUpload(args[2:], &out, &diagnostic, profiles, f.tokens, upload)
			} else {
				code = runAttachmentPolicy(args[2:], &out, &diagnostic, profiles, f.tokens, policy)
			}
			if code != 1 || strings.Contains(diagnostic.String(), "--resume") || !strings.Contains(diagnostic.String(), "attachment_journal_invalid") {
				t.Fatal("unverified journal binding offered executable retry")
			}
			out.Reset()
			diagnostic.Reset()
			missing := &remotePolicyTokenStore{values: map[string][]byte{}}
			if kind == "upload" {
				code = runAttachmentUpload(args[2:], &out, &diagnostic, profiles, missing, upload)
			} else {
				code = runAttachmentPolicy(args[2:], &out, &diagnostic, profiles, missing, policy)
			}
			if code != 1 || strings.Contains(diagnostic.String(), "--resume") || !strings.Contains(diagnostic.String(), "attachment_auth_required") {
				t.Fatal("missing credentials offered executable retry")
			}

		})
	}
}

func TestAttachmentFollowupsWithoutAuthenticatedBindingAreNotExecutable(t *testing.T) {
	for _, kind := range []string{"upload", "policy"} {
		t.Run(kind, func(t *testing.T) {
			f := newFollowupAccounts(t)
			// Multiple accounts without an explicit or default selection must not guess.
			doc, err := f.profiles.List()
			if err != nil {
				t.Fatal(err)
			}
			doc.DefaultProfileID = ""
			if err := f.profiles.Save(doc); err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(t.TempDir(), "journal.json")
			var plan any = remote.AttachmentUploadPlan{SchemaVersion: 1, Kind: "attachment_upload", ProfileID: f.original.ID}
			if kind == "policy" {
				plan = remote.AttachmentPolicyPlan{SchemaVersion: 1, Kind: "attachment_policy", ProfileID: f.original.ID}
			}
			encoded, err := json.Marshal(plan)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journal, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			var out, diagnostic bytes.Buffer
			var code int
			if kind == "upload" {
				code = runAttachmentUpload([]string{"--resume", journal}, &out, &diagnostic, f.profiles, f.tokens, &attachmentUploadFixture{})
			} else {
				code = runAttachmentPolicy([]string{"--resume", journal}, &out, &diagnostic, f.profiles, f.tokens, &attachmentPolicyFixture{})
			}
			if code != 1 || strings.Contains(diagnostic.String(), "--resume") || !strings.Contains(diagnostic.String(), "attachment_auth_required") || !strings.Contains(diagnostic.String(), strconv.Quote(journal)) {
				t.Fatalf("unbound authentication retry: %s", &diagnostic)
			}
			diagnostic.Reset()
			if kind == "upload" {
				attachmentUploadServiceFailure(&diagnostic, false, f.other.ID, remote.ErrAttachmentJournal, journal)
			} else {
				attachmentPolicyServiceFailure(&diagnostic, false, f.other.ID, remote.ErrAttachmentJournal, journal)
			}
			if strings.Contains(diagnostic.String(), "--resume") || strings.Contains(diagnostic.String(), f.other.ID) {
				t.Fatalf("unauthenticated journal binding offered a retry: %s", &diagnostic)
			}
		})
	}
}

func TestUploadFollowupCannotRetargetAfterProfileRemoval(t *testing.T) {
	f := newFollowupAccounts(t)
	local := localvault.Item{ID: "itm_0123456789abcdef01234567", Title: "Local", Kind: "custom", Revision: 1}
	hosted := mapLocalItem(local)
	hosted.Title = "Remote"
	service := &profileSyncFixture{syncRemoteFixture: syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{hosted}}}, t: t, profile: f.original}
	var out, diagnostic bytes.Buffer
	if code := runVaultUpload([]string{"upload", "--yes", "--json"}, &out, &diagnostic, f.profiles, f.tokens, &syncLocalFixture{items: []localvault.Item{local}}, service); code != 1 {
		t.Fatal("expected conflict")
	}
	var result activeItemConflictOutput
	if err := json.Unmarshal(diagnostic.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if _, err := f.profiles.Remove(f.original.ID); err != nil {
		t.Fatal(err)
	}
	shadow, err := f.profiles.Upsert(f.other.Server, f.other.Provider, f.original.ID, f.other.UserID, f.other.OrganizationID, f.other.ExpiresAt, f.other.UpdatedAt)
	if err != nil {
		t.Fatal(err)
	}
	f.other = shadow
	args, profiles := f.replay(t, result.NextCommands[1])
	out.Reset()
	diagnostic.Reset()
	if code := runRemoteItems(args[1:], &out, &diagnostic, profiles, f.tokens, service); code != 1 || service.calls != 1 || out.Len() != 0 {
		t.Fatal("removed profile follow-up reached another account")
	}
}
