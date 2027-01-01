package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/remote"
)

const commandUploadItem = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"

type attachmentUploadFixture struct {
	organizationFiles
	journal               string
	data                  []byte
	policy                string
	planCalls, applyCalls int
	err                   error
	plan                  remote.AttachmentUploadPlan
	rootless              bool
	directErr             error
}

func (s *attachmentUploadFixture) PlanAttachmentUpload(p account.Profile, item, name, media, policy string, data []byte) (remote.AttachmentUploadPlan, error) {
	if s.rootless {
		return remote.AttachmentUploadPlan{}, remote.ErrRootless
	}
	return s.newPlan(p, item, policy, data)
}
func (s *attachmentUploadFixture) PlanDirectAttachmentUpload(_ context.Context, p account.Profile, _, item, name, media, policy string, data []byte) (remote.AttachmentUploadPlan, error) {
	if s.directErr != nil {
		return remote.AttachmentUploadPlan{}, s.directErr
	}
	return s.newPlan(p, item, policy, data)
}
func (s *attachmentUploadFixture) PlanOrganizationAttachmentUpload(_ context.Context, p account.Profile, _ string, vault actionintent.VaultReference, item, name, media, policy string, data []byte) (remote.AttachmentUploadPlan, error) {
	plan, err := s.newPlan(p, item, policy, data)
	plan.OrganizationID, plan.VaultID, plan.Epoch = vault.OrganizationID, vault.VaultID, 3
	s.plan = plan
	return plan, err
}
func (s *attachmentUploadFixture) newPlan(p account.Profile, item, policy string, data []byte) (remote.AttachmentUploadPlan, error) {
	s.planCalls++
	s.data = append([]byte(nil), data...)
	s.policy = policy
	s.plan = remote.AttachmentUploadPlan{SchemaVersion: 1, Kind: "attachment_upload", ProfileID: p.ID,
		Attachment: remote.RestoreAttachment{ID: "att_01ARZ3NDEKTSV4RRFFQ69G5FAV", ItemID: item, Ciphertext: []byte("opaque fixture ciphertext")}}
	return s.plan, nil
}
func (s *attachmentUploadFixture) ApplyAttachmentUpload(_ context.Context, _ account.Profile, _ string, plan remote.AttachmentUploadPlan) (remote.AttachmentUploadResult, error) {
	s.applyCalls++
	encoded, err := os.ReadFile(s.journal)
	if err != nil {
		return remote.AttachmentUploadResult{}, errors.New("journal missing before write")
	}
	var saved remote.AttachmentUploadPlan
	if json.Unmarshal(encoded, &saved) != nil || saved.Attachment.ID != plan.Attachment.ID {
		return remote.AttachmentUploadResult{}, errors.New("journal mismatch")
	}
	return remote.AttachmentUploadResult{ID: plan.Attachment.ID, ItemID: plan.Attachment.ItemID, Revision: 1, State: "ready", PlaintextLength: len(s.data), AgentPolicy: s.policy}, s.err
}

func TestAttachmentUploadCommandJournalsBeforeWriteAndResumesWithoutSource(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.bin")
	journal := filepath.Join(dir, "journal.json")
	data := []byte("SYNTHETIC_PRIVATE_FILE\r\n\x00\xff\n")
	if os.WriteFile(source, data, 0600) != nil {
		t.Fatal("fixture")
	}
	profiles := account.NewFileStore(filepath.Join(dir, "accounts.json"))
	p, err := profiles.Upsert("https://c6s.example", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{p.ID: []byte("synthetic-token")}}
	service := &attachmentUploadFixture{journal: journal, err: errors.New("PRIVATE diagnostic must not leak")}
	var out, errout bytes.Buffer
	code := runAttachmentUpload([]string{commandUploadItem, "--file", source, "--journal", journal, "--json"}, &out, &errout, profiles, tokens, service)
	if code != 1 || out.Len() != 0 || !strings.Contains(errout.String(), "attachment_upload_failed") || strings.Contains(errout.String(), "PRIVATE") || !bytes.Equal(service.data, data) || service.policy != "reference_only" {
		t.Fatal("upload failed unsafely", code, errout.String())
	}
	encoded, _ := os.ReadFile(journal)
	if bytes.Contains(encoded, []byte("SYNTHETIC_PRIVATE_FILE")) || bytes.Contains(encoded, []byte(source)) {
		t.Fatal("journal plaintext leak")
	}
	if os.Remove(source) != nil {
		t.Fatal("remove fixture")
	}
	service.err = nil
	out.Reset()
	errout.Reset()
	code = runAttachmentUpload([]string{"--resume", journal, "--json"}, &out, &errout, profiles, tokens, service)
	if code != 0 || errout.Len() != 0 || service.planCalls != 1 || service.applyCalls != 2 || !strings.Contains(out.String(), `"state":"ready"`) {
		t.Fatal("resume", code, out.String(), errout.String())
	}
	if _, err = profiles.Resolve(""); err != nil || len(tokens.values[p.ID]) == 0 {
		t.Fatal("credentials changed")
	}
}

func TestAttachmentUploadWithoutTheVaultKey(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.bin")
	if os.WriteFile(source, []byte("SYNTHETIC_PRIVATE_FILE"), 0600) != nil {
		t.Fatal("fixture")
	}
	profiles := account.NewFileStore(filepath.Join(dir, "accounts.json"))
	p, err := profiles.Upsert("https://c6s.example", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{p.ID: []byte("synthetic-token")}}
	for name, directErr := range map[string]error{"with a write key": nil, "without a write key": remote.ErrNoWriteKey} {
		journal := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		service := &attachmentUploadFixture{journal: journal, rootless: true, directErr: directErr}
		var out, errout bytes.Buffer
		code := runAttachmentUpload([]string{commandUploadItem, "--file", source, "--journal", journal, "--json"}, &out, &errout, profiles, tokens, service)
		if directErr == nil && (code != 0 || service.applyCalls != 1 || !strings.Contains(out.String(), `"agentPolicy":"reference_only"`)) {
			t.Fatal(name, code, out.String(), errout.String())
		}
		if _, statErr := os.Stat(journal); directErr != nil && (code != 1 || service.applyCalls != 0 || statErr == nil || !strings.Contains(errout.String(), "attachment_write_key_required")) {
			t.Fatal(name, code, errout.String())
		}
	}
}

func TestAttachmentUploadCommandRejectsInvalidInputBeforeCredentials(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "file")
	journal := filepath.Join(dir, "journal")
	if os.WriteFile(source, nil, 0600) != nil || os.WriteFile(journal, []byte("{}"), 0600) != nil {
		t.Fatal("fixture")
	}
	symlink := filepath.Join(dir, "link")
	if os.Symlink(source, symlink) != nil {
		if runtime.GOOS != "windows" {
			t.Fatal("fixture")
		}
		symlink = source + ":alternate"
	}
	for _, args := range [][]string{
		{commandUploadItem, "--file", source, "--file", source},
		{commandUploadItem, "--file", source, "--json", "--json"},
		{commandUploadItem, "--file", source, "--name", "../bad"},
		{commandUploadItem, "--file", source, "--media-type", "text"},
		{commandUploadItem, "--file", source, "--agent-policy", "allow"},
		{"bad-id", "--file", source},
		{commandUploadItem, "--file", "-"},
		{commandUploadItem, "--file", source, "--journal", journal},
		{commandUploadItem, "--file", dir},
		{commandUploadItem, "--file", symlink},
		{commandUploadItem, "--file", source, "--resume", journal},
		{"--resume", journal, "--agent-policy", "approved_injection"},
		{"--resume", journal, "--name", "name"},
		{"--resume", filepath.Join(dir, "missing")},
	} {
		var out, errout bytes.Buffer
		service := &attachmentUploadFixture{}
		code := runAttachmentUpload(args, &out, &errout, nil, nil, service)
		if code == 0 || out.Len() != 0 || service.planCalls != 0 || service.applyCalls != 0 {
			t.Fatal("invalid input reached service")
		}
	}
}

func TestAttachmentUploadJournalRejectsUnknownOrDuplicateJSONBeforeCredentials(t *testing.T) {
	for _, body := range []string{`{"schemaVersion":1,"unknown":true}`, `{"schemaVersion":1,"schemaVersion":2}`, `{} {}`} {
		path := filepath.Join(t.TempDir(), "journal")
		if os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("fixture")
		}
		var out, errout bytes.Buffer
		if code := runAttachmentUpload([]string{"--resume", path, "--json"}, &out, &errout, nil, nil, &attachmentUploadFixture{}); code != 1 || !strings.Contains(errout.String(), "attachment_journal_invalid") {
			t.Fatal("journal", errout.String())
		}
	}
}

func TestAttachmentUploadHelpNeedsNoAccount(t *testing.T) {
	for _, args := range [][]string{{"attachment", "upload", "--help"}, {"attachment", "--help"}} {
		var out, errout bytes.Buffer
		done, code := handleHelp(args, &out, &errout)
		if !done || code != 0 || errout.Len() != 0 || !strings.Contains(out.String(), "upload") {
			t.Fatal("help", code)
		}
	}
}

func TestAttachmentUploadConflictDoesNotRecommendDestructiveRecovery(t *testing.T) {
	var errout bytes.Buffer
	attachmentUploadServiceFailure(&errout, true, "profile-test", &remote.Rejection{StatusCode: 409}, "journal")
	if !strings.Contains(errout.String(), "attachment_conflict") || strings.Contains(errout.String(), "vault reconcile") {
		t.Fatal("wrong recovery")
	}
}

func TestAttachmentJournalCacheIsPrivateAndRejectsSymlinkDirectory(t *testing.T) {
	base := attachmentTestTempDir(t)
	id := "att_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	path, err := attachmentJournalInCache(base, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(base, "c6s"), filepath.Dir(path)} {
		if !privatefile.DirectorySafe(dir, true) {
			t.Fatal("cache not private")
		}
	}
	if _, err = attachmentJournalInCache(base, "../../escape"); err == nil {
		t.Fatal("bad id accepted")
	}
	second := attachmentTestTempDir(t)
	if os.Symlink(filepath.Join(base, "c6s"), filepath.Join(second, "c6s")) != nil {
		if runtime.GOOS == "windows" {
			return
		}
		t.Fatal("fixture")
	}
	if _, err = attachmentJournalInCache(second, id); err == nil {
		t.Fatal("symlink cache accepted")
	}
}

func TestAttachmentUploadInitializesDefaultCacheBeforeApply(t *testing.T) {
	for _, layout := range []string{"existing", "missing", "missing-parents"} {
		t.Run(layout, func(t *testing.T) {
			dir := attachmentTestTempDir(t)
			home := filepath.Join(dir, "home")
			if layout == "missing-parents" {
				home = filepath.Join(home, "nested")
			}
			t.Setenv("HOME", home)
			t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
			t.Setenv("LOCALAPPDATA", filepath.Join(home, "cache"))
			cache, err := os.UserCacheDir()
			if err != nil {
				t.Fatal(err)
			}
			if layout == "existing" {
				if err := os.MkdirAll(cache, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(cache, 0755); err != nil {
					t.Fatal(err)
				}
			}
			source := filepath.Join(dir, "source.bin")
			data := []byte("SYNTHETIC_PRIVATE_CACHE_FIXTURE\x00\xff\n")
			if err := os.WriteFile(source, data, 0600); err != nil {
				t.Fatal(err)
			}
			profiles := account.NewFileStore(filepath.Join(dir, "accounts.json"))
			now := time.Now()
			profile, err := profiles.Upsert("https://synthetic.invalid", "google", "test", "usr_test", "org_test", now.Add(time.Hour), now)
			if err != nil {
				t.Fatal(err)
			}
			tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic-token")}}
			journal := filepath.Join(cache, "c6s", "attachment-uploads", "att_01ARZ3NDEKTSV4RRFFQ69G5FAV.json")
			service := &attachmentUploadFixture{journal: journal}
			var out, errout bytes.Buffer
			code := runAttachmentUpload([]string{commandUploadItem, "--file", source, "--json"}, &out, &errout, profiles, tokens, service)
			if code != 0 || service.planCalls != 1 || service.applyCalls != 1 || errout.Len() != 0 {
				t.Fatalf("upload: exit=%d plan=%d apply=%d stdout=%q stderr=%q", code, service.planCalls, service.applyCalls, out.String(), errout.String())
			}
			for _, path := range []string{filepath.Join(cache, "c6s"), filepath.Dir(journal), journal} {
				want := os.FileMode(0700)
				if path == journal {
					want = 0600
				}
				safe := privatefile.DirectorySafe(path, true)
				if want == 0600 {
					safe = privatefile.IsPrivate(path)
				}
				if !safe {
					t.Fatal("private cache permission check failed")
				}
			}
			encoded, err := os.ReadFile(journal)
			if err != nil || bytes.Contains(encoded, data) || bytes.Contains(encoded, []byte(source)) || strings.Contains(out.String()+errout.String(), "SYNTHETIC_PRIVATE") {
				t.Fatal("plaintext or source path escaped", err)
			}
			out.Reset()
			errout.Reset()
			code = runAttachmentUpload([]string{commandUploadItem, "--file", source, "--json"}, &out, &errout, profiles, tokens, service)
			unchanged, readErr := os.ReadFile(journal)
			if code != 1 || service.applyCalls != 1 || !strings.Contains(errout.String(), "attachment_journal_write_failed") || readErr != nil || !bytes.Equal(encoded, unchanged) {
				t.Fatal("existing default journal was overwritten or applied", code, readErr)
			}
			if layout == "existing" {
				info, err := os.Stat(cache)
				if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0755) {
					t.Fatal("existing cache mode changed", err)
				}
			} else {
				for path := cache; path != dir; path = filepath.Dir(path) {
					if !privatefile.DirectorySafe(path, true) {
						t.Fatal("created cache parent not private")
					}
				}
			}
		})
	}
}

func TestAttachmentUploadCacheFailureDoesNotApply(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("XDG cache override is specific to Linux in the supported upload platforms")
	}
	for _, kind := range []string{"file", "symlink", "parent-file", "parent-symlink", "unwritable", "group-writable-cache", "world-writable-cache", "parent-writable", "public-c6s", "public-uploads", "c6s-symlink", "uploads-symlink", "c6s-file", "uploads-file"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "unwritable" && os.Geteuid() == 0 {
				t.Skip("root can bypass directory write permission")
			}
			dir := attachmentTestTempDir(t)
			cache := filepath.Join(dir, "cache")
			outside := filepath.Join(dir, "outside")
			if err := os.Mkdir(outside, 0700); err != nil {
				t.Fatal(err)
			}
			var setupErr error
			switch kind {
			case "file", "parent-file":
				setupErr = os.WriteFile(cache, []byte("untouched"), 0600)
			case "symlink", "parent-symlink":
				setupErr = os.Symlink(outside, cache)
			case "unwritable":
				setupErr = os.Mkdir(cache, 0500)
				t.Cleanup(func() { _ = os.Chmod(cache, 0700) })
			case "group-writable-cache", "world-writable-cache", "parent-writable":
				setupErr = os.Mkdir(cache, 0700)
				if setupErr == nil {
					mode := os.FileMode(0770)
					if kind == "world-writable-cache" {
						mode = 0702
					}
					setupErr = os.Chmod(cache, mode)
				}
			case "public-c6s":
				setupErr = os.MkdirAll(filepath.Join(cache, "c6s"), 0755)
				if setupErr == nil {
					setupErr = os.Chmod(filepath.Join(cache, "c6s"), 0755)
				}
			case "public-uploads":
				setupErr = os.MkdirAll(filepath.Join(cache, "c6s"), 0700)
				if setupErr == nil {
					setupErr = os.Mkdir(filepath.Join(cache, "c6s", "attachment-uploads"), 0755)
				}
				if setupErr == nil {
					setupErr = os.Chmod(filepath.Join(cache, "c6s", "attachment-uploads"), 0755)
				}
			case "c6s-symlink", "c6s-file", "uploads-symlink", "uploads-file":
				path := filepath.Join(cache, "c6s")
				if strings.HasPrefix(kind, "uploads-") {
					path = filepath.Join(path, "attachment-uploads")
				}
				setupErr = os.MkdirAll(filepath.Dir(path), 0700)
				if setupErr == nil {
					if strings.HasSuffix(kind, "symlink") {
						setupErr = os.Symlink(outside, path)
					} else {
						setupErr = os.WriteFile(path, []byte("untouched"), 0600)
					}
				}
			}
			if setupErr != nil {
				t.Fatal(setupErr)
			}
			if strings.HasPrefix(kind, "parent-") {
				cache = filepath.Join(cache, "nested", "cache")
			}
			t.Setenv("XDG_CACHE_HOME", cache)
			source := filepath.Join(dir, "source.bin")
			if err := os.WriteFile(source, []byte("SYNTHETIC_PRIVATE_CACHE_FAILURE"), 0600); err != nil {
				t.Fatal(err)
			}
			profiles := account.NewFileStore(filepath.Join(dir, "accounts.json"))
			now := time.Now()
			profile, err := profiles.Upsert("https://synthetic.invalid", "google", "test", "usr_test", "org_test", now.Add(time.Hour), now)
			if err != nil {
				t.Fatal(err)
			}
			tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic-token")}}
			service := &attachmentUploadFixture{}
			var out, errout bytes.Buffer
			code := runAttachmentUpload([]string{commandUploadItem, "--file", source, "--json"}, &out, &errout, profiles, tokens, service)
			if code != 1 || out.Len() != 0 || !strings.Contains(errout.String(), "attachment_journal_write_failed") || service.planCalls != 1 || service.applyCalls != 0 {
				t.Fatalf("failure reached apply: exit=%d plan=%d apply=%d stdout=%q stderr=%q", code, service.planCalls, service.applyCalls, out.String(), errout.String())
			}
			if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
				t.Fatal("unsafe cache target changed", err)
			}
			if err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if strings.HasPrefix(entry.Name(), ".c6s-ciphertext-") || strings.HasPrefix(entry.Name(), "att_") {
					t.Fatalf("journal created on cache initialization failure: %s", path)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(errout.String(), "SYNTHETIC_PRIVATE") || strings.Contains(errout.String(), source) {
				t.Fatal("plaintext escaped on failure")
			}
		})
	}
}
