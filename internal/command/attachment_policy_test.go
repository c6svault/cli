package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/remote"
)

const commandPolicyAttachment = "att_01ARZ3NDEKTSV4RRFFQ69G5FAV"

type attachmentPolicyFixture struct {
	organizationFiles
	journal        string
	plans, applies int
	noop           bool
	err            error
	plan           remote.AttachmentPolicyPlan
}

func (s *attachmentPolicyFixture) Attachments(context.Context, account.Profile, string, string) ([]remote.AttachmentMetadata, error) {
	return nil, nil
}
func (s *attachmentPolicyFixture) PlanAttachmentPolicy(_ context.Context, p account.Profile, _, item, attachment string, revision uint64, policy string) (remote.AttachmentPolicyPreparation, error) {
	s.plans++
	result := remote.AttachmentPolicyResult{AttachmentUploadResult: remote.AttachmentUploadResult{ID: attachment, ItemID: item, Revision: revision, State: "ready", AgentPolicy: policy}}
	if s.noop {
		return remote.AttachmentPolicyPreparation{Result: result}, nil
	}
	s.plan = remote.AttachmentPolicyPlan{SchemaVersion: 1, Kind: "attachment_policy", ProfileID: p.ID,
		BaseRevision: revision, Attachment: remote.RestoreAttachment{ID: attachment, ItemID: item, Ciphertext: []byte("opaque ciphertext")}}
	return remote.AttachmentPolicyPreparation{Plan: &s.plan}, nil
}
func (s *attachmentPolicyFixture) ApplyAttachmentPolicy(_ context.Context, _ account.Profile, _ string, plan remote.AttachmentPolicyPlan) (remote.AttachmentPolicyResult, error) {
	s.applies++
	data, err := os.ReadFile(s.journal)
	if err != nil {
		return remote.AttachmentPolicyResult{}, errors.New("missing journal before write")
	}
	var saved remote.AttachmentPolicyPlan
	if json.Unmarshal(data, &saved) != nil || !reflect.DeepEqual(saved, plan) {
		return remote.AttachmentPolicyResult{}, errors.New("journal differs")
	}
	return remote.AttachmentPolicyResult{AttachmentUploadResult: remote.AttachmentUploadResult{ID: plan.Attachment.ID, ItemID: plan.Attachment.ItemID, State: "ready", Revision: plan.BaseRevision + 1, AgentPolicy: "approved_injection"}, Changed: true}, s.err
}

func policyCommandAccounts(t *testing.T) (*account.FileStore, *remotePolicyTokenStore) {
	t.Helper()
	p := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := p.Upsert("https://c6s.example", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return p, &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("SYNTHETIC_CREDENTIAL")}}
}

func TestAttachmentPolicyCommandDurableResumeAndNoCredentialMutation(t *testing.T) {
	profiles, tokens := policyCommandAccounts(t)
	journal := filepath.Join(t.TempDir(), "policy ' journal.json")
	service := &attachmentPolicyFixture{journal: journal, err: errors.New("PRIVATE DIAGNOSTIC")}
	var out, errout bytes.Buffer
	args := []string{"policy", commandUploadItem, commandPolicyAttachment, "--revision", "4", "--agent-policy", "approved_injection", "--journal", journal, "--json"}
	if code := runRemoteAttachments(args, &out, &errout, profiles, tokens, service); code != 1 || out.Len() != 0 || !strings.Contains(errout.String(), "attachment_policy_failed") || strings.Contains(errout.String(), "PRIVATE") {
		t.Fatal("bad failure", code, errout.String())
	}
	if !privatefile.IsPrivate(journal) {
		t.Fatal("journal mode")
	}
	data, _ := os.ReadFile(journal)
	if bytes.Contains(data, []byte("SYNTHETIC_CREDENTIAL")) {
		t.Fatal("credential leak")
	}
	service.err = nil
	out.Reset()
	errout.Reset()
	if code := runAttachmentPolicy([]string{"--resume", journal, "--json"}, &out, &errout, profiles, tokens, service); code != 0 || errout.Len() != 0 || service.plans != 1 || service.applies != 2 || !strings.Contains(out.String(), `"revision":5`) {
		t.Fatal("bad resume", code, out.String(), errout.String())
	}
	profile, err := profiles.Resolve("")
	if err != nil || string(tokens.values[profile.ID]) != "SYNTHETIC_CREDENTIAL" {
		t.Fatal("account mutated")
	}
}

func TestAttachmentPolicyCommandNoopCreatesNoJournal(t *testing.T) {
	profiles, tokens := policyCommandAccounts(t)
	journal := filepath.Join(t.TempDir(), "policy.json")
	service := &attachmentPolicyFixture{journal: journal, noop: true}
	var out, errout bytes.Buffer
	code := runAttachmentPolicy([]string{commandUploadItem, commandPolicyAttachment, "--revision", "4", "--agent-policy", "reference_only", "--journal", journal, "--json"}, &out, &errout, profiles, tokens, service)
	if code != 0 || service.applies != 0 || !strings.Contains(out.String(), `"changed":false`) || errout.Len() != 0 {
		t.Fatal("noop", code, errout.String())
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("noop journal")
	}
}

func TestAttachmentPolicyInitializesMissingDefaultCache(t *testing.T) {
	dir := attachmentTestTempDir(t)
	t.Setenv("HOME", filepath.Join(dir, "home"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "missing", "cache"))
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "missing", "cache"))
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	profiles, tokens := policyCommandAccounts(t)
	journal := filepath.Join(cache, "c6s", "attachment-uploads", commandPolicyAttachment+"-policy-r4.json")
	service := &attachmentPolicyFixture{journal: journal}
	var out, errout bytes.Buffer
	code := runAttachmentPolicy([]string{commandUploadItem, commandPolicyAttachment, "--revision", "4", "--agent-policy", "approved_injection", "--json"}, &out, &errout, profiles, tokens, service)
	if code != 0 || service.plans != 1 || service.applies != 1 || errout.Len() != 0 {
		t.Fatal("default policy journal", code, out.String(), errout.String())
	}
	if !privatefile.IsPrivate(journal) {
		t.Fatal("policy journal not private")
	}
}

func TestAttachmentPolicyInputRejectedBeforeCredentials(t *testing.T) {
	base := []string{commandUploadItem, commandPolicyAttachment, "--revision", "4", "--agent-policy", "approved_injection"}
	for _, args := range [][]string{
		{}, {commandUploadItem}, {commandUploadItem, commandPolicyAttachment},
		{commandUploadItem, commandPolicyAttachment, "--revision", "0", "--agent-policy", "reference_only"},
		{commandUploadItem, commandPolicyAttachment, "--revision", "-1", "--agent-policy", "reference_only"},
		{commandUploadItem, commandPolicyAttachment, "--revision", "04", "--agent-policy", "reference_only"},
		{commandUploadItem, commandPolicyAttachment, "--revision", "9223372036854775807", "--agent-policy", "reference_only"},
		{commandUploadItem, commandPolicyAttachment, "--revision", "4", "--agent-policy", "allow"},
		{"bad-item", commandPolicyAttachment, "--revision", "4", "--agent-policy", "reference_only"},
		append(append([]string{}, base...), "--revision", "4"),
		append(append([]string{}, base...), "--json", "--json"),
		append(append([]string{}, base...), "--file", "/must-not-read"),
		append(append([]string{}, base...), "--resume", "/must-not-read"),
		append(append([]string{}, base...), "--journal", "bad\npath"),
		{"--resume", "-"}, {"--resume", "/missing-policy-journal"},
	} {
		var out, errout bytes.Buffer
		service := &attachmentPolicyFixture{}
		if code := runAttachmentPolicy(args, &out, &errout, nil, nil, service); code == 0 || out.Len() != 0 || service.plans != 0 || service.applies != 0 {
			t.Fatal("invalid args reached service")
		}
	}
}

func TestAttachmentPolicyJournalCannotBeOverwrittenOrConfusedWithUpload(t *testing.T) {
	for _, body := range []string{`{}`, `{"schemaVersion":1,"kind":"attachment_upload"}`, `{"schemaVersion":1,"schemaVersion":2}`, `{"schemaVersion":1,"kind":"attachment_policy","unknown":true}`} {
		journal := filepath.Join(t.TempDir(), "journal.json")
		if err := os.WriteFile(journal, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"--resume", journal, "--json"}, {commandUploadItem, commandPolicyAttachment, "--revision", "4", "--agent-policy", "approved_injection", "--journal", journal}} {
			var out, errout bytes.Buffer
			if code := runAttachmentPolicy(args, &out, &errout, nil, nil, &attachmentPolicyFixture{}); code == 0 {
				t.Fatal("unsafe journal")
			}
			data, _ := os.ReadFile(journal)
			if string(data) != body {
				t.Fatal("journal overwritten")
			}
		}
	}
}

func TestAttachmentPolicyHelpAndQuotedResume(t *testing.T) {
	for _, args := range [][]string{{"attachment", "policy", "-h"}, {"help", "attachment", "policy"}, {"attachment"}} {
		var out, errout bytes.Buffer
		if len(args) == 1 {
			runRemoteAttachments(nil, &out, &errout, nil, nil, nil)
		} else if handled, code := handleHelp(args, &out, &errout); !handled || code != 0 {
			t.Fatal("help failed")
		}
		if !strings.Contains(out.String(), "policy") || errout.Len() != 0 {
			t.Fatal("help missing")
		}
	}
	var stderr bytes.Buffer
	attachmentPolicyServiceFailure(&stderr, false, "profile-test", &remote.Rejection{StatusCode: 409}, "/private/journal'quoted.json")
	if !strings.Contains(stderr.String(), "attachment policy --resume "+shellQuoteArgument("/private/journal'quoted.json")) || strings.Contains(stderr.String(), "upload --resume") || strings.Contains(stderr.String(), "vault reconcile") {
		t.Fatal("unsafe resume hint", stderr.String())
	}
}
