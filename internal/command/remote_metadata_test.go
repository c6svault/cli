package command

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

func TestRemoteListInspectMetadataOnlyRegardlessOfFieldPolicy(t *testing.T) {
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := profiles.Upsert("https://c6s.example.invalid", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic-token")}}
	fields := []typedvault.Field{
		{ID: "a", Label: "Text", Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent", Value: "sentinel-text"},
		{ID: "b", Label: "URL", Kind: "url", Sensitivity: "protected", AgentPolicy: "approved_injection", Value: "https://sentinel-url.invalid"},
		{ID: "c", Label: "Email", Kind: "email", Sensitivity: "protected", AgentPolicy: "reference_only", Value: "sentinel-email@example.invalid"},
		{ID: "d", Label: "OTP", Kind: "totp_seed", Sensitivity: "secret", AgentPolicy: "never_agent", Value: "sentinel-otp"},
		{ID: "e", Label: "Key", Kind: "private_key", Sensitivity: "secret", AgentPolicy: "approved_injection", Value: "sentinel-key"},
		{ID: "f", Label: "Group", Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent", Role: "ITEM_GROUP", Value: "sentinel-malformed-group"},
	}
	item := typedvault.Item{ID: "itm_remote", Title: "Synthetic item", Kind: "custom", Revision: 7, Favorite: true, Sections: []typedvault.Section{{ID: "sec", Fields: fields}}}
	service := &remotePolicyService{items: []typedvault.Item{item}}
	for _, args := range [][]string{{"list", "--remote", "--json"}, {"inspect", item.ID, "--remote", "--json"}} {
		var out, errout bytes.Buffer
		if runRemoteItems(args, &out, &errout, profiles, tokens, service) != 0 {
			t.Fatal("read failed", errout.String())
		}
		for _, f := range fields {
			if strings.Contains(out.String()+errout.String(), f.Value) {
				t.Fatal("field value escaped metadata projection")
			}
		}
		if strings.Contains(out.String(), `"context"`) || strings.Contains(out.String(), `"value"`) {
			t.Fatal("value-shaped JSON field")
		}
		if args[0] == "list" {
			var rows []typedvault.Summary
			if json.Unmarshal(out.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].ID != item.ID || rows[0].Title != item.Title || rows[0].Kind != item.Kind || rows[0].Revision != 7 || !rows[0].Favorite || rows[0].FieldCount != len(fields) {
				t.Fatal("ordinary summary metadata lost")
			}
		}
	}
	if service.fullReads != 0 || service.metadataReads != 2 || service.puts != 0 {
		t.Fatal("read opened full service or mutated")
	}
	// A service lacking the metadata path must fail closed, not read full items.
	legacy := &remoteEditService{items: []typedvault.Item{item}}
	var out, errout bytes.Buffer
	if runRemoteItems([]string{"list", "--remote", "--json"}, &out, &errout, profiles, tokens, legacy) == 0 || legacy.reads != 0 || out.Len() != 0 {
		t.Fatal("metadata fallback opened protected values")
	}
}

type deletingRemoteService struct {
	organizationFiles
	remotePolicyService
	deleted []string
}

func (s *deletingRemoteService) Delete(_ context.Context, _ account.Profile, _, item string, revision uint64) error {
	s.deleted = append(s.deleted, fmt.Sprintf("%s@%d", item, revision))
	return s.err
}

func (s *deletingRemoteService) Attachments(context.Context, account.Profile, string, string) ([]remote.AttachmentMetadata, error) {
	return nil, nil
}

func (s *deletingRemoteService) DeleteAttachment(_ context.Context, _ account.Profile, _, item, attachment string, revision uint64) error {
	s.deleted = append(s.deleted, fmt.Sprintf("%s/%s@%d", item, attachment, revision))
	return s.err
}

func TestRemoteDeleteNeverReadsValues(t *testing.T) {
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := profiles.Upsert("https://c6s.example.invalid", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic-token")}}
	service := &deletingRemoteService{remotePolicyService: remotePolicyService{items: []typedvault.Item{remotePolicyFixture()}}}
	var out, errout bytes.Buffer
	if runRemoteItems([]string{"delete", "itm_remote", "--remote", "--yes", "--json"}, &out, &errout, profiles, tokens, service) != 0 || !strings.Contains(out.String(), `"deleted":true`) {
		t.Fatal(out.String(), errout.String())
	}
	attachment := []string{"delete", "itm_remote", "att_file", "--revision", "3", "--yes"}
	if runRemoteAttachments(attachment, &out, &errout, profiles, tokens, service) != 0 {
		t.Fatal(errout.String())
	}
	if service.fullReads != 0 || strings.Join(service.deleted, " ") != "itm_remote@7 itm_remote/att_file@3" {
		t.Fatalf("full reads %d, deleted %v", service.fullReads, service.deleted)
	}
	if runRemoteItems([]string{"delete", "itm_other", "--remote", "--yes"}, &out, &errout, profiles, tokens, service) != 1 ||
		runRemoteAttachments(attachment[:5], &out, &errout, profiles, tokens, service) != 2 || len(service.deleted) != 2 {
		t.Fatal("an unknown item or an unconfirmed file was deleted")
	}
	service.err = remote.ErrRemoteRejected
	if runRemoteItems([]string{"delete", "itm_remote", "--remote", "--yes"}, &out, &errout, profiles, tokens, service) != 1 || runRemoteAttachments(attachment, &out, &errout, profiles, tokens, service) != 1 {
		t.Fatal("a refused deletion reported success")
	}
}
