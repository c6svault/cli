package command

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/typedvault"
)

type remotePolicyTokenStore struct{ values map[string][]byte }

func (s *remotePolicyTokenStore) Get(account string) ([]byte, error) {
	value, ok := s.values[account]
	if !ok {
		return nil, errors.New("missing")
	}
	return append([]byte(nil), value...), nil
}
func (s *remotePolicyTokenStore) Set(account string, value []byte) error {
	s.values[account] = append([]byte(nil), value...)
	return nil
}
func (s *remotePolicyTokenStore) Delete(account string) error { delete(s.values, account); return nil }
func (s *remotePolicyTokenStore) Protection() string          { return "test" }

type remotePolicyService struct {
	items         []typedvault.Item
	metadataReads int
	fullReads     int
	puts          int
	err           error
}

func (s *remotePolicyService) Items(context.Context, account.Profile, string, ...string) ([]typedvault.Item, error) {
	s.fullReads++
	return s.items, nil
}
func (s *remotePolicyService) ItemMetadata(ctx context.Context, profile account.Profile, token string, _ []string) ([]typedvault.ItemMetadata, error) {
	return s.MetadataItems(ctx, profile, token)
}
func (s *remotePolicyService) MetadataItems(context.Context, account.Profile, string) ([]typedvault.ItemMetadata, error) {
	s.metadataReads++
	out := make([]typedvault.ItemMetadata, 0, len(s.items))
	for _, item := range s.items {
		out = append(out, item.Metadata())
	}
	return out, nil
}
func (s *remotePolicyService) Put(_ context.Context, _ account.Profile, _ string, _ typedvault.Item) error {
	s.puts++
	return s.err
}
func (s *remotePolicyService) Delete(context.Context, account.Profile, string, string, uint64) error {
	return nil
}

func remotePolicyFixture() typedvault.Item {
	return typedvault.Item{
		ID: "itm_remote", Title: "Signing", Kind: "certificate", Revision: 7,
		Sections: []typedvault.Section{{
			ID: "sec_main",
			Fields: []typedvault.Field{
				{ID: "fld_key", Label: "Private Key", Kind: "private_key", Sensitivity: "secret", AgentPolicy: "reference_only", Value: "super-secret"},
				{ID: "fld_note", Label: "Notes", Kind: "multiline", Sensitivity: "protected", AgentPolicy: "reference_only", Value: "context"},
			},
		}},
	}
}

func TestChangeRemoteAgentPolicyPreservesValuesAndUnrelatedMetadata(t *testing.T) {
	source := remotePolicyFixture()
	updated, changed, err := changeRemoteAgentPolicy([]typedvault.Item{source}, source.ID, "fld_key", "approved_injection")
	if err != nil || !changed || updated.Revision != source.Revision+1 {
		t.Fatalf("changed=%v revision=%d error=%v", changed, updated.Revision, err)
	}
	if updated.Sections[0].Fields[0].Value != "super-secret" || updated.Sections[0].Fields[0].AgentPolicy != "approved_injection" {
		t.Fatalf("updated field = %#v", updated.Sections[0].Fields[0])
	}
	if !reflect.DeepEqual(updated.Sections[0].Fields[1], source.Sections[0].Fields[1]) {
		t.Fatalf("unrelated field changed: %#v", updated.Sections[0].Fields[1])
	}
	if source.Sections[0].Fields[0].AgentPolicy != "reference_only" {
		t.Fatal("source item was mutated before the remote compare-and-swap")
	}
}

func TestChangeRemoteAgentPolicyNoOpDoesNotCreateRevision(t *testing.T) {
	source := remotePolicyFixture()
	updated, changed, err := changeRemoteAgentPolicy([]typedvault.Item{source}, source.ID, "private key", "reference_only")
	if err != nil || changed || updated.Revision != source.Revision {
		t.Fatalf("changed=%v revision=%d error=%v", changed, updated.Revision, err)
	}
}

func TestChangeRemoteAgentPolicyRejectsMissingTargetsAndTOTPEscalation(t *testing.T) {
	source := remotePolicyFixture()
	if _, _, err := changeRemoteAgentPolicy([]typedvault.Item{source}, "itm_missing", "fld_key", "never_agent"); err == nil {
		t.Fatal("missing remote item was accepted")
	}
	if _, _, err := changeRemoteAgentPolicy([]typedvault.Item{source}, source.ID, "fld_missing", "never_agent"); err == nil {
		t.Fatal("missing remote field was accepted")
	}
	source.Sections[0].Fields[0].Kind = "totp_seed"
	source.Sections[0].Fields[0].AgentPolicy = "never_agent"
	if _, _, err := changeRemoteAgentPolicy([]typedvault.Item{source}, source.ID, "fld_key", "approved_injection"); err == nil {
		t.Fatal("TOTP seed policy escalation was accepted")
	}
}

func TestRunRemoteItemPolicyDoesNotPrintValueOrRetryConflict(t *testing.T) {
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("token")}}
	service := &remotePolicyService{items: []typedvault.Item{remotePolicyFixture()}, err: errors.New("concurrent conflict")}
	var stdout, stderr bytes.Buffer
	code := runRemoteItemPolicy("itm_remote", "fld_key", "approved_injection", false, &stdout, &stderr, profiles, tokens, service)
	if code != 1 || service.puts != 1 {
		t.Fatalf("code=%d puts=%d stderr=%q", code, service.puts, stderr.String())
	}
	if strings := stdout.String() + stderr.String(); bytes.Contains([]byte(strings), []byte("super-secret")) {
		t.Fatalf("remote policy output exposed a value: %q", strings)
	}
}
