package localvault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/privatefile"
)

type memoryKeys struct {
	values map[string][]byte
}

func newMemoryKeys() *memoryKeys { return &memoryKeys{values: map[string][]byte{}} }

func (s *memoryKeys) Get(account string) ([]byte, error) {
	value, ok := s.values[account]
	if !ok {
		return nil, deviceidentity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func (s *memoryKeys) Set(account string, value []byte) error {
	s.values[account] = append([]byte(nil), value...)
	return nil
}

func (s *memoryKeys) Delete(account string) error {
	delete(s.values, account)
	return nil
}

func (*memoryKeys) Protection() string { return "memory_test" }

func testService(t *testing.T) *Service {
	t.Helper()
	service := New(filepath.Join(t.TempDir(), "vault.json"), newMemoryKeys())
	service.random = bytes.NewReader(bytes.Repeat([]byte{0x42}, 1024))
	service.now = func() time.Time { return time.Date(2026, 8, 29, 1, 2, 3, 0, time.UTC) }
	return service
}

func TestVaultLifecycleEncryptsValuesAndRedactsInspection(t *testing.T) {
	service := testService(t)
	status, err := service.Init()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Initialized || status.ItemCount != 0 {
		t.Fatalf("status = %#v", status)
	}

	created, err := service.Create(CreateInput{
		Title: "Production API", Kind: "api_credential",
		Fields: []FieldInput{{Label: "Token", Value: "highly-sensitive-value", Kind: "concealed", Sensitive: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Revision != 1 || created.FieldCount != 1 {
		t.Fatalf("created = %#v", created)
	}

	raw, err := os.ReadFile(service.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range []string{"Production API", "Token", "highly-sensitive-value"} {
		if strings.Contains(string(raw), plaintext) {
			t.Fatalf("vault file contains plaintext %q", plaintext)
		}
	}
	if !privatefile.IsPrivate(service.path) {
		t.Fatal("vault permissions are not private")
	}

	inspected, err := service.Inspect(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if inspected.Fields[0].Value != "" {
		t.Fatal("inspection exposed a value")
	}
	revealed, err := service.Reveal(created.ID, "Token")
	if err != nil {
		t.Fatal(err)
	}
	if revealed.Value != "highly-sensitive-value" {
		t.Fatalf("revealed = %#v", revealed)
	}

	updated, err := service.Set(created.ID, FieldInput{Label: "Token", Value: "rotated", Kind: "concealed", Sensitive: true})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision != 2 {
		t.Fatalf("revision = %d", updated.Revision)
	}
	favorite := true
	renamed := "Rotated API"
	edited, err := service.Edit(created.ID, &renamed, nil, &favorite)
	if err != nil {
		t.Fatal(err)
	}
	if edited.Title != renamed || !edited.Favorite || edited.Revision != 3 {
		t.Fatalf("edited = %#v", edited)
	}
	kind := "custom"
	retyped, err := service.Edit(created.ID, nil, &kind, nil)
	if err != nil || retyped.Kind != kind || retyped.Revision != 4 {
		t.Fatalf("retyped = %#v, error = %v", retyped, err)
	}
	removed, err := service.RemoveField(created.ID, "Token")
	if err != nil {
		t.Fatal(err)
	}
	if removed.FieldCount != 0 || removed.Revision != 5 {
		t.Fatalf("removed = %#v", removed)
	}
	if err := service.Delete(created.ID); err != nil {
		t.Fatal(err)
	}
	items, err := service.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("items = %#v", items)
	}
}

func TestHostedBindingAndKeepRemoteResolutionPreserveEncryptedLocalBranch(t *testing.T) {
	service := testService(t)
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(CreateInput{
		Title: "Signing", Kind: "certificate",
		Fields: []FieldInput{{Label: "Password", Value: "never-print", Kind: "concealed", Sensitive: true, AgentPolicy: "reference_only"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	hostedID := "itm_01K4Z1T7V8E9N2M3Q4R5S6T7V8"
	if err := service.RecordHostedBinding(created.ID, created.Revision, hostedID, 8, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	bound, err := service.Inspect(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if bound.SyncDisposition != SyncHosted || bound.HostedItemID != hostedID || bound.HostedRevision != 8 || bound.Fields[0].Value != "" {
		t.Fatalf("bound = %#v", bound)
	}

	service.random = bytes.NewReader(bytes.Repeat([]byte{0x43}, 64))
	preserved, err := service.ResolveKeepRemote(created.ID, created.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if preserved.ID == created.ID || preserved.SyncDisposition != SyncLocalOnlyConflictCopy || preserved.HostedItemID != "" || preserved.HostedRevision != 0 {
		t.Fatalf("preserved = %#v", preserved)
	}
	if _, err := service.Inspect(created.ID); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("former local item error = %v", err)
	}
	items, err := service.List()
	if err != nil || len(items) != 1 || items[0].ID != preserved.ID || items[0].SyncDisposition != SyncLocalOnlyConflictCopy {
		t.Fatalf("items = %#v, error = %v", items, err)
	}
	revealed, err := service.Reveal(preserved.ID, "Password")
	if err != nil || revealed.Value != "never-print" {
		t.Fatalf("revealed = %#v, error = %v", revealed, err)
	}
	raw, err := os.ReadFile(service.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range []string{"Signing", "Password", "never-print", SyncLocalOnlyConflictCopy, hostedID} {
		if strings.Contains(string(raw), plaintext) {
			t.Fatalf("vault file contains protected metadata or value %q", plaintext)
		}
	}
}

func TestKeepRemoteResolutionRejectsChangedLocalRevision(t *testing.T) {
	service := testService(t)
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(CreateInput{Title: "Signing", Kind: "certificate"})
	if err != nil {
		t.Fatal(err)
	}
	service.random = bytes.NewReader(bytes.Repeat([]byte{0x43}, 64))
	if _, err := service.ResolveKeepRemote(created.ID, created.Revision+1); err == nil || !strings.Contains(err.Error(), "revision changed") {
		t.Fatalf("error = %v", err)
	}
	if _, err := service.Inspect(created.ID); err != nil {
		t.Fatalf("original item changed: %v", err)
	}
}

func TestVaultRequiresInitializationAndRefusesKeyFileMismatch(t *testing.T) {
	service := testService(t)
	if _, err := service.List(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("error = %v", err)
	}
	service.keys.(*memoryKeys).values[rootKeyAccount] = bytes.Repeat([]byte{1}, 32)
	if _, err := service.Init(); err == nil || !strings.Contains(err.Error(), "without a vault file") {
		t.Fatalf("error = %v", err)
	}
}

func TestVaultRejectsCiphertextTampering(t *testing.T) {
	service := testService(t)
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(CreateInput{Title: "Database", Kind: "database"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(service.path)
	if err != nil {
		t.Fatal(err)
	}
	position := bytes.Index(raw, []byte(`"metadataEnvelope":"`))
	if position < 0 {
		t.Fatal("metadata envelope not found")
	}
	position += len(`"metadataEnvelope":"`)
	if raw[position] == 'A' {
		raw[position] = 'B'
	} else {
		raw[position] = 'A'
	}
	if err := os.WriteFile(service.path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Inspect(created.ID); err == nil {
		t.Fatal("expected tampering to fail")
	}
}

func TestImportCommitsBatchAndRequiresEmptyVault(t *testing.T) {
	service := New(filepath.Join(t.TempDir(), "vault.json"), newMemoryKeys())
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	inputs := []CreateInput{
		{Title: "Login", Kind: "login", Fields: []FieldInput{{Label: "Password", Value: "secret", Kind: "concealed", Sensitive: true, AgentPolicy: "reference_only"}}},
		{Title: "Note", Kind: "secure_note", Fields: []FieldInput{{Label: "Notes", Value: "memo", Kind: "multiline", Sensitive: true, AgentPolicy: "reference_only"}}},
	}
	items, err := service.Import(inputs)
	if err != nil || len(items) != 2 {
		t.Fatalf("items=%#v err=%v", items, err)
	}
	if _, err := service.Import(inputs); err == nil {
		t.Fatal("imported into non-empty vault")
	}
	exported, err := service.Export()
	if err != nil || len(exported) != len(inputs) || exported[0].Fields[0].Value == "" {
		t.Fatalf("exported=%#v err=%v", exported, err)
	}
}

func TestSetAgentPolicyPreservesFieldValueAndMetadata(t *testing.T) {
	service := New(filepath.Join(t.TempDir(), "vault.json"), newMemoryKeys())
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(CreateInput{Title: "Build", Kind: "api_credential", Fields: []FieldInput{{
		Label: "Token", Value: "super-secret", Kind: "concealed", Sensitive: true, AgentPolicy: "reference_only",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	before, err := service.Export()
	if err != nil {
		t.Fatal(err)
	}
	updated, err := service.SetAgentPolicy(created.ID, before[0].Fields[0].ID, "approved_injection")
	if err != nil {
		t.Fatal(err)
	}
	after, err := service.Export()
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision != created.Revision+1 || len(after) != 1 || len(after[0].Fields) != 1 {
		t.Fatalf("updated=%#v after=%#v", updated, after)
	}
	got, want := after[0].Fields[0], before[0].Fields[0]
	if got.Value != want.Value || got.ID != want.ID || got.Label != want.Label || got.Kind != want.Kind || got.Sensitive != want.Sensitive {
		t.Fatalf("field changed beyond policy: before=%#v after=%#v", want, got)
	}
	if got.AgentPolicy != "approved_injection" {
		t.Fatalf("policy=%q", got.AgentPolicy)
	}
}

func TestSetAgentPolicyKeepsTOTPSeedNeverAgent(t *testing.T) {
	service := New(filepath.Join(t.TempDir(), "vault.json"), newMemoryKeys())
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(CreateInput{Title: "OTP", Kind: "custom", Fields: []FieldInput{{
		Label: "Seed", Value: "JBSWY3DPEHPK3PXP", Kind: "totp_seed", Sensitive: true, AgentPolicy: "never_agent",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetAgentPolicy(created.ID, "Seed", "approved_injection"); err == nil {
		t.Fatal("changed TOTP seed policy")
	}
}
