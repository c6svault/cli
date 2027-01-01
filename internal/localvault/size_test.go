package localvault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/c6svault/cli/internal/privatefile"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteEnforcesCompleteEncodedSize(t *testing.T) {
	for _, delta := range []int{-1, 0, 1} {
		t.Run(fmt.Sprintf("limit%+d", delta), func(t *testing.T) {
			service := New(filepath.Join(t.TempDir(), "vault.json"), newMemoryKeys())
			if _, err := service.Init(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(service.path)
			if err != nil {
				t.Fatal(err)
			}
			// Synthetic envelope padding isolates the exact encoded-file bound
			// from randomized encryption; real encrypted mutations are below.
			vault := diskVault{Version: fileVersion, OrganizationID: localOrgID, VaultID: localVaultID, Items: []diskItem{{SecretEnvelope: ""}}}
			base, err := json.Marshal(vault)
			if err != nil {
				t.Fatal(err)
			}
			vault.Items[0].SecretEnvelope = strings.Repeat("s", maxFileSize+delta-len(base))
			err = service.write(vault)
			if delta > 0 {
				if err == nil {
					t.Fatal("accepted an encoded vault above the read bound")
				}
				assertVaultUnchanged(t, service, before)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(service.path)
			if err != nil || info.Size() != int64(maxFileSize+delta) || !privatefile.IsPrivate(service.path) {
				t.Fatal("accepted encoded vault has unexpected size or permissions")
			}
			if _, _, err := service.load(); err != nil {
				t.Fatalf("accepted encoded vault is not readable: %v", err)
			}
		})
	}
}

func TestOversizedMutationsPreserveReadableVault(t *testing.T) {
	service := New(filepath.Join(t.TempDir(), "vault.json"), newMemoryKeys())
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	fields := make([]FieldInput, 11)
	for i := range fields {
		fields[i] = FieldInput{Label: fmt.Sprintf("Synthetic field %d", i), Value: strings.Repeat("s", 1<<20), Kind: "concealed", Sensitive: true}
	}
	created, err := service.Create(CreateInput{Title: "Synthetic large note", Kind: "secure_note", Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(service.path)
	if err != nil {
		t.Fatal(err)
	}
	additional := FieldInput{Label: "Synthetic extra field", Value: strings.Repeat("s", 1<<20), Kind: "concealed", Sensitive: true}
	for _, operation := range []struct {
		name string
		run  func() (ItemSummary, error)
	}{
		{"create", func() (ItemSummary, error) {
			return service.Create(CreateInput{Title: "Synthetic extra note", Kind: "secure_note", Fields: []FieldInput{additional}})
		}},
		{"set", func() (ItemSummary, error) { return service.Set(created.ID, additional) }},
	} {
		t.Run(operation.name, func(t *testing.T) {
			if result, err := operation.run(); err == nil || result.ID != "" {
				t.Fatal("oversized mutation reported success")
			}
			assertVaultUnchanged(t, service, before)
			items, err := service.Export()
			if err != nil || len(items) != 1 || items[0].ID != created.ID || items[0].Revision != 1 || len(items[0].Fields) != len(fields) {
				t.Fatal("original item is no longer readable or its metadata changed")
			}
			for i, field := range items[0].Fields {
				if field.Value != fields[i].Value {
					t.Fatal("original field value changed")
				}
			}
		})
	}
}

func assertVaultUnchanged(t *testing.T, service *Service, before []byte) {
	t.Helper()
	after, err := os.ReadFile(service.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("rejected write changed the original encrypted vault")
	}
	if !privatefile.IsPrivate(service.path) {
		t.Fatal("rejected write changed the original vault permissions")
	}
	entries, err := os.ReadDir(filepath.Dir(service.path))
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(service.path) {
		t.Fatal("rejected write left transaction files")
	}
}
