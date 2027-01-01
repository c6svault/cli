package localvault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestExportItemOpensOnlySelectedEnvelopeAndDoesNotWrite(t *testing.T) {
	service := New(filepath.Join(t.TempDir(), "vault.json"), newMemoryKeys())
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	selected, err := service.Create(CreateInput{Title: "Selected", Kind: "login", Fields: []FieldInput{
		{Label: "Password", Kind: "concealed", Sensitive: true, Value: "", AgentPolicy: "reference_only"},
		{Label: "Email", Kind: "email", Value: "review@example.invalid", AgentPolicy: "reference_only"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := service.Create(CreateInput{Title: "Other", Kind: "custom"})
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt only an unrelated synthetic envelope: bulk Export must fail, but
	// exact-item Export must not decrypt the unrelated entry.
	vault, _, err := service.load()
	if err != nil {
		t.Fatal(err)
	}
	for index := range vault.Items {
		if vault.Items[index].ID == other.ID {
			vault.Items[index].SecretEnvelope = "invalid"
		}
	}
	if err := service.write(vault); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(service.path)
	if err != nil {
		t.Fatal(err)
	}
	item, err := service.ExportItem(selected.ID)
	if err != nil || item.ID != selected.ID || len(item.Fields) != 2 || item.Fields[0].Value != "" || item.Fields[1].Value != "review@example.invalid" {
		t.Fatal("selected export lost content or opened an unrelated envelope")
	}
	if _, err := service.Export(); err == nil {
		t.Fatal("synthetic corruption did not exercise envelope isolation")
	}
	if _, err := service.ExportItem("itm_missing"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("missing item error = %v", err)
	}
	after, err := os.ReadFile(service.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("export modified encrypted local state")
	}
	if err := service.Delete(selected.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ExportItem(selected.ID); !errors.Is(err, ErrItemNotFound) {
		t.Fatal("export accepted a deleted local item")
	}
}

func TestSelectedHostedReceiptPreservesUnrelatedCiphertext(t *testing.T) {
	service := New(filepath.Join(t.TempDir(), "vault.json"), newMemoryKeys())
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	selected, err := service.Create(CreateInput{Title: "Selected", Kind: "login"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := service.Create(CreateInput{Title: "Other", Kind: "custom"})
	if err != nil {
		t.Fatal(err)
	}
	before, _, err := service.load()
	if err != nil {
		t.Fatal(err)
	}
	_, unchanged, err := findDiskItem(before, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RecordHostedBinding(selected.ID, selected.Revision, "itm_01K4Z1T7V8E9N2M3Q4R5S6T7V8", 1, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	after, _, err := service.load()
	if err != nil {
		t.Fatal(err)
	}
	_, observed, err := findDiskItem(after, other.ID)
	if err != nil || !reflect.DeepEqual(unchanged, observed) {
		t.Fatal("selected hosted receipt changed unrelated encrypted record")
	}
}
