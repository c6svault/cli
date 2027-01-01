package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/localvault"
)

// These are synthetic fixtures, including the complete standard nested card and
// identity field names from Bitwarden's JSON exporter. No real export is used.
const importCard = `{"type":3,"name":"synthetic-card-title","notes":"synthetic-card-note","card":{"cardholderName":"synthetic-holder","expMonth":"synthetic-month","expYear":"synthetic-year","code":"synthetic-code","brand":"synthetic-brand","number":"synthetic-number"},"fields":[{"name":"synthetic-card-label","value":"synthetic-card-value","type":1}]}`
const importIdentity = `{"type":4,"name":"synthetic-identity-title","identity":{"title":"synthetic-title","firstName":"synthetic-first","middleName":"synthetic-middle","lastName":"synthetic-last","address1":"synthetic-address-1","address2":"synthetic-address-2","address3":"synthetic-address-3","city":"synthetic-city","state":"synthetic-state","postalCode":"synthetic-postal","country":"synthetic-country","company":"synthetic-company","email":"synthetic@example.invalid","phone":"synthetic-phone","ssn":"synthetic-ssn","username":"synthetic-username","passportNumber":"synthetic-passport","licenseNumber":"synthetic-license"}}`
const importLogin = `{"type":1,"name":"synthetic-login-title","favorite":true,"notes":"synthetic-login-note","login":{"username":"synthetic-user","password":"synthetic-password","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://example.invalid"},{"uri":"https://second.example.invalid"}]},"fields":[{"name":"Synthetic hidden","value":"synthetic-hidden","type":1}]}`
const importNote = `{"type":2,"name":"synthetic-note-title","notes":"synthetic-note-value","secureNote":{"type":0}}`

func TestBitwardenImportRejectsUnsupportedBatchesBeforeVaultAccess(t *testing.T) {
	for _, fixture := range []struct {
		name, items string
		position    int
	}{
		{"card", importCard, 1},
		{"identity", importIdentity, 1},
		{"card and identity", importCard + "," + importIdentity, 1},
		{"empty card", `{"type":3,"name":"synthetic-card-title","card":{}}`, 1},
		{"empty identity", `{"type":4,"name":"synthetic-identity-title","identity":{}}`, 1},
		{"mixed card", importLogin + "," + importCard + "," + importNote, 2},
		{"mixed identity", importNote + "," + importIdentity + "," + importLogin, 2},
	} {
		for _, wrapped := range []bool{false, true} {
			for _, yes := range []bool{false, true} {
				for _, machine := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/wrapped_%t/yes_%t/json_%t", fixture.name, wrapped, yes, machine), func(t *testing.T) {
						var out, diagnostic bytes.Buffer
						// Nil proves validation stops before any vault or credential access.
						code := runImport(importArgs(yes, machine), strings.NewReader(importDocument(fixture.items, wrapped)), &out, &diagnostic, nil)
						want := fmt.Sprintf("Bitwarden item %d is invalid: unsupported item type; import only login (type 1) and secure-note (type 2) items, keeping unsupported items in Bitwarden\n", fixture.position)
						if code != 1 || out.Len() != 0 || diagnostic.String() != want {
							t.Fatal("unsupported batch did not fail with only a value-free diagnostic")
						}
					})
				}
			}
		}
	}
}

func TestBitwardenImportRejectionLeavesDestinationUnchanged(t *testing.T) {
	for _, state := range []string{"missing", "empty", "populated"} {
		for _, yes := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/yes_%t", state, yes), func(t *testing.T) {
				directory := t.TempDir()
				keys := &importKeys{values: map[string][]byte{}}
				service := localvault.New(filepath.Join(directory, "vault.json"), keys)
				if state != "missing" {
					if _, err := service.Init(); err != nil {
						t.Fatal(err)
					}
				}
				if state == "populated" {
					if _, err := service.Create(localvault.CreateInput{Title: "Synthetic existing note", Kind: "secure_note", Fields: []localvault.FieldInput{{Label: "Notes", Value: "synthetic-existing-value", Kind: "multiline", Sensitive: true}}}); err != nil {
						t.Fatal(err)
					}
				}
				// Bitwarden import has no journal of its own. An existing unrelated
				// transfer journal and all vault transaction files must stay untouched.
				if err := os.WriteFile(filepath.Join(directory, "existing-transfer-journal.json"), []byte(`{"synthetic":"unchanged"}`), 0600); err != nil {
					t.Fatal(err)
				}
				before, calls := importDirectory(t, directory), keys.calls
				for _, unsupported := range []string{importCard, importIdentity} {
					for _, wrapped := range []bool{false, true} {
						var out, diagnostic bytes.Buffer
						input := importDocument(importLogin+","+importNote+","+unsupported, wrapped)
						if code := runImport(importArgs(yes, true), strings.NewReader(input), &out, &diagnostic, service); code != 1 || out.Len() != 0 {
							t.Fatal("mixed batch was not rejected")
						}
						if keys.calls != calls || !reflect.DeepEqual(before, importDirectory(t, directory)) {
							t.Fatal("invalid batch accessed credentials or changed destination state")
						}
					}
				}
			})
		}
	}
}

func TestBitwardenImportPreservesSupportedLoginAndNoteFields(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		for _, yes := range []bool{false, true} {
			t.Run(fmt.Sprintf("wrapped_%t/yes_%t", wrapped, yes), func(t *testing.T) {
				service := &fakeVault{}
				var out, diagnostic bytes.Buffer
				code := runImport(importArgs(yes, true), strings.NewReader(importDocument(importLogin+","+importNote, wrapped)), &out, &diagnostic, service)
				var result importResult
				if code != 0 || diagnostic.Len() != 0 || json.Unmarshal(out.Bytes(), &result) != nil || result.DryRun != !yes || result.Items != 2 || result.Fields != 8 || !reflect.DeepEqual(result.Kinds, map[string]int{"login": 1, "secure_note": 1}) {
					t.Fatal("supported import summary changed")
				}
				if strings.Contains(out.String(), "synthetic") || strings.Contains(out.String(), "JBSWY3DPEHPK3PXP") {
					t.Fatal("supported import output exposed values")
				}
				if !yes {
					if len(service.imported) != 0 {
						t.Fatal("dry run wrote items")
					}
					return
				}
				want := []localvault.CreateInput{
					{Title: "synthetic-login-title", Kind: "login", Favorite: true, Fields: []localvault.FieldInput{
						{Label: "Username", Value: "synthetic-user", Kind: "text", AgentPolicy: "reference_only"},
						{Label: "Password", Value: "synthetic-password", Kind: "concealed", Sensitive: true, AgentPolicy: "reference_only"},
						{Label: "One-time password seed", Value: "JBSWY3DPEHPK3PXP", Kind: "totp_seed", Sensitive: true, AgentPolicy: "never_agent"},
						{Label: "Website", Value: "https://example.invalid", Kind: "url", AgentPolicy: "reference_only"},
						{Label: "Website 2", Value: "https://second.example.invalid", Kind: "url", AgentPolicy: "reference_only"},
						{Label: "Notes", Value: "synthetic-login-note", Kind: "multiline", Sensitive: true, AgentPolicy: "reference_only"},
						{Label: "Synthetic hidden", Value: "synthetic-hidden", Kind: "concealed", Sensitive: true, AgentPolicy: "reference_only"},
					}},
					{Title: "synthetic-note-title", Kind: "secure_note", Fields: []localvault.FieldInput{{Label: "Notes", Value: "synthetic-note-value", Kind: "multiline", Sensitive: true, AgentPolicy: "reference_only"}}},
				}
				if !reflect.DeepEqual(service.imported, want) {
					t.Fatal("supported import changed fields, values, types, or policies")
				}
			})
		}
	}
}

func TestBitwardenImportOtherValidationErrorsRemainRedacted(t *testing.T) {
	for _, input := range []string{
		`[{"type":"synthetic-private-type","name":"synthetic-title"}]`,
		`[{"type":1,"name":"synthetic-title","login":{"totp":"synthetic-invalid-seed"}}]`,
		`[{"type":1,"name":"synthetic-title"}]`,
	} {
		var out, diagnostic bytes.Buffer
		if code := runImport(importArgs(true, true), strings.NewReader(input), &out, &diagnostic, nil); code != 1 || out.Len() != 0 || diagnostic.String() != "Bitwarden import could not be validated\n" {
			t.Fatal("other validation diagnostics changed or exposed input")
		}
	}
}

func importDocument(items string, wrapped bool) string {
	input := "[" + items + "]"
	if wrapped {
		return `{"encrypted":false,"folders":[],"items":` + input + `}`
	}
	return input
}

func importArgs(yes, machine bool) []string {
	args := []string{"bitwarden"}
	if yes {
		args = append(args, "--yes")
	}
	if machine {
		args = append(args, "--json")
	}
	return args
}

func importDirectory(t *testing.T, directory string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]string{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		result[entry.Name()] = string(data)
	}
	return result
}

type importKeys struct {
	values map[string][]byte
	calls  int
}

func (k *importKeys) Get(account string) ([]byte, error) {
	k.calls++
	if value, ok := k.values[account]; ok {
		return append([]byte(nil), value...), nil
	}
	return nil, deviceidentity.ErrNotFound
}

func (k *importKeys) Set(account string, value []byte) error {
	k.calls++
	k.values[account] = append([]byte(nil), value...)
	return nil
}

func (k *importKeys) Delete(string) error {
	k.calls++
	return errors.New("unexpected key deletion")
}

func (*importKeys) Protection() string { return "synthetic-memory" }
