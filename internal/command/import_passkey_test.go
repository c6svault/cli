package command

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/localvault"
)

// Synthetic placeholders cover Bitwarden's exported passkey fields without
// constructing a usable credential or using an account or real export.
const importPasskeyCredentials = `[{"credentialId":"synthetic-credential-id","keyType":"synthetic-key-type","keyAlgorithm":"synthetic-algorithm","keyCurve":"synthetic-curve","keyValue":"synthetic-key-value","rpId":"example.invalid","userHandle":"synthetic-handle","userName":"synthetic-user-name","counter":"0","rpName":"synthetic-rp-name","userDisplayName":"synthetic-display-name","discoverable":"true","creationDate":"2026-01-01T00:00:00.000Z"}]`
const importPasskeyDiagnostic = "passkey credentials are not supported; keep passkey-containing items in Bitwarden and import only logins with absent, null, or empty fido2Credentials arrays"

func importLoginWithPasskeys(credentials string) string {
	return strings.Replace(importLogin, `"login":{`, `"login":{"fido2Credentials":`+credentials+`,`, 1)
}

func TestBitwardenImportRejectsPasskeyBatches(t *testing.T) {
	for _, fixture := range []struct{ name, value string }{
		{"populated", importPasskeyCredentials},
		{"multiple", strings.TrimSuffix(importPasskeyCredentials, "]") + `,{"keyValue":"synthetic-second-key"}]`},
		{"empty credential", `[{}]`},
		{"null entry", `[null]`},
		{"string entry", `["synthetic-private-value"]`},
		{"object", `{"keyValue":"synthetic-private-value"}`},
		{"string", `"synthetic-private-value"`},
		{"number", `1`},
		{"boolean", `false`},
		{"populated then empty", importPasskeyCredentials + `,"fido2Credentials":[]`},
		{"object then null", `{},"fido2Credentials":null`},
		{"populated then case variant", importPasskeyCredentials + `,"FIDO2CREDENTIALS":[]`},
	} {
		for _, wrapped := range []bool{false, true} {
			for _, yes := range []bool{false, true} {
				for _, machine := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/wrapped_%t/yes_%t/json_%t", fixture.name, wrapped, yes, machine), func(t *testing.T) {
						service := &fakeVault{}
						var out, diagnostic bytes.Buffer
						input := importDocument(importNote+","+importLoginWithPasskeys(fixture.value)+","+importLogin, wrapped)
						code := runImport(importArgs(yes, machine), strings.NewReader(input), &out, &diagnostic, service)
						want := "Bitwarden item 2 is invalid: " + importPasskeyDiagnostic + "\n"
						if code != 1 || out.Len() != 0 || diagnostic.String() != want || len(service.imported) != 0 {
							t.Fatal("passkey batch did not fail atomically with only a value-free diagnostic")
						}
					})
				}
			}
		}
	}
}

func TestBitwardenImportPasskeyOnlyRejectsBeforeVaultAccess(t *testing.T) {
	for _, yes := range []bool{false, true} {
		var out, diagnostic bytes.Buffer
		// A nil service proves a passkey-only login stops before vault access.
		input := `[{"type":1,"name":"synthetic-passkey-only","login":{"fido2Credentials":` + importPasskeyCredentials + `}}]`
		if code := runImport(importArgs(yes, true), strings.NewReader(input), &out, &diagnostic, nil); code != 1 || out.Len() != 0 || diagnostic.String() != "Bitwarden item 1 is invalid: "+importPasskeyDiagnostic+"\n" {
			t.Fatal("passkey-only login was not safely rejected")
		}
	}
}

func TestBitwardenImportPasskeyRejectionLeavesDestinationUnchanged(t *testing.T) {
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
				if err := os.WriteFile(filepath.Join(directory, "existing-transfer-journal.json"), []byte(`{"synthetic":"unchanged"}`), 0600); err != nil {
					t.Fatal(err)
				}
				before, calls := importDirectory(t, directory), keys.calls
				for _, credentials := range []string{importPasskeyCredentials, `{}`, `"synthetic-invalid-shape"`} {
					for _, wrapped := range []bool{false, true} {
						var out, diagnostic bytes.Buffer
						input := importDocument(importLogin+","+importNote+","+importLoginWithPasskeys(credentials), wrapped)
						if code := runImport(importArgs(yes, true), strings.NewReader(input), &out, &diagnostic, service); code != 1 || out.Len() != 0 || diagnostic.String() != "Bitwarden item 3 is invalid: "+importPasskeyDiagnostic+"\n" {
							t.Fatal("passkey batch was not rejected")
						}
						if keys.calls != calls || !reflect.DeepEqual(before, importDirectory(t, directory)) {
							t.Fatal("passkey batch accessed credentials or changed destination state")
						}
					}
				}
			})
		}
	}
}

func TestBitwardenImportEmptyPasskeyArrayPreservesSupportedFields(t *testing.T) {
	for _, credentials := range []string{"", `null`, `[]`, "[ \n\t ]"} {
		for _, wrapped := range []bool{false, true} {
			for _, yes := range []bool{false, true} {
				t.Run(fmt.Sprintf("credentials_%q/wrapped_%t/yes_%t", credentials, wrapped, yes), func(t *testing.T) {
					fixture := importLogin
					if credentials != "" {
						fixture = importLoginWithPasskeys(credentials)
					}
					service, control := &fakeVault{}, &fakeVault{}
					var out, diagnostic, controlOut, controlDiagnostic bytes.Buffer
					code := runImport(importArgs(yes, true), strings.NewReader(importDocument(fixture+","+importNote, wrapped)), &out, &diagnostic, service)
					controlCode := runImport(importArgs(yes, true), strings.NewReader(importDocument(importLogin+","+importNote, wrapped)), &controlOut, &controlDiagnostic, control)
					var result importResult
					if code != 0 || controlCode != 0 || diagnostic.Len() != 0 || controlDiagnostic.Len() != 0 || json.Unmarshal(out.Bytes(), &result) != nil || result.DryRun != !yes || result.Items != 2 || result.Fields != 8 || out.String() != controlOut.String() || !reflect.DeepEqual(service.imported, control.imported) {
						t.Fatal("absent, null, or empty passkey array changed supported import fields or output")
					}
				})
			}
		}
	}
}
