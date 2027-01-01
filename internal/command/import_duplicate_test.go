package command

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/localvault"
)

func TestBitwardenImportDuplicateMembersLeaveDestinationUnchanged(t *testing.T) {
	for _, state := range []string{"missing", "empty", "populated"} {
		t.Run(state, func(t *testing.T) {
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
			for _, wrapped := range []bool{false, true} {
				for _, yes := range []bool{false, true} {
					for _, machine := range []bool{false, true} {
						t.Run(fmt.Sprintf("wrapped_%t/yes_%t/json_%t", wrapped, yes, machine), func(t *testing.T) {
							duplicate := strings.Replace(importLogin, `"password":"synthetic-password"`, `"password":"synthetic-first-password","PASSWORD":"synthetic-second-password"`, 1)
							inputs := []string{importDocument(importNote+","+duplicate+","+importLogin, wrapped)}
							if wrapped {
								inputs = append(inputs, `{"items":[`+importNote+`],"items":[`+importLogin+`]}`)
							}
							for _, input := range inputs {
								var out, diagnostic bytes.Buffer
								code := runImport(importArgs(yes, machine), strings.NewReader(input), &out, &diagnostic, service)
								if code != 1 || out.Len() != 0 || diagnostic.String() != "Bitwarden import could not be validated\n" {
									t.Fatal("ambiguous batch did not fail with only the value-free diagnostic")
								}
								if keys.calls != calls || !reflect.DeepEqual(before, importDirectory(t, directory)) {
									t.Fatal("ambiguous batch accessed credentials or changed destination state")
								}
							}
						})
					}
				}
			}
		})
	}
}
