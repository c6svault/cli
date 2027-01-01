package bitwardenimport

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestParseListRedactsNothingIntoOutputContract(t *testing.T) {
	result, err := Parse(strings.NewReader(`[
		{"type":1,"name":"Example","favorite":true,"notes":"memo","login":{"username":"person@example.com","password":"secret","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://example.com"}]},"fields":[{"name":"Tenant","value":"prod","type":0}]},
		{"type":2,"name":"Certificate","notes":"-----BEGIN CERTIFICATE-----\nmaterial"}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 2 || result.Counts["login"] != 1 || result.Counts["certificate"] != 1 || result.Fields != 7 {
		t.Fatalf("result = %#v", result)
	}
	login := result.Items[0]
	if login.Kind != "login" || !login.Favorite || login.Fields[1].Kind != "concealed" || login.Fields[2].Kind != "totp_seed" || login.Fields[2].AgentPolicy != "never_agent" {
		t.Fatalf("login = %#v", login)
	}
}

func TestParseRejectsUnsupportedTypesWithoutPartialResults(t *testing.T) {
	for _, itemType := range []int{0, 3, 4, 5, 99} {
		for _, wrapped := range []bool{false, true} {
			t.Run(fmt.Sprintf("type_%d/wrapped_%t", itemType, wrapped), func(t *testing.T) {
				input := fmt.Sprintf(`[{"type":2,"name":"Synthetic note","notes":"synthetic-note-value"},{"type":%d,"name":"synthetic-private-title","notes":"synthetic-private-note","fields":[{"name":"synthetic-label","value":"synthetic-value","type":1}]}]`, itemType)
				if wrapped {
					input = `{"items":` + input + `}`
				}
				result, err := Parse(strings.NewReader(input))
				if !errors.Is(err, ErrUnsupportedItemType) {
					t.Fatalf("unsupported type was not rejected: %v", err)
				}
				if len(result.Items) != 0 || len(result.Counts) != 0 || result.Fields != 0 {
					t.Fatal("invalid batch returned partial import results")
				}
				if got, want := err.Error(), "Bitwarden item 2 is invalid: "+ErrUnsupportedItemType.Error(); got != want {
					t.Fatal("unsupported type error exposed source data or lost the item position")
				}
			})
		}
	}
}

func TestParseWrappedExportAndRejectUnsupportedItem(t *testing.T) {
	result, err := Parse(strings.NewReader(`{"folders":[],"items":[{"type":2,"name":"Note","notes":"value"}]}`))
	if err != nil || len(result.Items) != 1 || result.Items[0].Kind != "secure_note" {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if _, err := Parse(strings.NewReader(`[{"type":99,"name":"Unknown"}]`)); err == nil {
		t.Fatal("accepted unsupported item")
	}
}
