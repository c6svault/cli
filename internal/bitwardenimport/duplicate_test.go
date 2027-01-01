package bitwardenimport

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseRejectsDuplicateMembersWithoutPartialResults(t *testing.T) {
	for name, input := range map[string]string{
		"document items":      `{"items":[{"type":2,"name":"Synthetic first","notes":"synthetic-first-value"}],"items":[{"type":2,"name":"Synthetic second","notes":"synthetic-second-value"}]}`,
		"item notes":          `[{"type":2,"name":"Synthetic note","notes":"synthetic-first-value","notes":"synthetic-second-value"}]`,
		"login password":      `[{"type":1,"name":"Synthetic login","login":{"password":"synthetic-first-value","password":"synthetic-second-value"}}]`,
		"login object":        `[{"type":1,"name":"Synthetic login","login":{"password":"synthetic-first-value"},"login":{"password":"synthetic-second-value"}}]`,
		"custom fields":       `[{"type":2,"name":"Synthetic note","fields":[{"name":"Synthetic first","value":"synthetic-first-value"}],"fields":[{"name":"Synthetic second","value":"synthetic-second-value"}]}]`,
		"custom value":        `[{"type":2,"name":"Synthetic note","fields":[{"name":"Synthetic field","value":"synthetic-first-value","value":"synthetic-second-value"}]}]`,
		"website uri":         `[{"type":1,"name":"Synthetic login","login":{"uris":[{"uri":"https://first.example.invalid","uri":"https://second.example.invalid"}]}}]`,
		"case alias":          `[{"type":1,"name":"Synthetic login","login":{"password":"synthetic-first-value","PASSWORD":"synthetic-second-value"}}]`,
		"escaped alias":       `[{"type":1,"name":"Synthetic login","login":{"password":"synthetic-first-value","pass\u0077ord":"synthetic-second-value"}}]`,
		"unicode fold alias":  `[{"type":1,"name":"Synthetic login","login":{"password":"synthetic-first-value","paſſword":"synthetic-second-value"}}]`,
		"document case alias": `{"items":[{"type":2,"name":"Synthetic first"}],"ITEMS":[{"type":2,"name":"Synthetic second"}]}`,
		"item type":           `[{"type":2,"type":1,"name":"Synthetic login","login":{"password":"synthetic-value"}}]`,
		"item name":           `[{"type":2,"name":"Synthetic first","name":"Synthetic second"}]`,
		"favorite":            `[{"type":2,"name":"Synthetic note","favorite":true,"favorite":false}]`,
		"username":            `[{"type":1,"name":"Synthetic login","login":{"username":"synthetic-first-value","username":"synthetic-second-value"}}]`,
		"totp":                `[{"type":1,"name":"Synthetic login","login":{"totp":"JBSWY3DPEHPK3PXP","totp":""}}]`,
		"uris":                `[{"type":1,"name":"Synthetic login","login":{"uris":[{"uri":"https://first.example.invalid"}],"uris":[]}}]`,
		"custom name":         `[{"type":2,"name":"Synthetic note","fields":[{"name":"Synthetic first","name":"Synthetic second","value":"synthetic-value"}]}]`,
		"custom type":         `[{"type":2,"name":"Synthetic note","fields":[{"name":"Synthetic field","value":"synthetic-value","type":1,"type":0}]}]`,
		"same repeated value": `[{"type":2,"name":"Synthetic note","notes":"synthetic-value","notes":"synthetic-value"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			result, err := Parse(strings.NewReader(input))
			if err == nil {
				t.Fatal("ambiguous input silently discarded supported import data")
			}
			if !reflect.DeepEqual(result, Result{}) {
				t.Fatal("ambiguous input returned partial import results")
			}
			if strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), "example.invalid") {
				t.Fatal("ambiguous input error exposed source data")
			}
		})
	}
}

func TestParseUniqueMembersPreserveUnknownMetadataAndArrayEntries(t *testing.T) {
	input := `[{"type":1,"name":"Synthetic login","login":{"username":"synthetic-user","password":"synthetic-password","uris":[{"uri":"https://first.example.invalid"},{"uri":"https://second.example.invalid"}]},"fields":[{"name":"Label","value":"synthetic-first"},{"name":"Label","value":"synthetic-second"},{"name":"label","value":"synthetic-third"}]}]`
	control, err := Parse(strings.NewReader(input))
	if err != nil || control.Fields != 7 {
		t.Fatal("supported control did not preserve all array entries")
	}
	for _, fixture := range []string{
		`{"items":` + input + `,"customMetadata":{"Case":"synthetic-first","case":"synthetic-second","password":"synthetic-first","password":"synthetic-second"}}`,
		strings.Replace(input, `"type":1`, `"unknown":1e10000,"unknown":{"items":[],"items":[],"fields":{"name":"first","NAME":"second"}},"type":1`, 1),
		strings.ReplaceAll(input, `"password":`, `"PASSWORD":`),
		strings.ReplaceAll(input, `"password":`, `"paſſword":`),
		strings.ReplaceAll(input, `"password":`, `"pass\u0077ord":`),
	} {
		result, err := Parse(strings.NewReader(fixture))
		if err != nil || !reflect.DeepEqual(result, control) {
			t.Fatal("unique known members, array entries, or ignored metadata changed")
		}
	}
}

func TestParseIgnoresDeepUnknownMetadata(t *testing.T) {
	input := `[{"type":2,"name":"Synthetic note","unknown":` + strings.Repeat("[", 1000) + `0` + strings.Repeat("]", 1000) + `}]`
	if result, err := Parse(strings.NewReader(input)); err != nil || len(result.Items) != 1 {
		t.Fatal("valid unknown nested metadata changed")
	}
}

func FuzzParseBitwardenJSON(f *testing.F) {
	for _, input := range []string{
		`[{"type":2,"name":"Synthetic note","notes":"synthetic-value"}]`,
		`{"items":[{"type":2,"name":"Synthetic first"}],"items":[{"type":2,"name":"Synthetic second"}]}`,
		`[{"type":1,"name":"Synthetic login","login":{"password":"first","paſſword":"second"}}]`,
	} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64<<10 {
			t.Skip()
		}
		result, err := Parse(strings.NewReader(input))
		if err != nil && !reflect.DeepEqual(result, Result{}) {
			t.Fatal("invalid input returned a partial batch")
		}
	})
}
