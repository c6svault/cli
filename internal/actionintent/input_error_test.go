package actionintent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInputDiagnosticIsClosedAndValueFree(t *testing.T) {
	diagnostic := NewInputError("request_input_empty", SecretReference{ItemID: "itm_synthetic", FieldID: "fld_synthetic", Revision: 5, Environment: "SYNTHETIC_INPUT"})
	diagnostic.Operation = "execute"
	data, _ := json.Marshal(diagnostic)
	if parsed, ok := ParseInputError(data); !ok || parsed.Reference.Use != "value" {
		t.Fatal("valid diagnostic rejected")
	}
	for _, mutate := range []func(map[string]any){
		func(m map[string]any) { m["code"] = "unrecognized" },
		func(m map[string]any) { m["message"] = "private-value" },
		func(m map[string]any) { m["grantConsumed"] = true },
		func(m map[string]any) { m["processStarted"] = true },
		func(m map[string]any) { delete(m, "grantConsumed") },
		func(m map[string]any) { m["processStarted"] = nil },
		func(m map[string]any) { m["operation"] = "anything" },
		func(m map[string]any) { m["value"] = "private-value" },
		func(m map[string]any) { m["version"] = 2 },
		func(m map[string]any) { m["reference"].(map[string]any)["fieldId"] = "private\nline" },
	} {
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		mutate(m)
		invalid, _ := json.Marshal(m)
		if _, ok := ParseInputError(invalid); ok {
			t.Fatal("untrusted diagnostic accepted")
		}
	}
	for _, invalid := range [][]byte{append(append([]byte{}, data...), data...), []byte(strings.Repeat("x", 8193)), []byte("private child error")} {
		if _, ok := ParseInputError(invalid); ok {
			t.Fatal("unbounded/trailing output accepted")
		}
	}
	unsafe := NewInputError("request_input_empty", SecretReference{ItemID: "item\nprivate", FieldID: "fld", Revision: 1, Environment: "TOKEN"})
	if unsafe.Reference != nil {
		t.Fatal("unsafe reference echoed")
	}
}
