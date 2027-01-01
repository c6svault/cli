package bitwardenimport

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseRejectsPasskeysWithoutPartialResults(t *testing.T) {
	for _, value := range []string{`[{"keyValue":"synthetic-key-material","credentialId":"synthetic-credential-id"}]`, `[{}]`, `[null]`, `["synthetic-key-material"]`, `{}`, `"synthetic-key-material"`, `1`, `false`, `[{}],"fido2Credentials":[]`, `{},"fido2Credentials":null`, `[{}],"FIDO2CREDENTIALS":[]`} {
		for _, wrapped := range []bool{false, true} {
			t.Run(fmt.Sprintf("value_%s/wrapped_%t", value, wrapped), func(t *testing.T) {
				input := `[{"type":2,"name":"Synthetic note","notes":"synthetic-note"},{"type":1,"name":"synthetic-private-title","login":{"password":"synthetic-password","fido2Credentials":` + value + `}}]`
				if wrapped {
					input = `{"items":` + input + `}`
				}
				result, err := Parse(strings.NewReader(input))
				if !errors.Is(err, ErrUnsupportedPasskeys) || err.Error() != "Bitwarden item 2 is invalid: "+ErrUnsupportedPasskeys.Error() {
					t.Fatal("passkeys were not rejected with a value-free item position")
				}
				if !reflect.DeepEqual(result, Result{}) {
					t.Fatal("passkey batch returned partial import results")
				}
			})
		}
	}
}

func TestParseAbsentNullAndEmptyPasskeysPreserveLogin(t *testing.T) {
	input := `[{"type":1,"name":"Synthetic login","login":{"username":"synthetic-user","password":"synthetic-password"}}]`
	control, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{`null`, `[]`, "[ \t\n ]"} {
		withPasskeys := strings.Replace(input, `"login":{`, `"login":{"fido2Credentials":`+value+`,`, 1)
		result, err := Parse(strings.NewReader(withPasskeys))
		if err != nil || !reflect.DeepEqual(result, control) {
			t.Fatal("null or empty passkeys changed supported login fields")
		}
	}
}
