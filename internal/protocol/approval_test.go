package protocol

import (
	"strings"
	"testing"
)

func TestBuiltinApprovalFixture(t *testing.T) {
	fixture, err := BuiltinApprovalFixture()
	if err != nil {
		t.Fatal(err)
	}
	if fixture.ExpectedCanonicalHex == "" || fixture.ExpectedDigestHex == "" {
		t.Skip("fixture outputs have not been frozen yet")
	}
	if err := fixture.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalDigestChangesWithImmutableFields(t *testing.T) {
	fixture, err := BuiltinApprovalFixture()
	if err != nil {
		t.Fatal(err)
	}
	original, err := fixture.Payload.Digest()
	if err != nil {
		t.Fatal(err)
	}

	mutated := fixture.Payload
	mutated.RequestID += "x"
	changed, err := mutated.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if original == changed {
		t.Fatal("requestId mutation did not change digest")
	}
}

func TestApprovalPayloadRejectsNonCanonicalValues(t *testing.T) {
	fixture, err := BuiltinApprovalFixture()
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]func(*ApprovalPayload){
		"uppercase hash": func(payload *ApprovalPayload) {
			payload.InputsHash = strings.ToUpper(payload.InputsHash)
		},
		"short nonce": func(payload *ApprovalPayload) {
			payload.Nonce = "AA"
		},
		"invalid decision": func(payload *ApprovalPayload) {
			payload.Decision = "later"
		},
		"invalid expiry": func(payload *ApprovalPayload) {
			payload.ExpiresAtUnixMillis = payload.IssuedAtUnixMillis
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			payload := fixture.Payload
			mutate(&payload)
			if _, err := payload.CanonicalBytes(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
