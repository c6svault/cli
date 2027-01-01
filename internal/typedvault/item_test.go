package typedvault

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/cryptobox"
)

func TestOpenReadsSharedSwiftV2Document(t *testing.T) {
	root := bytes.Repeat([]byte{7}, 32)
	metadata := metadataDocument{
		SchemaVersion: 2, Title: "Production API", Kind: "api_credential", Favorite: true,
		Sections: []metadataSection{{ID: "sec_one", Title: "Credential", Fields: []metadataField{
			{ID: "fld_key", Label: "API credential", Kind: "concealed", Sensitivity: "secret", AgentPolicy: "approved_injection"},
			{ID: "fld_url", Label: "Endpoint", Kind: "url", Sensitivity: "protected", AgentPolicy: "reference_only"},
		}}},
	}
	secret := secretDocument{SchemaVersion: 2, Values: map[string]string{"fld_key": "private-value", "fld_url": "https://api.example"}}
	metadataJSON, _ := json.Marshal(metadata)
	secretJSON, _ := json.Marshal(secret)
	metadataKey, _ := derive(root, "c6s.vault.metadata-key.v1\x00")
	secretKey, _ := derive(root, "c6s.vault.secret-key.v1\x00")
	metadataEnvelope, _ := cryptobox.Seal(metadataKey, context("org_test", "vlt_test", "itm_test", 3, cryptobox.ClassificationMetadata), metadataJSON)
	secretEnvelope, _ := cryptobox.Seal(secretKey, context("org_test", "vlt_test", "itm_test", 3, cryptobox.ClassificationSecret), secretJSON)

	item, err := Open(root, "org_test", "vlt_test", "itm_test", 3, metadataEnvelope, secretEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	if item.Kind != "api_credential" || item.Fields()[0].Value != "private-value" || item.Fields()[0].AgentPolicy != "approved_injection" {
		t.Fatalf("item = %#v", item)
	}
	summary := item.Summary()
	raw, _ := json.Marshal(summary)
	if strings.Contains(string(raw), "https://api.example") || strings.Contains(string(raw), `"context"`) || summary.FieldCount != 2 {
		t.Fatalf("summary = %#v", summary)
	}
}

func TestOpenRejectsSecretFieldSubstitution(t *testing.T) {
	root := bytes.Repeat([]byte{8}, 32)
	metadata := metadataDocument{SchemaVersion: 2, Title: "Item", Kind: "custom", Sections: []metadataSection{{ID: "sec_one", Fields: []metadataField{{ID: "fld_one", Label: "Value", Kind: "text", Sensitivity: "secret", AgentPolicy: "never_agent"}}}}}
	secret := secretDocument{SchemaVersion: 2, Values: map[string]string{"fld_other": "value"}}
	metadataJSON, _ := json.Marshal(metadata)
	secretJSON, _ := json.Marshal(secret)
	metadataKey, _ := derive(root, "c6s.vault.metadata-key.v1\x00")
	secretKey, _ := derive(root, "c6s.vault.secret-key.v1\x00")
	metadataEnvelope, _ := cryptobox.Seal(metadataKey, context("org_test", "vlt_test", "itm_test", 1, cryptobox.ClassificationMetadata), metadataJSON)
	secretEnvelope, _ := cryptobox.Seal(secretKey, context("org_test", "vlt_test", "itm_test", 1, cryptobox.ClassificationSecret), secretJSON)
	if _, err := Open(root, "org_test", "vlt_test", "itm_test", 1, metadataEnvelope, secretEnvelope); err != ErrInvalidItem {
		t.Fatalf("error = %v", err)
	}
}

func TestSealRoundTripsTypedItem(t *testing.T) {
	root := bytes.Repeat([]byte{9}, 32)
	sortIndex := 4
	item := Item{ID: "itm_test", Title: "Production", Kind: "login", Favorite: true, SortIndex: &sortIndex, Revision: 3, Sections: []Section{{
		ID: "sec_main", Title: "Login", Fields: []Field{
			{ID: "fld_user", Label: "Username", Kind: "text", Sensitivity: "protected", AgentPolicy: "reference_only", Role: "username", Value: "dana"},
			{ID: "fld_password", Label: "Password", Kind: "concealed", Sensitivity: "secret", AgentPolicy: "approved_injection", Role: "password", Value: "secret"},
		},
	}}}
	metadata, secret, err := Seal(root, "org_test", "vlt_test", item, bytes.NewReader(bytes.Repeat([]byte{7}, 24)))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(root, "org_test", "vlt_test", item.ID, item.Revision, metadata, secret)
	if err != nil || !reflect.DeepEqual(opened, item) {
		t.Fatalf("opened = %#v, error = %v", opened, err)
	}
}

func TestOpenDistinguishesEnvelopeAuthenticationFailure(t *testing.T) {
	root := bytes.Repeat([]byte{9}, 32)
	item := Item{ID: "itm_test", Title: "Authenticator", Kind: "one_time_password", Revision: 1, Sections: []Section{{
		ID: "sec_main", Fields: []Field{{ID: "fld_seed", Label: "Seed", Kind: "totp_seed", Sensitivity: "secret", AgentPolicy: "never_agent", Value: "otpauth://totp/example"}},
	}}}
	metadata, secret, err := Seal(root, "org_test", "vlt_test", item, bytes.NewReader(bytes.Repeat([]byte{7}, 24)))
	if err != nil {
		t.Fatal(err)
	}
	metadata[len(metadata)-1] ^= 1
	if _, err := Open(root, "org_test", "vlt_test", item.ID, item.Revision, metadata, secret); err != ErrAuthenticationFailed {
		t.Fatalf("error = %v", err)
	}
}
