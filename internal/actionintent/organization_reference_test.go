package actionintent

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/sealedresult"
)

func TestOrganizationReferencesMatchSharedFixture(t *testing.T) {
	type request struct {
		Name        string `json:"name"`
		Secrets     any    `json:"secrets"`
		Attachments any    `json:"attachments"`
		OTPSession  any    `json:"otpSession"`
	}
	var fixture struct {
		Personal VaultReference `json:"personal"`
		Accepted []request      `json:"accepted"`
		Rejected []request      `json:"rejected"`
	}
	raw, err := os.ReadFile("testdata/organization-reference-v1.json")
	if err != nil || json.Unmarshal(raw, &fixture) != nil || len(fixture.Accepted) == 0 || len(fixture.Rejected) == 0 {
		t.Fatal("read fixture", err)
	}
	_, public, err := sealedresult.NewRecipientKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recipients := []any{}
	for _, key := range public {
		recipients = append(recipients, map[string]any{"kem": key.KEM, "publicKey": base64.RawURLEncoding.EncodeToString(key.Public)})
	}
	key := bytes.Repeat([]byte{7}, 32)
	binding := Binding{OrganizationID: "org_a", RequestID: "req_a", SourceDeviceID: "dev_a", IssuedAt: time.Unix(1000, 0), ExpiresAt: time.Unix(1900, 0), ExecutionTTLSeconds: 300}
	gcm, err := channelCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	open := func(test request) (Intent, bool) {
		document := map[string]any{"schemaVersion": 5, "summary": "Synthetic", "approvalTTLSeconds": 900, "executionTTLSeconds": 300,
			"delivery": map[string]any{"recipients": recipients}}
		if test.OTPSession != nil {
			document["otpSession"] = test.OTPSession
		} else {
			process := map[string]any{"executable": "/usr/bin/true", "arguments": []any{}, "secrets": test.Secrets}
			if test.Attachments != nil {
				process["attachments"] = test.Attachments
			}
			document["process"] = process
		}
		plaintext, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		intent, err := OpenForChannel(key, binding, gcm.Seal(append([]byte(sealedEnvelopeDomain), make([]byte, 12)...), make([]byte, 12), plaintext, sealedAssociatedData(binding)))
		return intent, err == nil && intent.AllowsPersonalOrganization(fixture.Personal.OrganizationID)
	}
	for _, test := range fixture.Accepted {
		intent, ok := open(test)
		if !ok {
			t.Errorf("refused %s", test.Name)
			continue
		}
		// What this CLI sends has exactly the members of the contract.
		want, sent := test.Secrets, any(intent.Process.Secrets)
		if intent.OTPSession != nil {
			want, sent = test.OTPSession, intent.OTPSession
		}
		encoded, err := json.Marshal(sent)
		var members any
		if err != nil || json.Unmarshal(encoded, &members) != nil || !reflect.DeepEqual(members, want) {
			t.Errorf("members of %s: %s", test.Name, encoded)
		}
		if test.Attachments != nil {
			encoded, err := json.Marshal(intent.Process.Attachments)
			if err != nil || json.Unmarshal(encoded, &members) != nil || !reflect.DeepEqual(members, test.Attachments) {
				t.Errorf("files of %s: %s", test.Name, encoded)
			}
		}
		for _, reference := range intent.SecretReferences() {
			vault, item, ok := ParseItemPath(ItemPath(reference.Vault, reference.ItemID))
			if !ok || item != reference.ItemID || !reflect.DeepEqual(vault, reference.Vault) {
				t.Errorf("path of %s", test.Name)
			}
		}
	}
	for _, test := range fixture.Rejected {
		if _, ok := open(test); ok {
			t.Errorf("accepted %s", test.Name)
		}
	}
}
