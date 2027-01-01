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

func TestOrganizationRequestMatchesSharedFixture(t *testing.T) {
	type list struct {
		Name    string `json:"name"`
		Actions any    `json:"actions"`
	}
	type result struct {
		Name     string `json:"name"`
		Op       string `json:"op"`
		Document struct {
			Values map[string]string `json:"values"`
		} `json:"document"`
	}
	var fixture struct {
		Personal        VaultReference `json:"personal"`
		Accepted        []list         `json:"accepted"`
		Rejected        []list         `json:"rejected"`
		AcceptedResults []result       `json:"acceptedResults"`
		RejectedResults []result       `json:"rejectedResults"`
	}
	raw, err := os.ReadFile("testdata/organization-request-v1.json")
	if err != nil || json.Unmarshal(raw, &fixture) != nil || len(fixture.Accepted) == 0 || len(fixture.Rejected) == 0 || len(fixture.AcceptedResults) == 0 || len(fixture.RejectedResults) == 0 {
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
	binding := Binding{OrganizationID: "org_a", RequestID: "req_a", SourceDeviceID: "dev_a", IssuedAt: time.Unix(1000, 0), ExpiresAt: time.Unix(1900, 0), ExecutionTTLSeconds: 3600}
	gcm, err := channelCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	open := func(actions any, change func(map[string]any)) (Intent, error) {
		document := map[string]any{"schemaVersion": 8, "summary": "Synthetic", "approvalTTLSeconds": 900, "executionTTLSeconds": 3600,
			"delivery": map[string]any{"recipients": recipients}, "organizationActions": actions}
		if change != nil {
			change(document)
		}
		plaintext, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return OpenForChannel(key, binding, gcm.Seal(append([]byte(sealedEnvelopeDomain), make([]byte, 12)...), make([]byte, 12), plaintext, sealedAssociatedData(binding)))
	}
	for _, test := range fixture.Accepted {
		intent, err := open(test.Actions, nil)
		if err != nil || !AllowsPersonalVault(intent.OrganizationActions, fixture.Personal) {
			t.Errorf("refused %s: %v", test.Name, err)
			continue
		}
		sealed, err := SealForChannel(key, binding, intent, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := OpenForChannel(key, binding, sealed); err != nil || !reflect.DeepEqual(again, intent) {
			t.Errorf("round trip %s: %v", test.Name, err)
		}
		// What this CLI sends has exactly the members of the contract.
		sent, err := json.Marshal(intent.OrganizationActions)
		var members any
		if err != nil || json.Unmarshal(sent, &members) != nil || !reflect.DeepEqual(members, test.Actions) {
			t.Errorf("members of %s: %s", test.Name, sent)
		}
		if values, codes, files := intent.ResultBindings(); len(values) != 1 || !values[OrganizationResultName] || len(codes)+len(files) != 0 {
			t.Errorf("result names of %s", test.Name)
		}
	}
	for _, test := range fixture.Rejected {
		if intent, err := open(test.Actions, nil); err == nil && AllowsPersonalVault(intent.OrganizationActions, fixture.Personal) {
			t.Errorf("accepted %s", test.Name)
		}
	}
	for name, change := range map[string]func(map[string]any){
		"no delivery":    func(d map[string]any) { delete(d, "delivery") },
		"no actions":     func(d map[string]any) { delete(d, "organizationActions") },
		"version 5":      func(d map[string]any) { d["schemaVersion"] = 5 },
		"version 7":      func(d map[string]any) { d["schemaVersion"] = 7 },
		"version 9":      func(d map[string]any) { d["schemaVersion"] = 9 },
		"another action": func(d map[string]any) { d["otpSession"] = map[string]any{"itemId": "a", "fieldId": "b", "revision": 1} },
	} {
		if _, err := open(fixture.Accepted[0].Actions, change); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for _, test := range fixture.AcceptedResults {
		if _, err := ParseOrganizationResult(OrganizationAction{Op: test.Op}, test.Document.Values[OrganizationResultName]); err != nil {
			t.Errorf("refused result: %s", test.Name)
		}
	}
	for _, test := range fixture.RejectedResults {
		// The sealed result layer refuses other names and attachments.
		if test.Name == "another value" || test.Name == "an attachment" {
			continue
		}
		if _, err := ParseOrganizationResult(OrganizationAction{Op: test.Op}, test.Document.Values[OrganizationResultName]); err == nil {
			t.Errorf("accepted result: %s", test.Name)
		}
	}
}
