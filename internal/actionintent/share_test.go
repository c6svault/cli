package actionintent

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/sealedresult"
)

func TestShareRequestMatchesSharedFixture(t *testing.T) {
	type named struct {
		Name  string `json:"name"`
		Share any    `json:"share"`
		Link  string `json:"link"`
	}
	var fixture struct {
		Accepted       []named `json:"accepted"`
		Rejected       []named `json:"rejected"`
		RejectedLinks  []named `json:"rejectedLinks"`
		ResultDocument struct {
			Values map[string]string `json:"values"`
		} `json:"resultDocument"`
	}
	raw, err := os.ReadFile("testdata/share-request-v1.json")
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
	binding := Binding{OrganizationID: "org_a", RequestID: "req_a", SourceDeviceID: "dev_a", IssuedAt: time.Unix(1000, 0), ExpiresAt: time.Unix(1900, 0), ExecutionTTLSeconds: 3600}
	gcm, err := channelCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	open := func(share any, change func(map[string]any)) (Intent, error) {
		document := map[string]any{"schemaVersion": 7, "summary": "Synthetic", "approvalTTLSeconds": 900, "executionTTLSeconds": 3600,
			"delivery": map[string]any{"recipients": recipients}, "share": share}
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
		intent, err := open(test.Share, nil)
		if err != nil {
			t.Errorf("refused %s: %v", test.Name, err)
			continue
		}
		sealed, err := SealForChannel(key, binding, intent, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		again, err := OpenForChannel(key, binding, sealed)
		if err != nil || again.Share.ItemID != intent.Share.ItemID || (again.Share.FieldIDs == nil) != (intent.Share.FieldIDs == nil) || (again.Share.MaxViews == nil) != (intent.Share.MaxViews == nil) {
			t.Errorf("round trip %s: %v", test.Name, err)
		}
		if values, codes, files := intent.ResultBindings(); len(values) != 1 || !values[ShareLinkName] || len(codes)+len(files) != 0 {
			t.Errorf("result names of %s", test.Name)
		}
	}
	for _, test := range fixture.Rejected {
		if _, err := open(test.Share, nil); err == nil {
			t.Errorf("accepted %s", test.Name)
		}
	}
	for name, change := range map[string]func(map[string]any){
		"no delivery":    func(d map[string]any) { delete(d, "delivery") },
		"no share":       func(d map[string]any) { delete(d, "share") },
		"version 5":      func(d map[string]any) { d["schemaVersion"] = 5 },
		"version 8":      func(d map[string]any) { d["schemaVersion"] = 8 },
		"another action": func(d map[string]any) { d["otpSession"] = map[string]any{"itemId": "a", "fieldId": "b", "revision": 1} },
	} {
		if _, err := open(fixture.Accepted[0].Share, change); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if link := fixture.ResultDocument.Values[ShareLinkName]; !ValidShareLink(link) || ValidShareLink(link+"\n") {
		t.Error("link form")
	}
	for _, test := range fixture.RejectedLinks {
		if ValidShareLink(test.Link) || strings.TrimSpace(test.Link) == "" {
			t.Errorf("accepted link: %s", test.Name)
		}
	}
}
