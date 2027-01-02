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

func TestCheckedFilesMatchSharedFixture(t *testing.T) {
	type list struct {
		Name  string `json:"name"`
		Files any    `json:"files"`
	}
	var fixture struct {
		Accepted []list `json:"accepted"`
		Rejected []list `json:"rejected"`
	}
	raw, err := os.ReadFile("testdata/checked-files-v1.json")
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
	open := func(files any) (Intent, error) {
		plaintext, err := json.Marshal(map[string]any{"schemaVersion": 5, "summary": "Synthetic", "approvalTTLSeconds": 900, "executionTTLSeconds": 300,
			"delivery": map[string]any{"recipients": recipients},
			"process": map[string]any{"executable": "/bin/sh", "arguments": []any{}, "files": files,
				"secrets": []any{map[string]any{"itemId": "itm_a", "fieldId": "password", "revision": 1, "environment": "TOKEN", "use": "value"}}}})
		if err != nil {
			t.Fatal(err)
		}
		return OpenForChannel(key, binding, gcm.Seal(append([]byte(sealedEnvelopeDomain), make([]byte, 12)...), make([]byte, 12), plaintext, sealedAssociatedData(binding)))
	}
	for _, test := range fixture.Accepted {
		intent, err := open(test.Files)
		if err != nil {
			t.Errorf("refused %s", test.Name)
			continue
		}
		// An empty list must stay in the request: it differs from a CLI that doesn't check.
		encoded, err := json.Marshal(intent.Process)
		var members map[string]any
		if err != nil || json.Unmarshal(encoded, &members) != nil || !reflect.DeepEqual(members["files"], test.Files) {
			t.Errorf("%s is sent as %s", test.Name, encoded)
		}
	}
	for _, test := range fixture.Rejected {
		if _, err := open(test.Files); err == nil {
			t.Errorf("accepted %s", test.Name)
		}
	}
}
