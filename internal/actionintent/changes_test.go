package actionintent

import (
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"
	"time"
)

type itemChangeFixture struct {
	OrganizationID    string `json:"organizationId"`
	VaultID           string `json:"vaultId"`
	RequestID         string `json:"requestId"`
	SourceDeviceID    string `json:"sourceDeviceId"`
	RequestIssuedAt   int64  `json:"requestIssuedAt"`
	RequestExpiresAt  int64  `json:"requestExpiresAt"`
	ExecutionTTL      int64  `json:"executionTTLSeconds"`
	IntentEnvelopeHex string `json:"intentEnvelopeHex"`
	IntentJSON        string `json:"intentJSON"`
	RejectedChanges   []struct {
		Name    string `json:"name"`
		Changes any    `json:"changes"`
	} `json:"rejectedChanges"`
}

// The channel key is the one the RFC 0020 fixture states for the same root and device.
func TestItemChangeRequestMatchesSharedFixture(t *testing.T) {
	var fixture itemChangeFixture
	var keys struct {
		ChannelKeyHex string `json:"channelKeyHex"`
	}
	for path, target := range map[string]any{"testdata/item-change-request-v1.json": &fixture, "../sealedresult/testdata/sealed-request-result-v1.json": &keys} {
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, target) != nil {
			t.Fatal("read fixture", path, err)
		}
	}
	key, _ := hex.DecodeString(keys.ChannelKeyHex)
	envelope, _ := hex.DecodeString(fixture.IntentEnvelopeHex)
	binding := Binding{OrganizationID: fixture.OrganizationID, RequestID: fixture.RequestID, SourceDeviceID: fixture.SourceDeviceID,
		IssuedAt: time.Unix(fixture.RequestIssuedAt, 0), ExpiresAt: time.Unix(fixture.RequestExpiresAt, 0), ExecutionTTLSeconds: fixture.ExecutionTTL}
	intent, err := OpenForChannel(key, binding, envelope)
	if err != nil || len(intent.Changes) != 2 || intent.Changes[0].ResultRevision() != 1 || intent.Changes[1].ResultRevision() != 5 {
		t.Fatal("open shared item change request", err)
	}
	nonce := strings.NewReader(string(envelope[len(sealedEnvelopeDomain):][:12]))
	sealed, err := SealForChannel(key, binding, intent, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := OpenForChannel(key, binding, sealed); err != nil || again.Changes[1].Fields[0].ID != intent.Changes[1].Fields[0].ID {
		t.Fatal("round trip", err)
	}
	gcm, err := channelCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	open := func(document []byte) error {
		envelope := gcm.Seal(append([]byte(sealedEnvelopeDomain), make([]byte, 12)...), make([]byte, 12), document, sealedAssociatedData(binding))
		_, err := OpenForChannel(key, binding, envelope)
		return err
	}
	if err := open([]byte(fixture.IntentJSON)); err != nil {
		t.Fatal(err)
	}
	for _, test := range fixture.RejectedChanges {
		document, err := json.Marshal(map[string]any{"schemaVersion": 6, "summary": "Synthetic", "approvalTTLSeconds": 900, "executionTTLSeconds": 60, "changes": test.Changes})
		if err != nil || open(document) == nil {
			t.Errorf("accepted %s: %v", test.Name, err)
		}
	}
	for _, version := range []string{`"schemaVersion":5`, `"schemaVersion":7`, `"otpSession":{"itemId":"a","fieldId":"b","revision":1},"schemaVersion":6`} {
		if open([]byte(strings.Replace(fixture.IntentJSON, `"schemaVersion":6`, version, 1))) == nil {
			t.Error("accepted", version)
		}
	}
}
