package sealedresult

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/actionintent"
)

type fixture struct {
	OrganizationID, VaultID, RequestID, SourceDeviceID, ApproverDeviceID string
	RootKeyHex, RecipientPrivateKeyHex, OTPKeyHex                        string
	RequestIssuedAt, RequestExpiresAt, ExecutionTTLSeconds               int64
	OTPPeriod, OTPFirstSlot                                              int64
	OTPCodes, OTPPacketsHex                                              []string
	MetadataKeyHex, ChannelKeyHex, IntentEnvelopeHex, IntentDigestHex    string
	SealedResultHex                                                      string
}

func decode(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) == 0 {
		t.Fatal("fixture hex is invalid", err)
	}
	return decoded
}

// The shared file is generated independently of this package, so agreeing with it
// is what makes the CLI, iPhone and server interoperable.
func TestSharedFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/sealed-request-result-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	bundle, err := BundleFromRoot(decode(t, f.RootKeyHex), f.OrganizationID, f.VaultID, f.SourceDeviceID)
	if err != nil || !bytes.Equal(bundle.Bytes(), append(decode(t, f.MetadataKeyHex), decode(t, f.ChannelKeyHex)...)) {
		t.Fatal("key bundle differs from the fixture", err)
	}
	intentBinding := actionintent.Binding{OrganizationID: f.OrganizationID, RequestID: f.RequestID, SourceDeviceID: f.SourceDeviceID,
		IssuedAt: time.Unix(f.RequestIssuedAt, 0), ExpiresAt: time.Unix(f.RequestExpiresAt, 0), ExecutionTTLSeconds: f.ExecutionTTLSeconds}
	envelope := decode(t, f.IntentEnvelopeHex)
	intent, err := actionintent.OpenForChannel(bundle.ChannelKey, intentBinding, envelope)
	if err != nil || len(intent.Process.Secrets) != 2 || len(intent.Delivery.Recipients) != 1 {
		t.Fatal("fixture intent was refused", err)
	}
	stretched := intentBinding
	stretched.ExecutionTTLSeconds++
	if _, err := actionintent.OpenForChannel(bundle.ChannelKey, stretched, envelope); err == nil {
		t.Fatal("a changed execution window was accepted")
	}

	binding := Binding{f.OrganizationID, f.RequestID, f.SourceDeviceID, f.ApproverDeviceID, decode(t, f.IntentDigestHex)}
	private, sealed := decode(t, f.RecipientPrivateKeyHex), decode(t, f.SealedResultHex)
	result, err := Open(private, binding, sealed)
	if err != nil || result.Values["TOKEN"] != "synthetic approved value" || !bytes.Equal(result.OTPKeys["OTP"], decode(t, f.OTPKeyHex)) || len(result.Attachments) != 0 {
		t.Fatalf("fixture result = %#v, %v", result, err)
	}
	for index, encoded := range f.OTPPacketsHex {
		start := time.Unix(f.OTPFirstSlot+int64(index)*f.OTPPeriod, 0)
		packet := Packet{Binding: "OTP", SlotStart: start, SlotEnd: start.Add(time.Duration(f.OTPPeriod) * time.Second), Ciphertext: decode(t, encoded)}
		if code, err := OpenPacket(result.OTPKeys["OTP"], binding, packet); err != nil || code != f.OTPCodes[index] {
			t.Fatal("fixture packet was refused", index, err)
		}
		packet.SlotStart, packet.SlotEnd = packet.SlotEnd, packet.SlotEnd.Add(time.Duration(f.OTPPeriod)*time.Second)
		if _, err := OpenPacket(result.OTPKeys["OTP"], binding, packet); err == nil {
			t.Fatal("a packet was accepted for another slot")
		}
	}

	for name, change := range map[string]func(*Binding, []byte){
		"request":  func(b *Binding, _ []byte) { b.RequestID = strings.Replace(b.RequestID, "V", "W", 1) },
		"approver": func(b *Binding, _ []byte) { b.ApproverDeviceID = b.SourceDeviceID },
		"intent":   func(b *Binding, _ []byte) { b.IntentDigest = bytes.Repeat([]byte{1}, 32) },
		"suite":    func(_ *Binding, s []byte) { s[1] ^= 1 },
		"tag":      func(_ *Binding, s []byte) { s[len(s)-1] ^= 1 },
	} {
		changed, bytes := binding, append([]byte(nil), sealed...)
		change(&changed, bytes)
		if _, err := Open(private, changed, bytes); err == nil {
			t.Errorf("a result with a changed %s was accepted", name)
		}
	}
}

func TestResultDocumentIsClosed(t *testing.T) {
	for _, document := range []string{
		`{"schemaVersion":1,"values":{},"attachments":{}}`,
		`{"schemaVersion":1,"values":null,"attachments":{},"otp":{}}`,
		`{"schemaVersion":1,"values":{},"attachments":{},"otp":{},"extra":1}`,
		`{"schemaVersion":1,"values":{"A":"x","A":"y"},"attachments":{},"otp":{}}`,
		`{"schemaVersion":1,"values":{"A":""},"attachments":{},"otp":{}}`,
		`{"schemaVersion":1,"values":{},"attachments":{},"otp":{"A":{"key":"AA"}}}`,
		`{"schemaVersion":2,"values":{},"attachments":{},"otp":{}}`,
	} {
		if _, err := parseResult([]byte(document)); err == nil {
			t.Errorf("accepted %s", document)
		}
	}
}
