package actionintent

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"
)

var (
	testChannelKey = bytes.Repeat([]byte{7}, 32)
	testBinding    = Binding{OrganizationID: "org_test", RequestID: "req_test", SourceDeviceID: "dev_test",
		IssuedAt: time.Unix(1_800_000_000, 0), ExpiresAt: time.Unix(1_800_000_900, 0), ExecutionTTLSeconds: 600}
)

func processIntent(t *testing.T) Intent {
	t.Helper()
	key, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return Intent{SchemaVersion: 5, Summary: "Deploy release", ApprovalTTLSeconds: 900, ExecutionTTLSeconds: 600,
		Delivery: &Delivery{Recipients: []Recipient{{KEM: kemP256, PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}}},
		Process: Process{Executable: "/usr/bin/env", Arguments: []string{"deploy"},
			Secrets:     []SecretReference{{ItemID: "itm", FieldID: "fld", Revision: 4, Environment: "API_TOKEN", Use: "value"}},
			Attachments: []AttachmentReference{{ItemID: "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV", AttachmentID: "att_01ARZ3NDEKTSV4RRFFQ69G5FAV", Revision: 2, Environment: "KEY_FILE"}}}}
}

func TestIntentRoundTripIsBoundToItsRequest(t *testing.T) {
	intent := processIntent(t)
	envelope, err := SealForChannel(testChannelKey, testBinding, intent, bytes.NewReader(make([]byte, 12)))
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenForChannel(testChannelKey, testBinding, envelope); err != nil || !reflect.DeepEqual(opened, intent) {
		t.Fatalf("opened = %#v, %v", opened, err)
	}
	for name, change := range map[string]func(*Binding){
		"request":           func(b *Binding) { b.RequestID = "req_other" },
		"device":            func(b *Binding) { b.SourceDeviceID = "dev_other" },
		"approval deadline": func(b *Binding) { b.ExpiresAt = b.ExpiresAt.Add(time.Second) },
		"execution window":  func(b *Binding) { b.ExecutionTTLSeconds++ },
	} {
		changed := testBinding
		change(&changed)
		if _, err := OpenForChannel(testChannelKey, changed, envelope); !errors.Is(err, ErrInvalidIntent) {
			t.Fatalf("changed %s was accepted: %v", name, err)
		}
	}
	envelope[len(envelope)-1] ^= 1
	if _, err := OpenForChannel(testChannelKey, testBinding, envelope); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("tampered intent was accepted: %v", err)
	}
}

func TestIntentRejectsInvalidProcesses(t *testing.T) {
	for name, change := range map[string]func(*Intent){
		"earlier version":        func(i *Intent) { i.SchemaVersion = 4 },
		"relative executable":    func(i *Intent) { i.Process.Executable = "sh" },
		"null arguments":         func(i *Intent) { i.Process.Arguments = nil },
		"missing use":            func(i *Intent) { i.Process.Secrets[0].Use = "" },
		"shared destination":     func(i *Intent) { i.Process.Attachments[0].Environment = "API_TOKEN" },
		"no inputs":              func(i *Intent) { i.Process.Secrets, i.Process.Attachments = []SecretReference{}, nil },
		"no approval window":     func(i *Intent) { i.ApprovalTTLSeconds = 0 },
		"long execution window":  func(i *Intent) { i.ExecutionTTLSeconds = 86401 },
		"unsupported recipients": func(i *Intent) { i.Delivery.Recipients = nil },
	} {
		intent := processIntent(t)
		change(&intent)
		if !errors.Is(Validate(intent), ErrInvalidIntent) {
			t.Fatalf("%s was accepted", name)
		}
	}
}
