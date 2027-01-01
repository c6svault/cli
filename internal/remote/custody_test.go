package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/sealedresult"
)

const (
	custodyOrganization = "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	custodyVault        = "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	custodyDevice       = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	custodyApprover     = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAW"
)

func lengthPrefixed(out []byte, values ...string) []byte {
	for _, value := range values {
		out = append(binary.BigEndian.AppendUint32(out, uint32(len(value))), value...)
	}
	return out
}

// approver stands in for the server and the iPhone. It holds only what they do.
type approver struct {
	t        *testing.T
	now      time.Time
	channel  []byte
	request  map[string]any
	delivery map[string]any
	token    string
	consumed bool
	ended    bool
	hybrid   bool
}

func (a *approver) Do(request *http.Request) (*http.Response, error) {
	id, _ := a.request["id"].(string)
	base := "/v1/action-requests"
	grant := map[string]any{"requestId": id, "token": a.token, "expiresAt": a.now.Add(time.Minute), "consumedAt": nil, "serverTime": a.now}
	var body any
	switch request.Method + " " + request.URL.Path {
	case "POST " + base:
		var posted map[string]any
		if err := json.NewDecoder(request.Body).Decode(&posted); err != nil {
			return nil, err
		}
		envelope, _ := base64.RawURLEncoding.DecodeString(posted["intentEnvelope"].(string))
		digest := sha256.Sum256(envelope)
		a.request = posted
		posted["organizationId"], posted["sourceDeviceId"], posted["createdAt"] = custodyOrganization, custodyDevice, posted["issuedAt"]
		posted["intentDigest"], posted["state"], posted["grantState"] = base64.RawURLEncoding.EncodeToString(digest[:]), "pending", "none"
		body = posted
	case "GET " + base:
		body = map[string]any{"items": []any{a.request}}
	case "GET " + base + "/" + id + "/grant":
		body = grant
	case "POST " + base + "/" + id + "/grant/otp":
		grant["delivery"] = a.delivery
		body = grant
	case "POST " + base + "/" + id + "/grant/consume":
		if a.consumed {
			return &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}
		a.consumed = true
		grant["consumedAt"], grant["delivery"] = a.now, a.delivery
		body = grant
	case "DELETE " + base + "/" + id + "/grant":
		a.ended = true
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	default:
		a.t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return jsonResponse(string(encoded)), nil
}

// approve reads the reviewed intent with the channel key and seals the released
// document to the recipient key found inside it.
func (a *approver) approve(document string, streams map[string][]byte) {
	a.t.Helper()
	envelope, _ := base64.RawURLEncoding.DecodeString(a.request["intentEnvelope"].(string))
	digest := sha256.Sum256(envelope)
	id := a.request["id"].(string)
	parse := func(name string) time.Time {
		value, err := time.Parse(time.RFC3339, a.request[name].(string))
		if err != nil {
			a.t.Fatal(err)
		}
		return value
	}
	intent, err := actionintent.OpenForChannel(a.channel, actionintent.Binding{OrganizationID: custodyOrganization, RequestID: id, SourceDeviceID: custodyDevice,
		IssuedAt: parse("issuedAt"), ExpiresAt: parse("expiresAt"), ExecutionTTLSeconds: int64(a.request["executionTTLSeconds"].(float64))}, envelope)
	if err != nil {
		a.t.Fatal(err)
	}
	// An iPhone before iOS 26 answers with P-256; a newer one with X-Wing.
	offered, kem := intent.Delivery.Recipients[0], hpke.DHKEM(ecdh.P256())
	if a.hybrid {
		offered, kem = intent.Delivery.Recipients[1], hpke.MLKEM768X25519()
	}
	point, _ := base64.RawURLEncoding.DecodeString(offered.PublicKey)
	recipient, err := kem.NewPublicKey(point)
	if err != nil {
		a.t.Fatal(err)
	}
	suite := append(binary.BigEndian.AppendUint16(nil, uint16(offered.KEM)), 0, 1, 0, 2)
	info := lengthPrefixed(append([]byte("c6s.request.result.v1\x00"), suite...), custodyOrganization, id, custodyDevice, custodyApprover)
	enc, sender, err := hpke.NewSender(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		a.t.Fatal(err)
	}
	ciphertext, err := sender.Seal(digest[:], []byte(document))
	if err != nil {
		a.t.Fatal(err)
	}
	packets := []any{}
	start := a.now.Truncate(30 * time.Second)
	for name, key := range streams {
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		aad := append(lengthPrefixed([]byte("c6s.request.otp.v1\x00"), custodyOrganization, id, custodyDevice, custodyApprover), digest[:]...)
		aad = lengthPrefixed(aad, name)
		aad = binary.BigEndian.AppendUint64(aad, uint64(start.Unix()))
		aad = binary.BigEndian.AppendUint64(aad, uint64(start.Unix()+30))
		nonce := binary.BigEndian.AppendUint64(make([]byte, 4), uint64(start.Unix()))
		packets = append(packets, map[string]any{"binding": name, "slotStart": start, "slotEnd": start.Add(30 * time.Second),
			"packet": base64.RawURLEncoding.EncodeToString(gcm.Seal(nil, nonce, []byte("012345"), aad))})
	}
	a.delivery = map[string]any{"sealedResult": base64.RawURLEncoding.EncodeToString(lengthPrefixed(suite, string(enc), string(ciphertext))), "otpPackets": packets}
	a.request["state"], a.request["grantState"], a.request["decisionDeviceId"], a.request["decidedAt"] = "approved", "available", custodyApprover, a.now
}

func rootlessFixture(t *testing.T) (*approver, *ActionService, *memoryState, account.Profile, VaultConnection) {
	t.Helper()
	now := time.Date(2026, 12, 30, 12, 0, 5, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: custodyOrganization, ExpiresAt: now.Add(time.Hour)}
	bundle, err := sealedresult.BundleFromRoot(bytes.Repeat([]byte{9}, 32), custodyOrganization, custodyVault, custodyDevice)
	if err != nil {
		t.Fatal(err)
	}
	state := &memoryState{values: map[string][]byte{vaultStateAccount(profile.ID): []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-only","vaultId":"` + custodyVault + `","deviceId":"` + custodyDevice + `","updatedAt":"2026-12-30T00:00:00Z"}`)}}
	keys := &memoryState{values: map[string][]byte{bundleAccount(profile.ID): bundle.Bytes()}}
	server := &approver{t: t, now: now, channel: bundle.ChannelKey, token: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	service := NewActionServiceForTest(server, state, keys, rand.Reader, func() time.Time { return now })
	return server, service, keys, profile, VaultConnection{Connected: true, VaultID: custodyVault, DeviceID: custodyDevice, Rootless: true}
}

func TestRootlessRequestReceivesOnlyItsApprovedResult(t *testing.T) {
	for name, hybrid := range map[string]bool{"P-256": false, "X-Wing": true} {
		t.Run(name, func(t *testing.T) { receiveOnlyApprovedResult(t, hybrid) })
	}
}

func receiveOnlyApprovedResult(t *testing.T, hybrid bool) {
	server, service, keys, profile, connection := rootlessFixture(t)
	server.hybrid = hybrid
	ctx, token := context.Background(), strings.Repeat("T", 43)
	intent := actionintent.Intent{SchemaVersion: 5, Summary: "Deploy", ApprovalTTLSeconds: 300, ExecutionTTLSeconds: 300, Process: actionintent.Process{Executable: "/usr/bin/env", Arguments: []string{},
		Secrets: []actionintent.SecretReference{{ItemID: "itm", FieldID: "fld", Revision: 1, Environment: "TOKEN", Use: "value"}, {ItemID: "itm", FieldID: "otp", Revision: 1, Environment: "CODE", Use: "totp"}}}}
	created, err := service.Create(ctx, profile, token, connection, intent)
	if err != nil {
		t.Fatal(err)
	}
	stream := bytes.Repeat([]byte{4}, 32)
	otp := fmt.Sprintf(`{"CODE":{"key":%q}}`, base64.RawURLEncoding.EncodeToString(stream))
	server.approve(`{"schemaVersion":1,"values":{"TOKEN":"approved"},"attachments":{},"otp":`+otp+`}`, map[string][]byte{"CODE": stream})
	listed, err := service.List(ctx, profile, token, "")
	if err != nil {
		t.Fatal(err)
	}
	reviewed, err := service.Open(profile, listed[0])
	if err != nil || reviewed.SchemaVersion != 5 || reviewed.Summary != "Deploy" {
		t.Fatalf("intent = %#v, %v", reviewed, err)
	}
	grant, err := service.Grant(ctx, profile, token, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	consumed, err := service.Consume(ctx, profile, token, created.ID, *grant.Token)
	if err != nil {
		t.Fatal(err)
	}
	released, err := service.OpenDelivery(profile, listed[0], reviewed, consumed)
	if err != nil || released.Values["TOKEN"] != "approved" || released.Codes["CODE"].Code != "012345" {
		t.Fatalf("released = %#v, %v", released, err)
	}

	// An approver that adds, drops or renames a binding is refused.
	for _, document := range []string{
		`{"schemaVersion":1,"values":{"TOKEN":"approved","EXTRA":"x"},"attachments":{},"otp":` + otp + `}`,
		`{"schemaVersion":1,"values":{},"attachments":{},"otp":` + otp + `}`,
		`{"schemaVersion":1,"values":{"OTHER":"approved"},"attachments":{},"otp":` + otp + `}`,
	} {
		server.approve(document, map[string][]byte{"CODE": stream})
		changed := consumed
		changed.Delivery = &SealedDelivery{SealedResult: server.delivery["sealedResult"].(string), OTPPackets: consumed.Delivery.OTPPackets}
		if _, err := service.OpenDelivery(profile, listed[0], reviewed, changed); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("accepted %s: %v", document, err)
		}
	}
	if err := service.Forget(profile.ID, created.ID); err != nil || !errors.Is(service.CanOpen(profile.ID, created.ID), ErrRequestKeyUnavailable) {
		t.Fatal("request key survived", err)
	}
	if _, err := service.OpenDelivery(profile, listed[0], reviewed, consumed); !errors.Is(err, ErrRequestKeyUnavailable) {
		t.Fatal("a forgotten request opened again", err)
	}
	if _, ok := keys.values[rootAccount(profile.ID)]; ok {
		t.Fatal("a vault root was stored")
	}
}

func TestOTPSessionReadsUntilEnded(t *testing.T) {
	server, service, _, profile, connection := rootlessFixture(t)
	ctx, token := context.Background(), strings.Repeat("T", 43)
	created, err := service.Create(ctx, profile, token, connection, actionintent.Intent{SchemaVersion: 5, Summary: "Codes", ApprovalTTLSeconds: 300, ExecutionTTLSeconds: 1800,
		OTPSession: &actionintent.OTPSession{ItemID: "itm", FieldID: "otp", Revision: 1}})
	if err != nil {
		t.Fatal(err)
	}
	stream := bytes.Repeat([]byte{4}, 32)
	server.approve(fmt.Sprintf(`{"schemaVersion":1,"values":{},"attachments":{},"otp":{"otp":{"key":%q}}}`, base64.RawURLEncoding.EncodeToString(stream)), map[string][]byte{"otp": stream})
	listed, err := service.List(ctx, profile, token, "")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := service.Open(profile, listed[0])
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		read, err := service.ReadOTP(ctx, profile, token, created.ID, server.token)
		if err != nil {
			t.Fatal(err)
		}
		released, err := service.OpenDelivery(profile, listed[0], intent, read)
		if err != nil || released.Codes["otp"].Code != "012345" {
			t.Fatalf("released = %#v, %v", released, err)
		}
	}
	if err := service.End(ctx, profile, token, created.ID); err != nil || !server.ended || server.consumed || service.CanOpen(profile.ID, created.ID) == nil {
		t.Fatal("session did not end cleanly", err)
	}
}

func TestRequestKeysAreBoundedAndExpire(t *testing.T) {
	store := &memoryState{values: map[string][]byte{}}
	keys, now := requestKeys{store, "account-one"}, time.Unix(1_800_000_000, 0)
	for index := range maximumOpenRequests {
		if err := keys.add(fmt.Sprintf("req_%026d", index), []byte{1}, now.Add(24*time.Hour), now); err != nil {
			t.Fatal(err)
		}
	}
	if len(store.values[requestKeyIndexAccount("account-one")]) > 2560 {
		t.Fatal("index does not fit a Windows credential")
	}
	if keys.add("req_next", []byte{1}, now.Add(48*time.Hour), now) == nil {
		t.Fatal("unbounded open requests")
	}
	if err := keys.add("req_next", []byte{1}, now.Add(48*time.Hour), now.Add(25*time.Hour)); err != nil || len(store.values) != 2 {
		t.Fatal("expired keys were kept", err, len(store.values))
	}
	if err := keys.removeAll(); err != nil || len(store.values) != 0 {
		t.Fatal("keys survived disconnect", err)
	}
}

func TestConnectReplacesStoredRootWithMatchingBundle(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: custodyOrganization, ExpiresAt: now.Add(time.Hour)}
	device := Device{ID: custodyDevice, OrganizationID: custodyOrganization, Kind: "cli", TrustState: "trusted"}
	encoded := func(value byte, length int) string {
		return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, length))
	}
	root := bytes.Repeat([]byte{9}, 32)
	bundle, err := sealedresult.BundleFromRoot(root, custodyOrganization, custodyVault, custodyDevice)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		stored []byte
		want   error
	}{"new CLI": {nil, nil}, "matching root": {root, nil}, "another vault key": {bytes.Repeat([]byte{8}, 32), ErrVaultKeyMismatch}} {
		t.Run(name, func(t *testing.T) {
			state, keys := &memoryState{values: map[string][]byte{}}, &memoryState{values: map[string][]byte{}}
			if tc.stored != nil {
				keys.values[rootAccount(profile.ID)] = slices.Clone(tc.stored)
			}
			service := NewVaultServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.Method == http.MethodPut {
					return jsonResponse(`{"id":"` + custodyVault + `","organizationId":"` + custodyOrganization + `","kind":"personal","createdAt":"2026-12-30T12:00:00Z"}`), nil
				}
				return jsonResponse(`{"vaultId":"` + custodyVault + `","deviceId":"` + custodyDevice + `","algorithm":"p256-hkdf-sha256-aes256gcm-agent-v1","ephemeralPublicKey":"` + encoded(1, 65) + `","nonce":"` + encoded(2, 12) + `","wrappedVaultKey":"` + encoded(3, 80) + `","createdAt":"2026-12-30T12:00:00Z"}`), nil
			}), state, keys, rand.Reader, func() time.Time { return now })
			connection, err := service.Connect(context.Background(), profile, strings.Repeat("T", 43), device, openerFunc(func(_, _, _ []byte, _, _, _ string) ([]byte, error) {
				return bundle.Bytes(), nil
			}))
			if !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
			if tc.want != nil {
				if !bytes.Equal(keys.values[rootAccount(profile.ID)], tc.stored) {
					t.Fatal("a mismatched root was replaced")
				}
				return
			}
			if !connection.Connected || !connection.Rootless || keys.values[rootAccount(profile.ID)] != nil || !bytes.Equal(keys.values[bundleAccount(profile.ID)], bundle.Bytes()) {
				t.Fatalf("connection = %#v", connection)
			}
			if _, err := service.ownerRoot(profile.ID); !errors.Is(err, ErrRootless) {
				t.Fatal("rootless CLI offered a root", err)
			}
		})
	}
}
