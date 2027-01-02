package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
)

type approvalSignerFunc func([]byte) ([]byte, error)

func (function approvalSignerFunc) Sign(value []byte) ([]byte, error) { return function(value) }

func TestTrustedCLIApprovalWrapsRootOnlyForExactPendingNativeDevice(t *testing.T) {
	for _, kind := range []string{"ios", "android", "macos", "windows"} {
		t.Run(kind, func(t *testing.T) { verifyTrustedCLINativeApproval(t, kind) })
	}
}

func verifyTrustedCLINativeApproval(t *testing.T, kind string) {
	t.Helper()
	now := time.Date(2026, 9, 1, 11, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	vaultID := "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	approverID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	targetID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	targetPrivate, err := ecdh.P256().GenerateKey(bytes.NewReader(bytes.Repeat([]byte{3}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	targetPublic := targetPrivate.PublicKey().Bytes()
	encodedTarget := base64.RawURLEncoding.EncodeToString(targetPublic)
	encodedSigning := base64.RawURLEncoding.EncodeToString(targetPublic)
	state := &memoryState{values: map[string][]byte{
		vaultStateAccount(profile.ID): []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-key","vaultId":"` + vaultID + `","deviceId":"` + approverID + `","updatedAt":"2026-09-01T11:00:00Z"}`),
	}}
	root := bytes.Repeat([]byte{9}, 32)
	roots := &memoryState{values: map[string][]byte{rootAccount(profile.ID): root}}
	calls := 0
	httpClient := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return jsonResponse(`{"id":"` + targetID + `","organizationId":"` + profile.OrganizationID + `","name":"Synthetic native device","kind":"` + kind + `","trustState":"pending","encryptionPublicKey":"` + encodedTarget + `","signingPublicKey":"` + encodedSigning + `","createdAt":"2026-09-01T10:00:00Z","lastSeenAt":null}`), nil
		}
		if request.Method != http.MethodPost || request.Header.Get("Idempotency-Key") == "" {
			t.Fatalf("approval request = %s %#v", request.Method, request.Header)
		}
		var body deviceApprovalBody
		if json.NewDecoder(request.Body).Decode(&body) != nil {
			t.Fatal("approval body did not decode")
		}
		ephemeral, _ := base64.RawURLEncoding.DecodeString(body.EphemeralKey)
		nonce, _ := base64.RawURLEncoding.DecodeString(body.Nonce)
		wrapped, _ := base64.RawURLEncoding.DecodeString(body.WrappedVaultKey)
		peer, err := ecdh.P256().NewPublicKey(ephemeral)
		if err != nil {
			t.Fatal(err)
		}
		shared, _ := targetPrivate.ECDH(peer)
		key, _ := hkdf.Key(sha256.New, shared, nil, "c6s.vault.device-wrap.v1\x00"+profile.OrganizationID+"\x00"+vaultID+"\x00"+targetID, 32)
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		opened, err := gcm.Open(nil, nonce, wrapped, nil)
		if err != nil || !bytes.Equal(opened, root) {
			t.Fatalf("target wrap did not open: %v", err)
		}
		return jsonResponse(`{"id":"` + targetID + `","organizationId":"` + profile.OrganizationID + `","name":"Synthetic native device","kind":"` + kind + `","trustState":"trusted","encryptionPublicKey":"` + encodedTarget + `","signingPublicKey":"` + encodedSigning + `","createdAt":"2026-09-01T10:00:00Z","lastSeenAt":null}`), nil
	})
	service := NewVaultServiceForTest(httpClient, state, roots, bytes.NewReader(bytes.Repeat([]byte{7}, 256)), func() time.Time { return now })
	target, err := service.PendingDevice(context.Background(), profile, strings.Repeat("T", 43), targetID)
	if err != nil {
		t.Fatal(err)
	}
	transcriptSeen := false
	signer := approvalSignerFunc(func(transcript []byte) ([]byte, error) {
		transcriptSeen = bytes.HasPrefix(transcript, []byte("c6s.device.approval.v1\x00"))
		return bytes.Repeat([]byte{5}, 64), nil
	})
	approved, err := service.ApproveDevice(context.Background(), profile, strings.Repeat("T", 43), Device{
		ID: approverID, OrganizationID: profile.OrganizationID, Kind: "cli", TrustState: "trusted",
	}, target, signer)
	if err != nil || approved.TrustState != "trusted" || !transcriptSeen || calls != 2 {
		t.Fatalf("approved = %#v, transcript = %v, calls = %d, error = %v", approved, transcriptSeen, calls, err)
	}
}

func TestTrustedCLIApprovalRejectsUnconnectedOrCLITarget(t *testing.T) {
	now := time.Date(2026, 9, 1, 11, 0, 0, 0, time.UTC)
	service := NewVaultServiceForTest(nil, &memoryState{values: map[string][]byte{}}, &memoryState{values: map[string][]byte{}}, bytes.NewReader(nil), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	_, err := service.ApproveDevice(context.Background(), profile, strings.Repeat("T", 43), Device{Kind: "cli", TrustState: "trusted"}, PendingDevice{Device: Device{Kind: "cli", TrustState: "pending"}}, approvalSignerFunc(nil))
	if !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("approval error = %v", err)
	}
}
