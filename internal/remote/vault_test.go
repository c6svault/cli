package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/endpointpolicy"
	"github.com/c6svault/cli/internal/typedvault"
)

type openerFunc func([]byte, []byte, []byte, string, string, string) ([]byte, error)

func (function openerFunc) OpenWrappedVaultKey(ephemeral, nonce, wrapped []byte, organizationID, vaultID, deviceID string) ([]byte, error) {
	return function(ephemeral, nonce, wrapped, organizationID, vaultID, deviceID)
}

func TestSendJSONPreservesStableRecoveryRequirementCode(t *testing.T) {
	service := NewVaultServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusConflict,
			Body:       io.NopCloser(strings.NewReader(`{"code":"recovery_kit_required","detail":"redacted"}`)),
			Header:     make(http.Header),
		}, nil
	}), &memoryState{values: map[string][]byte{}}, &memoryState{values: map[string][]byte{}}, bytes.NewReader(nil), time.Now)
	request, _ := http.NewRequest(http.MethodGet, "https://c6s.example/test", nil)
	var target map[string]any
	err := service.sendJSON(request, &target)
	var rejection *Rejection
	if !errors.As(err, &rejection) || rejection.StatusCode != http.StatusConflict || rejection.Code != "recovery_kit_required" {
		t.Fatalf("rejection = %#v, error = %v", rejection, err)
	}
}

func TestSendJSONDistinguishesTransportFromHTTPRejection(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		transportError bool
		want           error
		rejection      bool
	}{
		{"transport", 0, true, endpointpolicy.ErrTransport, false},
		{"redirect", http.StatusFound, false, endpointpolicy.ErrTransport, false},
		{"unauthorized", http.StatusUnauthorized, false, ErrSessionExpired, false},
		{"forbidden", http.StatusForbidden, false, ErrApprovalRequired, false},
		{"unavailable", http.StatusServiceUnavailable, false, ErrRemoteRejected, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			service := NewVaultServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				if tc.transportError {
					return nil, errors.New("synthetic-private-url-and-token")
				}
				return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"code":"synthetic_failure","detail":"synthetic-private-url-and-token"}`))}, nil
			}), &memoryState{values: map[string][]byte{}}, &memoryState{values: map[string][]byte{}}, bytes.NewReader(nil), time.Now)
			request, _ := http.NewRequest(http.MethodGet, "https://c6s.example/test", nil)
			var target map[string]any
			err := service.sendJSON(request, &target)
			var rejection *Rejection
			if calls != 1 || !errors.Is(err, tc.want) || errors.As(err, &rejection) != tc.rejection || strings.Contains(err.Error(), "synthetic-private-url-and-token") {
				t.Fatalf("classification failed for %s", tc.name)
			}
			if tc.rejection && rejection.StatusCode != tc.status {
				t.Fatal("HTTP status lost")
			}
		})
	}
}

func TestConnectFetchesAndStoresApprovedRootKey(t *testing.T) {
	now := time.Date(2026, 8, 30, 5, 0, 0, 0, time.UTC)
	state := &memoryState{values: map[string][]byte{}}
	roots := &memoryState{values: map[string][]byte{}}
	calls := 0
	httpClient := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Header.Get("Authorization") != "Bearer "+strings.Repeat("T", 43) {
			t.Fatal("authorization missing")
		}
		if calls == 1 {
			if request.Method != http.MethodPut || request.Header.Get("Idempotency-Key") == "" {
				t.Fatalf("initialize request = %s %#v", request.Method, request.Header)
			}
			return jsonResponse(`{"id":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV","organizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV","kind":"personal","createdAt":"2026-08-30T05:00:00Z"}`), nil
		}
		if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/device-key") {
			t.Fatalf("key request = %s %s", request.Method, request.URL)
		}
		return jsonResponse(`{"vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV","deviceId":"dev_01ARZ3NDEKTSV4RRFFQ69G5FAV","algorithm":"p256-hkdf-sha256-aes256gcm-v1","ephemeralPublicKey":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 65)) + `","nonce":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 12)) + `","wrappedVaultKey":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 48)) + `","createdAt":"2026-08-30T05:00:00Z"}`), nil
	})
	service := NewVaultServiceForTest(httpClient, state, roots, bytes.NewReader(bytes.Repeat([]byte{4}, 64)), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	device := Device{ID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: profile.OrganizationID, Kind: "cli", TrustState: "trusted"}
	opener := openerFunc(func(ephemeral, nonce, wrapped []byte, organizationID, vaultID, deviceID string) ([]byte, error) {
		if len(ephemeral) != 65 || len(nonce) != 12 || len(wrapped) != 48 || organizationID != profile.OrganizationID || deviceID != device.ID {
			t.Fatal("wrapped key context was changed")
		}
		return bytes.Repeat([]byte{9}, 32), nil
	})

	connection, err := service.Connect(context.Background(), profile, strings.Repeat("T", 43), device, opener)
	if err != nil || !connection.Connected || calls != 2 {
		t.Fatalf("connection = %#v, calls = %d, error = %v", connection, calls, err)
	}
	root, err := roots.Get(rootAccount(profile.ID))
	if err != nil || !bytes.Equal(root, bytes.Repeat([]byte{9}, 32)) {
		t.Fatalf("stored root = %x, error = %v", root, err)
	}
	status, err := service.Status(profile.ID)
	if err != nil || status != connection {
		t.Fatalf("status = %#v, error = %v", status, err)
	}
}

func TestConnectRefusesToOverwriteDifferentStoredRootKey(t *testing.T) {
	now := time.Date(2026, 9, 3, 2, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	vaultID := "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	stateValue := []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-key","vaultId":"` + vaultID + `","deviceId":"` + deviceID + `","updatedAt":"2026-09-03T01:00:00Z"}`)
	state := &memoryState{values: map[string][]byte{vaultStateAccount(profile.ID): append([]byte(nil), stateValue...)}}
	oldRoot := bytes.Repeat([]byte{8}, 32)
	newRoot := bytes.Repeat([]byte{9}, 32)
	roots := &memoryState{values: map[string][]byte{rootAccount(profile.ID): append([]byte(nil), oldRoot...)}}
	calls := 0
	service := NewVaultServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return jsonResponse(`{"id":"` + vaultID + `","organizationId":"` + profile.OrganizationID + `","kind":"personal","createdAt":"2026-09-03T01:00:00Z"}`), nil
		}
		return jsonResponse(`{"vaultId":"` + vaultID + `","deviceId":"` + deviceID + `","algorithm":"p256-hkdf-sha256-aes256gcm-v1","ephemeralPublicKey":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 65)) + `","nonce":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 12)) + `","wrappedVaultKey":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 48)) + `","createdAt":"2026-09-03T01:00:00Z"}`), nil
	}), state, roots, bytes.NewReader(bytes.Repeat([]byte{4}, 64)), func() time.Time { return now })
	device := Device{ID: deviceID, OrganizationID: profile.OrganizationID, Kind: "cli", TrustState: "trusted"}
	_, err := service.Connect(context.Background(), profile, strings.Repeat("T", 43), device, openerFunc(func(_, _, _ []byte, _, _, _ string) ([]byte, error) {
		return newRoot, nil
	}))
	if !errors.Is(err, ErrVaultKeyMismatch) {
		t.Fatalf("connect error = %v", err)
	}
	storedRoot, _ := roots.Get(rootAccount(profile.ID))
	storedState, _ := state.Get(vaultStateAccount(profile.ID))
	if !bytes.Equal(storedRoot, oldRoot) || !bytes.Equal(storedState, stateValue) {
		t.Fatal("key or connection state changed after mismatch")
	}
}

func TestConnectRequiresTrustedMatchingDevice(t *testing.T) {
	now := time.Date(2026, 8, 30, 5, 0, 0, 0, time.UTC)
	service := NewVaultServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("HTTP must not run for pending device")
		return nil, nil
	}), &memoryState{values: map[string][]byte{}}, &memoryState{values: map[string][]byte{}}, bytes.NewReader(nil), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	device := Device{ID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: profile.OrganizationID, Kind: "cli", TrustState: "pending"}
	if _, err := service.Connect(context.Background(), profile, strings.Repeat("T", 43), device, openerFunc(nil)); err != ErrApprovalRequired {
		t.Fatalf("connect error = %v", err)
	}
}

func TestSnapshotEncodesPageSizeAsAQueryParameter(t *testing.T) {
	now := time.Date(2026, 8, 30, 5, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	vaultID := "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	state := &memoryState{values: map[string][]byte{
		vaultStateAccount(profile.ID): []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-key","vaultId":"` + vaultID + `","deviceId":"` + deviceID + `","updatedAt":"2026-08-30T05:00:00Z"}`),
	}}
	roots := &memoryState{values: map[string][]byte{rootAccount(profile.ID): bytes.Repeat([]byte{9}, 32)}}
	service := NewVaultServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != "/v1/vaults/"+vaultID+"/items" || request.URL.Query().Get("page_size") != "100" {
			t.Fatalf("item URL = %s", request.URL)
		}
		return jsonResponse(`{"items":[],"nextCursor":null}`), nil
	}), state, roots, bytes.NewReader(nil), func() time.Time { return now })
	snapshot, err := service.Snapshot(context.Background(), profile, strings.Repeat("T", 43))
	if err != nil || len(snapshot.Items) != 0 {
		t.Fatalf("snapshot = %#v, error = %v", snapshot, err)
	}
}

func TestSnapshotIncludesValidatedTombstones(t *testing.T) {
	now := time.Date(2026, 9, 1, 1, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	vaultID := "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	itemID := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	state := &memoryState{values: map[string][]byte{
		vaultStateAccount(profile.ID): []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-key","vaultId":"` + vaultID + `","deviceId":"` + deviceID + `","updatedAt":"2026-09-01T01:00:00Z"}`),
	}}
	service := NewVaultServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(`{"items":[{"id":"` + itemID + `","vaultId":"` + vaultID + `","revision":2,"metadataEnvelope":null,"secretEnvelope":null,"deleted":true,"createdAt":"2026-09-01T00:00:00Z","updatedAt":"2026-09-01T01:00:00Z"}],"nextCursor":null}`), nil
	}), state, &memoryState{values: map[string][]byte{rootAccount(profile.ID): bytes.Repeat([]byte{9}, 32)}}, bytes.NewReader(nil), func() time.Time { return now })

	snapshot, err := service.Snapshot(context.Background(), profile, strings.Repeat("T", 43))
	if err != nil || len(snapshot.Items) != 0 || len(snapshot.Tombstones) != 1 {
		t.Fatalf("snapshot=%#v error=%v", snapshot, err)
	}
	if snapshot.Tombstones[0].ID != itemID || snapshot.Tombstones[0].Revision != 2 {
		t.Fatalf("tombstone=%#v", snapshot.Tombstones[0])
	}
	if !snapshot.Connection.Connected || snapshot.Connection.VaultID != vaultID || snapshot.Connection.DeviceID != deviceID {
		t.Fatal("snapshot lost its connection")
	}
	other := snapshot.Connection
	other.DeviceID = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	if err := service.PutForConnection(context.Background(), profile, strings.Repeat("T", 43), typedvault.Item{}, other); !errors.Is(err, ErrNotRegistered) {
		t.Fatal("write did not stop when the device changed")
	}
}

func TestSnapshotIdentifiesExactRevisionThatCannotBeDecrypted(t *testing.T) {
	now := time.Date(2026, 9, 3, 1, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	vaultID := "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	itemID := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	state := &memoryState{values: map[string][]byte{
		vaultStateAccount(profile.ID): []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-key","vaultId":"` + vaultID + `","deviceId":"` + deviceID + `","updatedAt":"2026-09-03T01:00:00Z"}`),
	}}
	brokenEnvelope := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	service := NewVaultServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(`{"items":[{"id":"` + itemID + `","vaultId":"` + vaultID + `","revision":7,"metadataEnvelope":"` + brokenEnvelope + `","secretEnvelope":"` + brokenEnvelope + `","deleted":false,"createdAt":"2026-09-03T00:00:00Z","updatedAt":"2026-09-03T01:00:00Z"}],"nextCursor":null}`), nil
	}), state, &memoryState{values: map[string][]byte{rootAccount(profile.ID): bytes.Repeat([]byte{9}, 32)}}, bytes.NewReader(nil), func() time.Time { return now })

	_, err := service.Snapshot(context.Background(), profile, strings.Repeat("T", 43))
	var decryption *ItemDecryptionError
	if !errors.As(err, &decryption) || decryption.ItemID != itemID || decryption.Revision != 7 {
		t.Fatalf("decryption error = %#v, error = %v", decryption, err)
	}
}

func TestDeleteBindsExpectedRevisionAndIdempotency(t *testing.T) {
	now := time.Date(2026, 9, 1, 1, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	vaultID := "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	itemID := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	state := &memoryState{values: map[string][]byte{
		vaultStateAccount(profile.ID): []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-key","vaultId":"` + vaultID + `","deviceId":"` + deviceID + `","updatedAt":"2026-09-01T01:00:00Z"}`),
	}}
	service := NewVaultServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodDelete || request.URL.Path != "/v1/vaults/"+vaultID+"/items/"+itemID {
			t.Fatalf("delete request = %s %s", request.Method, request.URL)
		}
		if request.URL.Query().Get("expected_revision") != "7" || request.Header.Get("Idempotency-Key") == "" {
			t.Fatalf("delete guards = %s %#v", request.URL.RawQuery, request.Header)
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
	}), state, &memoryState{values: map[string][]byte{rootAccount(profile.ID): bytes.Repeat([]byte{9}, 32)}}, bytes.NewReader(bytes.Repeat([]byte{4}, 64)), func() time.Time { return now })
	if err := service.Delete(context.Background(), profile, strings.Repeat("T", 43), itemID, 7); err != nil {
		t.Fatal(err)
	}
}

func TestForgetRemovesOnlySelectedProfilesRemoteVaultMaterial(t *testing.T) {
	state := &memoryState{values: map[string][]byte{
		vaultStateAccount("account-one"): []byte("one"),
		vaultStateAccount("account-two"): []byte("two"),
	}}
	roots := &memoryState{values: map[string][]byte{
		rootAccount("account-one"): bytes.Repeat([]byte{1}, 32),
		rootAccount("account-two"): bytes.Repeat([]byte{2}, 32),
	}}
	service := NewVaultServiceForTest(nil, state, roots, bytes.NewReader(nil), time.Now)
	if err := service.Forget("account-one"); err != nil {
		t.Fatalf("forget: %v", err)
	}
	if _, ok := state.values[vaultStateAccount("account-one")]; ok {
		t.Fatal("selected profile state remains")
	}
	if _, ok := roots.values[rootAccount("account-one")]; ok {
		t.Fatal("selected profile root key remains")
	}
	if _, ok := state.values[vaultStateAccount("account-two")]; !ok {
		t.Fatal("other profile state was removed")
	}
	if _, ok := roots.values[rootAccount("account-two")]; !ok {
		t.Fatal("other profile root key was removed")
	}
}

func jsonResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}
