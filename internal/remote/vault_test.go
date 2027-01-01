package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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

func TestItemsEncodesPageSizeAsAQueryParameter(t *testing.T) {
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
	items, err := service.Items(context.Background(), profile, strings.Repeat("T", 43))
	if err != nil || len(items) != 0 {
		t.Fatalf("items = %#v, error = %v", items, err)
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

func TestRequestItemsSelectsExactRevisionsWithoutOpeningUnrelatedCiphertext(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://example.invalid", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	vaultID := "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	selectedID := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	unrelatedID := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	state := &memoryState{values: map[string][]byte{vaultStateAccount(profile.ID): []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-key","vaultId":"` + vaultID + `","deviceId":"` + deviceID + `","updatedAt":"2026-12-25T12:00:00Z"}`)}}
	root := bytes.Repeat([]byte{7}, 32) // public synthetic fixture only
	roots := &memoryState{values: map[string][]byte{rootAccount(profile.ID): root}}
	item := typedvault.Item{ID: selectedID, Revision: 7, Title: "Synthetic selected item", Kind: "custom", Sections: []typedvault.Section{{ID: "section", Title: "", Fields: []typedvault.Field{{ID: "field", Label: "Synthetic", Kind: "concealed", Sensitivity: "secret", AgentPolicy: "approved_injection", Value: "synthetic-selected-only"}}}}}
	metadata, secret, err := typedvault.Seal(root, profile.OrganizationID, vaultID, item, bytes.NewReader(append(bytes.Repeat([]byte{1}, 12), bytes.Repeat([]byte{2}, 12)...)))
	if err != nil {
		t.Fatal("synthetic selected envelope")
	}
	m, e := base64.RawURLEncoding.EncodeToString(metadata), base64.RawURLEncoding.EncodeToString(secret)
	selected := encryptedItem{ID: selectedID, VaultID: vaultID, Revision: 7, MetadataEnvelope: &m, SecretEnvelope: &e, CreatedAt: now, UpdatedAt: now}
	unrelated := selected
	unrelated.ID = unrelatedID // public shape valid; AAD deliberately wrong, cannot authenticate if opened
	cursor := "synthetic-next"
	type fixture struct {
		first, second []encryptedItem
		refs          []RequestItemReference
		wantCount     int
		wantErr       bool
		wantDecryptID string
	}
	for _, tc := range []struct {
		name   string
		change func(*fixture)
	}{
		{"selected only across pages", func(f *fixture) {}},
		{"matching reference duplicated", func(f *fixture) { f.refs = append(f.refs, f.refs[0]) }},
		{"no matching revision", func(f *fixture) { f.refs[0].Revision = 6; f.wantCount = 0 }},
		{"missing selected", func(f *fixture) { f.refs[0].ItemID = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAX"; f.wantCount = 0 }},
		{"tombstone selected", func(f *fixture) {
			f.second[0].Deleted = true
			f.second[0].MetadataEnvelope = nil
			f.second[0].SecretEnvelope = nil
			f.wantCount = 0
		}},
		{"exact selected wrong context", func(f *fixture) { f.refs[0].ItemID = unrelatedID; f.wantErr = true; f.wantDecryptID = unrelatedID }},
		{"unrelated wrong vault", func(f *fixture) { f.first[0].VaultID += "x"; f.wantErr = true }},
		{"unrelated invalid base64", func(f *fixture) { v := "!"; f.first[0].SecretEnvelope = &v; f.wantErr = true }},
		{"unrelated base64 newline alias", func(f *fixture) { v := e + "\n"; f.first[0].SecretEnvelope = &v; f.wantErr = true }},
		{"unrelated oversized envelope", func(f *fixture) {
			v := base64.RawURLEncoding.EncodeToString(make([]byte, 65537))
			f.first[0].SecretEnvelope = &v
			f.wantErr = true
		}},
		{"unrelated out of range revision", func(f *fixture) { f.first[0].Revision = 1 << 63; f.wantErr = true }},
		{"unrelated wrong classification", func(f *fixture) { f.first[0].SecretEnvelope = &m; f.wantErr = true; f.wantDecryptID = unrelatedID }},
		{"duplicate page ID", func(f *fixture) { f.second = append(f.second, f.first[0]); f.wantErr = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixture{first: []encryptedItem{unrelated}, second: []encryptedItem{selected}, refs: []RequestItemReference{{ItemID: selectedID, Revision: 7}}, wantCount: 1}
			tc.change(&f)
			calls := 0
			service := NewVaultServiceForTest(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/v1/vaults/"+vaultID+"/items" || req.URL.Query().Get("page_size") != "100" {
					t.Fatal("request expanded beyond existing encrypted list")
				}
				var page encryptedItemPage
				if calls == 1 && req.URL.Query().Get("cursor") == "" {
					page = encryptedItemPage{Items: f.first, NextCursor: &cursor}
				} else if calls == 2 && req.URL.Query().Get("cursor") == cursor {
					page = encryptedItemPage{Items: f.second}
				} else {
					t.Fatal("unexpected page read")
				}
				raw, e := json.Marshal(page)
				if e != nil {
					t.Fatal("public fixture encode")
				}
				return jsonResponse(string(raw)), nil
			}), state, roots, bytes.NewReader(nil), func() time.Time { return now })
			got, e := service.RequestItems(context.Background(), profile, strings.Repeat("T", 43), f.refs)
			if calls != 2 {
				t.Fatal("bounded page validation was skipped or retried")
			}
			if f.wantErr {
				if e == nil || len(got) != 0 {
					t.Fatal("invalid encrypted list or selected item admitted")
				}
				if f.wantDecryptID != "" {
					var decrypt *ItemDecryptionError
					if !errors.As(e, &decrypt) || decrypt.ItemID != f.wantDecryptID {
						t.Fatal("exact selected/shape diagnostic lost")
					}
				} else if !errors.Is(e, ErrInvalidResponse) {
					t.Fatal("public list shape diagnostic lost")
				}
				return
			}
			if e != nil || len(got) != f.wantCount {
				t.Fatal("exact selected request lookup failed")
			}
			if len(got) == 1 && (got[0].ID != selectedID || got[0].Revision != 7 || len(got[0].Fields()) != 1 || got[0].Fields()[0].Value != "synthetic-selected-only") {
				t.Fatal("selected item result mismatch")
			}
		})
	}
}

func TestRequestItemsEmptyOrInvalidNeverTouchesVault(t *testing.T) {
	service := NewVaultServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("empty/invalid selection reached transport")
		return nil, nil
	}), nil, nil, bytes.NewReader(nil), time.Now)
	items, err := service.RequestItems(context.Background(), account.Profile{}, "", nil)
	if err != nil || len(items) != 0 {
		t.Fatal("empty reference set touched vault")
	}
	for _, refs := range [][]RequestItemReference{{{ItemID: "", Revision: 1}}, {{ItemID: "synthetic", Revision: 0}}, make([]RequestItemReference, 33)} {
		if _, err := service.RequestItems(context.Background(), account.Profile{}, "", refs); !errors.Is(err, ErrInvalidResponse) {
			t.Fatal("invalid selection opened vault")
		}
	}
}
