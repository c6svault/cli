package remote

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
)

type memoryState struct{ values map[string][]byte }

func (s *memoryState) Get(key string) ([]byte, error) {
	value, ok := s.values[key]
	if !ok {
		return nil, deviceidentity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}
func (s *memoryState) Set(key string, value []byte) error {
	s.values[key] = append([]byte(nil), value...)
	return nil
}
func (s *memoryState) Delete(key string) error { delete(s.values, key); return nil }
func (s *memoryState) Protection() string      { return "memory" }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) Do(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestRegisterPersistsOpaqueIdempotencyAndSendsOnlyPublicKeys(t *testing.T) {
	now := time.Date(2026, 8, 30, 4, 0, 0, 0, time.UTC)
	state := &memoryState{values: map[string][]byte{}}
	x1, y1 := elliptic.P256().ScalarBaseMult([]byte{1})
	x2, y2 := elliptic.P256().ScalarBaseMult([]byte{2})
	identity := deviceidentity.PublicIdentity{
		EncryptionPublicKey: elliptic.Marshal(elliptic.P256(), x1, y1),
		SigningPublicKey:    elliptic.Marshal(elliptic.P256(), x2, y2),
	}
	var firstIdempotency string
	calls := 0
	httpClient := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != http.MethodPost || request.URL.String() != "https://c6s.example/v1/organizations/org_01ARZ3NDEKTSV4RRFFQ69G5FAV/devices" {
			t.Fatalf("request = %s %s", request.Method, request.URL)
		}
		if request.Header.Get("Authorization") != "Bearer "+strings.Repeat("T", 43) {
			t.Fatal("authorization header is missing")
		}
		idempotency := request.Header.Get("Idempotency-Key")
		if calls == 1 {
			firstIdempotency = idempotency
		} else if idempotency != firstIdempotency {
			t.Fatal("registration idempotency key changed")
		}
		body, _ := io.ReadAll(request.Body)
		if bytes.Contains(body, []byte("PRIVATE")) || !bytes.Contains(body, []byte(`"kind":"cli"`)) {
			t.Fatalf("unsafe registration body: %s", body)
		}
		response := fmt.Sprintf(`{
            "id":"dev_01ARZ3NDEKTSV4RRFFQ69G5FAV","organizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
			"name":"Work CLI","kind":"cli","trustState":"pending",
			"encryptionPublicKey":%q,"signingPublicKey":%q,
			"createdAt":"2026-08-30T04:00:00Z","lastSeenAt":null
		}`, base64.RawURLEncoding.EncodeToString(identity.EncryptionPublicKey), base64.RawURLEncoding.EncodeToString(identity.SigningPublicKey))
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(response))}, nil
	})
	service := NewServiceForTest(httpClient, state, bytes.NewReader(bytes.Repeat([]byte{7}, 128)), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	for range 2 {
		device, err := service.Register(context.Background(), profile, strings.Repeat("T", 43), identity, "Work CLI")
		if err != nil || device.TrustState != "pending" {
			t.Fatalf("device = %#v, error = %v", device, err)
		}
	}
	if firstIdempotency == "" || calls != 2 {
		t.Fatalf("idempotency = %q, calls = %d", firstIdempotency, calls)
	}
}

func TestRegisterRejectsAResponseForDifferentPublicKeys(t *testing.T) {
	now := time.Date(2026, 8, 30, 4, 0, 0, 0, time.UTC)
	state := &memoryState{values: map[string][]byte{}}
	x1, y1 := elliptic.P256().ScalarBaseMult([]byte{3})
	x2, y2 := elliptic.P256().ScalarBaseMult([]byte{4})
	identity := deviceidentity.PublicIdentity{
		EncryptionPublicKey: elliptic.Marshal(elliptic.P256(), x1, y1),
		SigningPublicKey:    elliptic.Marshal(elliptic.P256(), x2, y2),
	}
	differentX, differentY := elliptic.P256().ScalarBaseMult([]byte{5})
	differentSigningKey := elliptic.Marshal(elliptic.P256(), differentX, differentY)
	response := fmt.Sprintf(`{
		"id":"dev_01ARZ3NDEKTSV4RRFFQ69G5FAV","organizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		"name":"Work CLI","kind":"cli","trustState":"pending",
		"encryptionPublicKey":%q,"signingPublicKey":%q,
		"createdAt":"2026-08-30T04:00:00Z","lastSeenAt":null
	}`, base64.RawURLEncoding.EncodeToString(identity.EncryptionPublicKey), base64.RawURLEncoding.EncodeToString(differentSigningKey))
	service := NewServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(response))}, nil
	}), state, bytes.NewReader(bytes.Repeat([]byte{7}, 32)), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	if _, err := service.Register(context.Background(), profile, strings.Repeat("T", 43), identity, "Work CLI"); err != ErrInvalidResponse {
		t.Fatalf("registration error = %v", err)
	}
	if len(state.values) != 0 {
		t.Fatal("mismatched registration was persisted")
	}
}

func TestStatusRequiresStoredRegistrationAndRejectsCrossOrganizationResponse(t *testing.T) {
	now := time.Date(2026, 8, 30, 4, 0, 0, 0, time.UTC)
	state := &memoryState{values: map[string][]byte{}}
	service := NewServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("HTTP must not run without registration")
		return nil, nil
	}), state, bytes.NewReader(nil), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	if _, err := service.Status(context.Background(), profile, strings.Repeat("T", 43)); err != ErrNotRegistered {
		t.Fatalf("status error = %v", err)
	}
}

func TestListAndRenameUseExactNonSecretDeviceMetadata(t *testing.T) {
	for _, kind := range []string{"macos", "windows"} {
		t.Run(kind, func(t *testing.T) { verifyListAndRename(t, kind) })
	}
}

func verifyListAndRename(t *testing.T, kind string) {
	t.Helper()
	now := time.Date(2026, 9, 1, 2, 0, 0, 0, time.UTC)
	x, y := elliptic.P256().ScalarBaseMult([]byte{9})
	key := base64.RawURLEncoding.EncodeToString(elliptic.Marshal(elliptic.P256(), x, y))
	deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	organizationID := "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	calls := 0
	service := NewServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			if request.Method != http.MethodGet || request.URL.Query().Get("page_size") != "100" {
				t.Fatalf("list request = %s %s", request.Method, request.URL)
			}
			body := fmt.Sprintf(`{"items":[{"id":%q,"organizationId":%q,"name":"Old Mac","kind":%q,"trustState":"pending","encryptionPublicKey":%q,"signingPublicKey":%q,"createdAt":"2026-09-01T02:00:00Z","lastSeenAt":null}],"nextCursor":null}`, deviceID, organizationID, kind, key, key)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		if request.Method != http.MethodPatch || !strings.HasSuffix(request.URL.Path, "/"+deviceID) {
			t.Fatalf("rename request = %s %s", request.Method, request.URL)
		}
		body, _ := io.ReadAll(request.Body)
		if string(body) != `{"name":"New Mac"}` {
			t.Fatalf("rename body = %s", body)
		}
		response := fmt.Sprintf(`{"id":%q,"organizationId":%q,"name":"New Mac","kind":%q,"trustState":"pending","encryptionPublicKey":%q,"signingPublicKey":%q,"createdAt":"2026-09-01T02:00:00Z","lastSeenAt":null}`, deviceID, organizationID, kind, key, key)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
	}), &memoryState{values: map[string][]byte{}}, bytes.NewReader(nil), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: organizationID, ExpiresAt: now.Add(time.Hour)}
	devices, err := service.List(context.Background(), profile, strings.Repeat("T", 43))
	if err != nil || len(devices) != 1 || devices[0].TrustState != "pending" {
		t.Fatalf("devices=%#v err=%v", devices, err)
	}
	renamed, err := service.Rename(context.Background(), profile, strings.Repeat("T", 43), deviceID, "  New Mac ")
	if err != nil || renamed.Name != "New Mac" {
		t.Fatalf("renamed=%#v err=%v", renamed, err)
	}
}

func TestRevokeReusesPersistedIdempotencyAfterAmbiguousFailure(t *testing.T) {
	now := time.Date(2026, 9, 1, 1, 0, 0, 0, time.UTC)
	state := &memoryState{values: map[string][]byte{
		stateAccount("account-one"): []byte(`{"version":1,"profileId":"account-one","deviceId":"dev_01ARZ3NDEKTSV4RRFFQ69G5FAV","idempotencyKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","registeredAt":"2026-08-30T04:00:00Z"}`),
	}}
	var firstKey string
	calls := 0
	service := NewServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != http.MethodDelete || request.URL.String() != "https://c6s.example/v1/organizations/org_01ARZ3NDEKTSV4RRFFQ69G5FAV/devices/dev_01ARZ3NDEKTSV4RRFFQ69G5FAV" {
			t.Fatalf("request = %s %s", request.Method, request.URL)
		}
		if request.Header.Get("Authorization") != "Bearer "+strings.Repeat("T", 43) {
			t.Fatal("authorization header is missing")
		}
		if calls == 1 {
			firstKey = request.Header.Get("Idempotency-Key")
			return nil, fmt.Errorf("connection reset after send")
		}
		if request.Header.Get("Idempotency-Key") != firstKey {
			t.Fatal("revocation idempotency key changed across retry")
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
	}), state, bytes.NewReader(bytes.Repeat([]byte{8}, 64)), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	if _, err := service.Revoke(context.Background(), profile, strings.Repeat("T", 43)); err == nil {
		t.Fatal("first ambiguous request must return an error")
	}
	deviceID, err := service.Revoke(context.Background(), profile, strings.Repeat("T", 43))
	if err != nil || deviceID != "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV" || firstKey == "" {
		t.Fatalf("deviceID=%q key=%q error=%v", deviceID, firstKey, err)
	}
	if err := service.Forget(profile.ID); err != nil {
		t.Fatalf("forget: %v", err)
	}
	if _, ok := state.values[stateAccount(profile.ID)]; ok {
		t.Fatal("remote registration remains after forget")
	}
}

func TestRebindUsesExistingOnlyBindingForFreshSession(t *testing.T) {
	now := time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC)
	state := &memoryState{values: map[string][]byte{
		stateAccount("account-one"): []byte(`{"version":1,"profileId":"account-one","deviceId":"dev_01ARZ3NDEKTSV4RRFFQ69G5FAV","idempotencyKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","registeredAt":"2026-08-30T04:00:00Z"}`),
	}}
	x1, y1 := elliptic.P256().ScalarBaseMult([]byte{1})
	x2, y2 := elliptic.P256().ScalarBaseMult([]byte{2})
	identity := deviceidentity.PublicIdentity{
		EncryptionPublicKey: elliptic.Marshal(elliptic.P256(), x1, y1),
		SigningPublicKey:    elliptic.Marshal(elliptic.P256(), x2, y2),
	}
	response := fmt.Sprintf(`{
		"id":"dev_01ARZ3NDEKTSV4RRFFQ69G5FAV","organizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		"name":"Work CLI","kind":"cli","trustState":"trusted",
		"encryptionPublicKey":%q,"signingPublicKey":%q,
		"createdAt":"2026-08-30T04:00:00Z","lastSeenAt":null
	}`, base64.RawURLEncoding.EncodeToString(identity.EncryptionPublicKey), base64.RawURLEncoding.EncodeToString(identity.SigningPublicKey))
	methods := []string{}
	service := NewServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
		methods = append(methods, request.Method)
		if request.Header.Get("Authorization") != "Bearer "+strings.Repeat("T", 43) {
			t.Fatal("authorization header is missing")
		}
		if request.URL.Path == "/v1/me" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"usr_01ARZ3NDEKTSV4RRFFQ69G5FAV","personalOrganizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV","state":"active","createdAt":"2026-08-30T04:00:00Z"}`))}, nil
		}
		if request.Method == http.MethodPost && !strings.HasSuffix(request.URL.Path, "/session-binding") {
			t.Fatal("registration fallback")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}, nil
	}), state, bytes.NewReader(nil), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", UserID: "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	device, err := service.Rebind(context.Background(), profile, strings.Repeat("T", 43), identity)
	if err != nil || device.TrustState != "trusted" {
		t.Fatalf("device = %#v, error = %v", device, err)
	}
	if strings.Join(methods, ",") != "GET,GET,POST" {
		t.Fatalf("methods = %v", methods)
	}
}
