package remote

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
)

func TestCurrentAccountReturnsOnlyValidatedMetadata(t *testing.T) {
	now := time.Date(2026, 9, 2, 4, 0, 0, 0, time.UTC)
	client := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || request.URL.Path != "/v1/me" ||
			request.Header.Get("Authorization") != "Bearer "+strings.Repeat("A", 43) {
			t.Fatalf("request = %#v", request)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
			`{"id":"usr_01ARZ3NDEKTSV4RRFFQ69G5FAV","personalOrganizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV","state":"active","createdAt":"2026-09-01T00:00:00Z"}`,
		))}, nil
	})
	profile := account.Profile{
		ID: "acc_test", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		ExpiresAt: now.Add(time.Hour),
	}
	current, err := NewAccountServiceForTest(client, func() time.Time { return now }).Current(
		context.Background(), profile, strings.Repeat("A", 43),
	)
	if err != nil || current.ID != "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV" || current.State != "active" {
		t.Fatalf("current = %#v, error = %v", current, err)
	}
}

func TestCurrentAccountRejectsMismatchedOrSecretBearingResponse(t *testing.T) {
	now := time.Date(2026, 9, 2, 4, 0, 0, 0, time.UTC)
	client := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
			`{"id":"usr_01ARZ3NDEKTSV4RRFFQ69G5FAV","personalOrganizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV","state":"active","createdAt":"2026-09-01T00:00:00Z","email":"hidden@example.test"}`,
		))}, nil
	})
	profile := account.Profile{
		ID: "acc_test", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		ExpiresAt: now.Add(time.Hour),
	}
	if _, err := NewAccountServiceForTest(client, func() time.Time { return now }).Current(
		context.Background(), profile, strings.Repeat("A", 43),
	); err != ErrInvalidResponse {
		t.Fatalf("error = %v", err)
	}
}
