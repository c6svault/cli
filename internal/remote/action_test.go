package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
)

func TestNewULIDProducesServerIdentifier(t *testing.T) {
	id, err := newULID("req_", time.UnixMilli(1_800_000_000_000), bytes.NewReader(bytes.Repeat([]byte{1}, 10)))
	if err != nil || !validIdentifier(id, "req_") {
		t.Fatalf("id = %q, error = %v", id, err)
	}
}

func TestListActionRequestsAcceptsBoundedEncryptedPageAboveControlPlaneLimit(t *testing.T) {
	now := time.Date(2026, 9, 4, 5, 0, 0, 0, time.UTC)
	organizationID := "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	request := ActionRequest{
		ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: organizationID,
		SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		IntentEnvelope: strings.Repeat("A", 2_000), IntentDigest: strings.Repeat("B", 43),
		State: "expired", GrantState: "none", IssuedAt: now.Add(-time.Hour),
		ExpiresAt: now.Add(-55 * time.Minute), CreatedAt: now.Add(-time.Hour),
	}
	page := ActionRequestPage{Items: make([]ActionRequest, 48)}
	for index := range page.Items {
		page.Items[index] = request
	}
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) <= maximumResponse {
		t.Fatalf("fixture must exceed control-plane limit: %d", len(encoded))
	}

	httpClient := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(string(encoded)), nil
	})
	service := NewActionServiceForTest(httpClient, nil, &memoryState{}, bytes.NewReader(nil), func() time.Time { return now })
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: organizationID, ExpiresAt: now.Add(time.Hour)}

	requests, err := service.List(context.Background(), profile, strings.Repeat("T", 43), "")
	if err != nil || len(requests) != 48 {
		t.Fatalf("requests = %d, error = %v", len(requests), err)
	}
}

func TestOneTimeGrantExactReceiptShapeAndState(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	id := "req_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	available := OneTimeGrant{RequestID: id, Token: &token, ExpiresAt: now.Add(time.Minute)}
	consumed := available
	consumed.ConsumedAt = &now
	encode := func(g OneTimeGrant) []byte {
		b, e := json.Marshal(struct {
			RequestID  string     `json:"requestId"`
			Token      *string    `json:"token"`
			ExpiresAt  time.Time  `json:"expiresAt"`
			ConsumedAt *time.Time `json:"consumedAt"`
		}{g.RequestID, g.Token, g.ExpiresAt, g.ConsumedAt})
		if e != nil {
			t.Fatal("synthetic encoding")
		}
		return b
	}
	for _, receipt := range []OneTimeGrant{available, consumed} {
		got, err := decodeOneTimeGrant(encode(receipt))
		if err != nil {
			t.Fatal("exact receipt rejected")
		}
		if receipt.ConsumedAt == nil && !got.ValidAvailable(id, now) {
			t.Fatal("available receipt denied")
		}
		if receipt.ConsumedAt != nil && !got.MatchesConsumption(id, available) {
			t.Fatal("positive consumption denied")
		}
	}
	good := encode(consumed)
	for _, raw := range [][]byte{
		[]byte("null"), []byte("[]"), append(bytes.Clone(good), []byte(" {}")...), good[:len(good)-1],
		append(append(bytes.Clone(good[:len(good)-1]), []byte(`,"consumedAt":null`)...), '}'),
		append(append(bytes.Clone(good[:len(good)-1]), []byte(`,"consum\u0065dAt":null`)...), '}'),
		append(append(bytes.Clone(good[:len(good)-1]), []byte(`,"ConsumedAt":null`)...), '}'),
		append(append(bytes.Clone(good[:len(good)-1]), []byte(`,"unexpected":null`)...), '}'),
		[]byte(`{"requestId":"x","token":null,"expiresAt":"2026-12-25T12:00:00Z"}`),
		[]byte(`{"requestId":"x","token":null,"expiresAt":1,"consumedAt":null}`),
		append(bytes.Clone(good), 0xff),
	} {
		if _, err := decodeOneTimeGrant(raw); err != ErrInvalidResponse {
			t.Fatal("ambiguous/incomplete grant JSON admitted")
		}
	}
	zero := time.Time{}
	exactExpiry := available.ExpiresAt
	afterExpiry := exactExpiry.Add(time.Second)
	for _, change := range []func(*OneTimeGrant){func(g *OneTimeGrant) { g.RequestID += "x" }, func(g *OneTimeGrant) { g.Token = nil }, func(g *OneTimeGrant) { g.Token = &other }, func(g *OneTimeGrant) { g.ConsumedAt = nil }, func(g *OneTimeGrant) { g.ConsumedAt = &zero }, func(g *OneTimeGrant) { g.ConsumedAt = &exactExpiry }, func(g *OneTimeGrant) { g.ConsumedAt = &afterExpiry }, func(g *OneTimeGrant) { g.ExpiresAt = g.ExpiresAt.Add(time.Second) }} {
		bad := consumed
		change(&bad)
		if bad.MatchesConsumption(id, available) {
			t.Fatal("nonmatching consumption receipt admitted")
		}
	}
	if consumed.ValidAvailable(id, now) || available.ValidAvailable(id, available.ExpiresAt) {
		t.Fatal("used or expired receipt admitted as available")
	}
	for _, v := range []string{"", "noncanonical", token + "=", token[:42] + "B"} {
		bad := available
		bad.Token = &v
		if bad.ValidAvailable(id, now) {
			t.Fatal("malformed token admitted")
		}
	}
}

func TestActionGrantTransportRequiresPositiveReceipt(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	id := "req_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	profile := account.Profile{ID: "account-one", Server: "https://example.invalid", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	for _, tc := range []struct {
		name         string
		consume      bool
		consumedAt   any
		omitConsumed bool
		wrongToken   bool
		status       int
		want         bool
	}{
		{"available", false, nil, false, false, 200, true}, {"already consumed", false, now, false, false, 200, false}, {"missing available marker", false, nil, true, false, 200, false},
		{"confirmed", true, now, false, false, 200, true}, {"null consumed", true, nil, false, false, 200, false}, {"missing consumed", true, nil, true, false, 200, false},
		{"expired consumption", true, now.Add(time.Minute), false, false, 200, false}, {"wrong returned token", true, now, false, true, 200, false},
		{"provisional status", true, now, false, false, 202, false}, {"created status", false, nil, false, false, 201, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				wantMethod, wantPath := http.MethodGet, "/v1/action-requests/"+id+"/grant"
				if tc.consume {
					wantMethod, wantPath = http.MethodPost, wantPath+"/consume"
				}
				if req.Method != wantMethod || req.URL.Path != wantPath {
					t.Fatal("wrong synthetic grant route")
				}
				response := map[string]any{"requestId": id, "token": token, "expiresAt": now.Add(time.Minute), "consumedAt": tc.consumedAt}
				if tc.consume {
					response["serverTime"] = now
					response["delivery"] = map[string]any{"sealedResult": "AA", "otpPackets": []any{}}
				}
				if tc.omitConsumed {
					delete(response, "consumedAt")
				}
				if tc.wrongToken {
					response["token"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
				}
				raw, _ := json.Marshal(response)
				result := jsonResponse(string(raw))
				result.StatusCode = tc.status
				return result, nil
			})
			service := NewActionServiceForTest(client, nil, nil, nil, func() time.Time { return now })
			var e error
			if tc.consume {
				_, e = service.Consume(context.Background(), profile, strings.Repeat("T", 43), id, token)
			} else {
				_, e = service.Grant(context.Background(), profile, strings.Repeat("T", 43), id)
			}
			if calls != 1 || (e == nil) != tc.want {
				t.Fatal("grant transport accepted ambiguous receipt or changed request count")
			}
		})
	}
}
