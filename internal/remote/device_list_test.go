package remote

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
)

func deviceListFixture(t *testing.T, first, count int, name string, cursor *string) []byte {
	t.Helper()
	now := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	x, y := elliptic.P256().ScalarBaseMult([]byte{1})
	key := base64.RawURLEncoding.EncodeToString(elliptic.Marshal(elliptic.P256(), x, y))
	items := make([]deviceResponse, count)
	for i := range items {
		items[i] = deviceResponse{
			ID: fmt.Sprintf("dev_%026d", first+i), OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
			Name: name, Kind: "windows", TrustState: "trusted", EncryptionPublicKey: key,
			SigningPublicKey: key, CreatedAt: now, LastSeenAt: &now,
		}
	}
	body, err := json.Marshal(struct {
		Items      []deviceResponse `json:"items"`
		NextCursor *string          `json:"nextCursor"`
	}{items, cursor})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func deviceListTestService(client HTTPClient) (*Service, account.Profile) {
	now := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "synthetic-account", Server: "https://synthetic.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	return NewServiceForTest(client, nil, nil, func() time.Time { return now }), profile
}

func TestDeviceListAcceptsMaximumNamesAcrossPages(t *testing.T) {
	for _, tc := range []struct {
		name, label string
		escape      bool
	}{
		{"ascii", strings.Repeat("A", 64), false},
		{"unicode", strings.Repeat("🦊", 64), false},
		{"escaped_unicode", strings.Repeat("🦊", 64), true},
		{"json_escapes", strings.Repeat("\x00", 64), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			cursor := strings.Repeat("🦊", 512)
			service, profile := deviceListTestService(roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				if request.Method != http.MethodGet || request.URL.Path != "/v1/organizations/org_01ARZ3NDEKTSV4RRFFQ69G5FAV/devices" || request.URL.Query().Get("page_size") != "100" {
					t.Fatalf("unexpected list request: %s %s", request.Method, request.URL)
				}
				if request.Header.Get("Authorization") != "Bearer "+strings.Repeat("T", 43) || request.Header.Get("Accept") != "application/json" {
					t.Fatal("missing request headers")
				}
				wantCursor := ""
				if calls > 1 {
					wantCursor = cursor
				}
				if request.URL.Query().Get("cursor") != wantCursor {
					t.Fatal("cursor was not preserved")
				}
				var next *string
				if calls < 10 {
					next = &cursor
				}
				body := deviceListFixture(t, (calls-1)*100, 100, tc.label, next)
				if tc.escape {
					body = bytes.ReplaceAll(body, []byte("🦊"), []byte(`\ud83e\udd8a`))
				}
				if tc.name != "ascii" && len(body) <= maximumResponse {
					t.Fatalf("fixture is too small: %d", len(body))
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
			}))
			devices, err := service.List(context.Background(), profile, strings.Repeat("T", 43))
			if err != nil || len(devices) != 1000 || calls != 10 {
				t.Fatalf("devices=%d, calls=%d, error=%v", len(devices), calls, err)
			}
			for i, device := range devices {
				if device.ID != fmt.Sprintf("dev_%026d", i) || device.Name != tc.label {
					t.Fatalf("device %d was changed or omitted", i)
				}
			}
		})
	}
}

type trackedDeviceListBody struct {
	io.Reader
	read   int
	closed bool
}

func (b *trackedDeviceListBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}
func (b *trackedDeviceListBody) Close() error { b.closed = true; return nil }

func TestDeviceListEnforcesBodyBoundary(t *testing.T) {
	valid := string(deviceListFixture(t, 0, 1, "Synthetic", nil))
	padded := valid + strings.Repeat(" ", maximumDeviceListResponse-len(valid))
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"at_limit", padded, true},
		{"over_limit", padded + " ", false},
		{"large_body", padded + strings.Repeat(" ", maximumDeviceListResponse), false},
		{"second_json", valid + "{}", false},
		{"trailing_garbage", valid + "x", false},
		{"second_json_beyond_limit", padded + "{}", false},
		{"trailing_whitespace", valid + " \n\t", true},
		{"truncated", valid[:len(valid)-1], false},
		{"too_many_items", string(deviceListFixture(t, 0, 101, "Synthetic", nil)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &trackedDeviceListBody{Reader: strings.NewReader(tc.body)}
			calls := 0
			service, profile := deviceListTestService(roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
			}))
			devices, err := service.List(context.Background(), profile, strings.Repeat("T", 43))
			if tc.valid {
				if err != nil || len(devices) != 1 {
					t.Fatalf("devices=%d, error=%v", len(devices), err)
				}
			} else if !errors.Is(err, ErrInvalidResponse) || devices != nil {
				t.Fatalf("devices=%d, error=%v", len(devices), err)
			}
			if !body.closed || body.read > maximumDeviceListResponse+1 || calls != 1 {
				t.Fatalf("closed=%v, bytes read=%d, calls=%d", body.closed, body.read, calls)
			}
		})
	}
}

func TestDeviceListPreservesErrorAndLoopBounds(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			body := &trackedDeviceListBody{Reader: strings.NewReader(strings.Repeat("x", maximumDeviceListResponse))}
			service, profile := deviceListTestService(roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: status, Body: body}, nil
			}))
			devices, err := service.List(context.Background(), profile, strings.Repeat("T", 43))
			if status == http.StatusUnauthorized {
				if !errors.Is(err, ErrSessionExpired) {
					t.Fatalf("error=%v", err)
				}
			} else {
				var rejection *Rejection
				if !errors.As(err, &rejection) || rejection.StatusCode != status {
					t.Fatalf("error=%v", err)
				}
			}
			if devices != nil || !body.closed || body.read > maximumResponse+1 {
				t.Fatalf("devices=%d, closed=%v, bytes read=%d", len(devices), body.closed, body.read)
			}
		})
	}
	for _, tc := range []struct {
		name, cursor string
		badSecond    bool
		calls        int
	}{
		{"endless_cursor", "again", false, 10},
		{"empty_cursor", "", false, 1},
		{"invalid_second_page", "next", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			service, profile := deviceListTestService(roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				body := deviceListFixture(t, 0, 1, "Synthetic", &tc.cursor)
				if tc.badSecond && calls == 2 {
					body = []byte("invalid")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
			}))
			devices, err := service.List(context.Background(), profile, strings.Repeat("T", 43))
			if devices != nil || !errors.Is(err, ErrInvalidResponse) || calls != tc.calls {
				t.Fatalf("devices=%d, calls=%d, error=%v", len(devices), calls, err)
			}
		})
	}
}

func TestDeviceListDoesNotExpandSingleDeviceResponseLimit(t *testing.T) {
	page := deviceListFixture(t, 0, 1, "Synthetic", nil)
	var decoded struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(page, &decoded); err != nil {
		t.Fatal(err)
	}
	body := &trackedDeviceListBody{Reader: strings.NewReader(strings.Repeat(" ", maximumResponse) + string(decoded.Items[0]))}
	service, profile := deviceListTestService(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	}))
	_, err := service.Rename(context.Background(), profile, strings.Repeat("T", 43), "dev_00000000000000000000000000", "Synthetic")
	if !errors.Is(err, ErrInvalidResponse) || !body.closed || body.read > maximumResponse+1 {
		t.Fatalf("error=%v, closed=%v, bytes read=%d", err, body.closed, body.read)
	}
}

func TestDeviceListRejectsBodyReadFailure(t *testing.T) {
	body := &trackedDeviceListBody{Reader: io.MultiReader(bytes.NewReader(deviceListFixture(t, 0, 1, "Synthetic", nil)), deviceListFailedReader{})}
	service, profile := deviceListTestService(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	}))
	devices, err := service.List(context.Background(), profile, strings.Repeat("T", 43))
	if devices != nil || !errors.Is(err, ErrInvalidResponse) || !body.closed {
		t.Fatalf("devices=%d, error=%v, closed=%v", len(devices), err, body.closed)
	}
}

type deviceListFailedReader struct{}

func (deviceListFailedReader) Read([]byte) (int, error) {
	return 0, errors.New("synthetic read failure")
}
