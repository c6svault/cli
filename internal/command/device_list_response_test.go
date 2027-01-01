package command

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/remote"
)

type deviceListResponseHTTP func(*http.Request) (*http.Response, error)

func (f deviceListResponseHTTP) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeviceListJSONAcceptsFullUnicodePage(t *testing.T) {
	now := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	x, y := elliptic.P256().ScalarBaseMult([]byte{1})
	key := base64.RawURLEncoding.EncodeToString(elliptic.Marshal(elliptic.P256(), x, y))
	organization := "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	for _, tc := range []struct {
		name, label string
		count       int
	}{
		{"ascii_full_page", strings.Repeat("A", 64), 100},
		{"unicode_single_item", strings.Repeat("🦊", 64), 1},
		{"unicode_full_page", strings.Repeat("🦊", 64), 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items := make([]map[string]any, 0, tc.count)
			for i := 0; i < tc.count; i++ {
				items = append(items, map[string]any{
					"id": fmt.Sprintf("dev_%026d", i), "organizationId": organization,
					"name": tc.label, "kind": "cli", "trustState": "trusted",
					"encryptionPublicKey": key, "signingPublicKey": key,
					"createdAt": now, "lastSeenAt": now,
				})
			}
			payload, err := json.Marshal(map[string]any{"items": items, "nextCursor": nil})
			if err != nil {
				t.Fatal(err)
			}
			profiles := account.NewFileStore(filepath.Join(t.TempDir(), "synthetic-accounts.json"))
			profile, err := profiles.Upsert("https://synthetic.example", "google", "synthetic", "usr_synthetic", organization, now.Add(time.Hour), now)
			if err != nil {
				t.Fatal(err)
			}
			tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte(strings.Repeat("T", 43))}}
			calls := 0
			service := remote.NewServiceForTest(deviceListResponseHTTP(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.Query().Get("page_size") != "100" {
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(payload))}, nil
			}), nil, nil, func() time.Time { return now })
			var stdout, stderr bytes.Buffer
			code := runRemoteDevice([]string{"list", "--json"}, &stdout, &stderr, profiles, tokens, nil, service, nil)
			var got []remote.Device
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("invalid command JSON: %v; stderr=%q", err, stderr.String())
			}
			t.Logf("pageBytes=%d, nameScalars=%d, count=%d, exit=%d, returned=%d, calls=%d, stderr=%q", len(payload), len([]rune(tc.label)), tc.count, code, len(got), calls, stderr.String())
			if code != 0 || len(got) != tc.count || stderr.Len() != 0 || calls != 1 {
				t.Fatalf("valid device page rejected")
			}
			for i, device := range got {
				if device.ID != fmt.Sprintf("dev_%026d", i) || device.Name != tc.label {
					t.Fatalf("device %d metadata changed", i)
				}
			}
		})
	}
}

func TestDeviceListKindFilter(t *testing.T) {
	now := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	x, y := elliptic.P256().ScalarBaseMult([]byte{1})
	key := base64.RawURLEncoding.EncodeToString(elliptic.Marshal(elliptic.P256(), x, y))
	org := "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	kinds := []string{"ios", "macos", "windows", "cli", "cli"}
	states := []string{"trusted", "trusted", "trusted", "trusted", "pending"}
	items := make([]map[string]any, 0, len(kinds))
	for i, kind := range kinds {
		items = append(items, map[string]any{
			"id": fmt.Sprintf("dev_%026d", i), "organizationId": org,
			"name": "same display name", "kind": kind, "trustState": states[i],
			"encryptionPublicKey": key, "signingPublicKey": key,
			"createdAt": now, "lastSeenAt": now,
		})
	}
	payload, err := json.Marshal(map[string]any{"items": items, "nextCursor": nil})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want []int
	}{
		{"default", nil, []int{0, 1, 2, 3, 4}},
		{"phone", []string{"--kind", "ios"}, []int{0}},
		{"mac", []string{"--kind", "macos"}, []int{1}},
		{"windows", []string{"--kind", "windows"}, []int{2}},
		{"cli", []string{"--kind", "cli"}, []int{3, 4}},
		{"state_only", []string{"--state", "pending"}, []int{4}},
		{"intersection", []string{"--kind", "cli", "--state", "pending"}, []int{4}},
		{"reverse_order", []string{"--state", "trusted", "--kind", "cli"}, []int{3}},
		{"empty", []string{"--kind", "ios", "--state", "pending"}, []int{}},
		{"unknown", []string{"--kind", "desktop"}, nil},
		{"missing", []string{"--kind"}, nil},
		{"duplicate", []string{"--kind", "ios", "--kind", "cli"}, nil},
		{"invalid_state", []string{"--kind", "ios", "--state", "unknown"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profiles := account.NewFileStore(filepath.Join(t.TempDir(), "synthetic-accounts.json"))
			profile, err := profiles.Upsert("https://synthetic.example", "google", "synthetic", "usr_synthetic", org, now.Add(time.Hour), now)
			if err != nil {
				t.Fatal(err)
			}
			tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte(strings.Repeat("T", 43))}}
			calls := 0
			service := remote.NewServiceForTest(deviceListResponseHTTP(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.Query().Get("page_size") != "100" || r.URL.Query().Has("kind") || r.URL.Query().Has("state") {
					t.Fatal("filter changed device list request")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(payload))}, nil
			}), nil, nil, func() time.Time { return now })
			var stdout, stderr bytes.Buffer
			args := append([]string{"list", "--json"}, tc.args...)
			code := runRemoteDevice(args, &stdout, &stderr, profiles, tokens, nil, service, nil)
			if tc.want == nil {
				if code != 2 || calls != 0 || stdout.Len() != 0 {
					t.Fatalf("invalid input: exit=%d calls=%d", code, calls)
				}
				return
			}
			var got []remote.Device
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if code != 0 || calls != 1 || stderr.Len() != 0 || got == nil || len(got) != len(tc.want) {
				t.Fatalf("exit=%d calls=%d rows=%d", code, calls, len(got))
			}
			for i, want := range tc.want {
				if got[i].ID != fmt.Sprintf("dev_%026d", want) || got[i].Kind != kinds[want] || got[i].TrustState != states[want] {
					t.Fatalf("wrong device at %d", i)
				}
			}
		})
	}
}
