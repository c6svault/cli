package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/sealedresult"
)

func TestGiveUpRootDeletesOnlyAfterTheServerSwap(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://c6s.example", OrganizationID: custodyOrganization, ExpiresAt: now.Add(time.Hour)}
	device := deviceidentity.NewService(&memoryState{values: map[string][]byte{}})
	if _, err := device.Setup(); err != nil {
		t.Fatal(err)
	}
	root := bytes.Repeat([]byte{9}, 32)
	bundle, err := sealedresult.BundleFromRoot(root, custodyOrganization, custodyVault, custodyDevice)
	if err != nil {
		t.Fatal(err)
	}
	// What the server already stored when an earlier answer was lost.
	other, err := sealedresult.BundleFromRoot(bytes.Repeat([]byte{8}, 32), custodyOrganization, custodyVault, custodyDevice)
	if err != nil {
		t.Fatal(err)
	}
	stored := func(value sealedresult.Bundle) string {
		identity, err := device.PublicIdentity()
		if err != nil {
			t.Fatal(err)
		}
		ephemeral, nonce, sealed, err := sealBundle(rand.Reader, identity.EncryptionPublicKey, value.Bytes(), custodyOrganization, custodyVault, custodyDevice)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string][]byte{"e": ephemeral, "n": nonce, "s": sealed})
		return string(body)
	}
	for name, tc := range map[string]struct {
		status  int
		stored  string
		removed bool
	}{
		"swapped":             {200, "", true},
		"repeated":            {200, stored(bundle), true},
		"another vault key":   {200, stored(other), false},
		"no other device":     {409, "", false},
		"server without swap": {405, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			state, keys := &memoryState{values: map[string][]byte{}}, &memoryState{values: map[string][]byte{}}
			keys.values[rootAccount(profile.ID)] = slices.Clone(root)
			service := NewVaultServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodPut || request.URL.Path != "/v1/vaults/"+custodyVault+"/device-key" {
					t.Fatalf("%s %s", request.Method, request.URL.Path)
				}
				body, _ := io.ReadAll(request.Body)
				if keys.values[rootAccount(profile.ID)] == nil {
					t.Fatal("the root was deleted before the server swap")
				}
				if tc.status != 200 {
					return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
				}
				var sent map[string]string
				if err := json.Unmarshal(body, &sent); err != nil || bytes.Contains(body, root) {
					t.Fatal("request body", err)
				}
				if tc.stored != "" {
					var earlier map[string][]byte
					_ = json.Unmarshal([]byte(tc.stored), &earlier)
					sent["ephemeralPublicKey"], sent["nonce"], sent["wrappedVaultKey"] = base64.RawURLEncoding.EncodeToString(earlier["e"]), base64.RawURLEncoding.EncodeToString(earlier["n"]), base64.RawURLEncoding.EncodeToString(earlier["s"])
				}
				sent["vaultId"], sent["deviceId"], sent["createdAt"] = custodyVault, custodyDevice, "2026-12-30T12:00:00Z"
				answer, _ := json.Marshal(sent)
				return jsonResponse(string(answer)), nil
			}), state, keys, rand.Reader, func() time.Time { return now })
			if err := service.saveState(profile.ID, vaultState{Version: 1, ProfileID: profile.ID, Initialization: strings.Repeat("I", 43), VaultID: custodyVault, DeviceID: custodyDevice, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			err := service.GiveUpRoot(context.Background(), profile, strings.Repeat("T", 43), device)
			if (err == nil) != tc.removed || (keys.values[rootAccount(profile.ID)] == nil) != tc.removed {
				t.Fatalf("removed = %v, %v", keys.values[rootAccount(profile.ID)] == nil, err)
			}
			if tc.removed != bytes.Equal(keys.values[bundleAccount(profile.ID)], bundle.Bytes()) {
				t.Fatal("bundle custody")
			}
		})
	}
}
