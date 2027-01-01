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
	"github.com/c6svault/cli/internal/typedvault"
)

func TestGroupingSummariesNeverOpensSecretEnvelope(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	profile := account.Profile{ID: "account-one", Server: "https://example.invalid", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	vaultID := "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	state := &memoryState{values: map[string][]byte{vaultStateAccount(profile.ID): []byte(`{"version":1,"profileId":"account-one","initializationKey":"test-key","vaultId":"` + vaultID + `","deviceId":"` + deviceID + `","updatedAt":"2026-12-25T12:00:00Z"}`)}}
	root := bytes.Repeat([]byte{7}, 32)
	roots := &memoryState{values: map[string][]byte{rootAccount(profile.ID): root}}
	item := typedvault.Item{ID: "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV", Revision: 7, Title: "Synthetic group fixture", Kind: "login", Sections: []typedvault.Section{{ID: "sec", Fields: []typedvault.Field{{ID: "fld_secret", Label: "Group", Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent", Role: typedvault.ItemGroupRole, Value: "synthetic-private-group"}}}}}
	m, s, e := typedvault.Seal(root, profile.OrganizationID, vaultID, item, bytes.NewReader(bytes.Repeat([]byte{2}, 24)))
	if e != nil {
		t.Fatal("seal")
	}
	s[len(s)-1] ^= 1 // Public shape valid, authentication deliberately fails.
	met, sec := base64.RawURLEncoding.EncodeToString(m), base64.RawURLEncoding.EncodeToString(s)
	head := encryptedItem{ID: item.ID, VaultID: vaultID, Revision: 7, MetadataEnvelope: &met, SecretEnvelope: &sec, CreatedAt: now, UpdatedAt: now}
	calls := 0
	svc := NewVaultServiceForTest(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/vaults/"+vaultID+"/items" {
			t.Fatal("unexpected scope")
		}
		raw, _ := json.Marshal(encryptedItemPage{Items: []encryptedItem{head}})
		return jsonResponse(string(raw)), nil
	}), state, roots, bytes.NewReader(nil), func() time.Time { return now })
	got, e := svc.GroupingSummaries(context.Background(), profile, strings.Repeat("T", 43))
	if e != nil || len(got) != 1 || got[0].GroupState != typedvault.GroupAssigned || calls != 1 {
		t.Fatal("metadata-only listing failed")
	}
	items, e := svc.MetadataItems(context.Background(), profile, strings.Repeat("T", 43))
	if e != nil || len(items) != 1 || calls != 2 || items[0].GroupState != typedvault.GroupAssigned || items[0].FieldCount != 1 || len(items[0].Fields) != 1 || items[0].Fields[0].Label != "Group" {
		t.Fatal("generic metadata read opened secret or lost fields")
	}
	raw, _ := json.Marshal([]any{got, items})
	if strings.Contains(string(raw), "synthetic-private-group") {
		t.Fatal("group value exposed")
	}
}
