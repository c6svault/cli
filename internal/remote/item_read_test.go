package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/c6svault/cli/internal/actionintent"
)

const (
	firstItem  = "itm_01ARZ3NDEKTSV4RRFFQ69G5FB1"
	secondItem = "itm_01ARZ3NDEKTSV4RRFFQ69G5FB2"
	absentItem = "itm_01ARZ3NDEKTSV4RRFFQ69G5FB3"
)

// itemReads notes the reads of items, and as a server that knows itemViewHeader leaves out the values.
type itemReads struct {
	HTTPClient
	mu      sync.Mutex
	paths   []string
	current bool
	change  func(map[string]any)
}

func (h *itemReads) Do(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	response, err := h.HTTPClient.Do(r)
	_, path, isItem := strings.Cut(r.URL.Path, "/items")
	if r.Method != http.MethodGet || !isItem || err != nil || response.StatusCode != http.StatusOK {
		return response, err
	}
	metadataOnly := r.Header.Get("C6S-Item-View") == "metadata"
	if h.paths = append(h.paths, path); !metadataOnly {
		h.paths[len(h.paths)-1] += " with values"
	}
	var body map[string]any
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return nil, err
	}
	items, isList := body["items"].([]any)
	if !isList {
		items = []any{body}
	}
	for _, item := range items {
		if h.current && metadataOnly {
			item.(map[string]any)["secretEnvelope"] = nil
		}
		if h.change != nil {
			h.change(item.(map[string]any))
		}
	}
	data, err := json.Marshal(body)
	response.Body = io.NopCloser(bytes.NewReader(data))
	return response, err
}

func TestNamedItemsAreReadAlone(t *testing.T) {
	for _, current := range []bool{false, true} {
		service, personal, profile, token, root := hybridFixture(t, false)
		ctx := context.Background()
		if err := service.EnrolHybridKeys(ctx, profile, token, directDevice); err != nil {
			t.Fatal(err)
		}
		personal.convert(bytes.Repeat([]byte{9}, 32), root)
		team := &organizationHTTP{hybridHTTP: personal, state: organizationVaultWire{ID: sharedVault.VaultID, Role: "manage", Format: 2, Epoch: 1}, bundles: map[uint64]string{}, shared: map[string]organizationItemWire{}}
		team.publish(bytes.Repeat([]byte{9}, 32), 1)
		reads := &itemReads{HTTPClient: team, current: current}
		service.http = reads
		if written, err := service.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{createChange(firstItem), createChange(secondItem)}); written != 2 || err != nil {
			t.Fatal(written, err)
		}
		if written, err := service.ApplyOrganizationChanges(ctx, profile, token, sharedVault, []actionintent.ItemChange{createChange(firstItem), createChange(secondItem)}); written != 2 || err != nil {
			t.Fatal(written, err)
		}
		if len(reads.paths) != 0 {
			t.Fatal("read items to create others", reads.paths)
		}
		wants := func(want ...string) {
			t.Helper()
			slices.Sort(reads.paths)
			if !slices.Equal(reads.paths, want) {
				t.Fatal(reads.paths, "instead of", want)
			}
			reads.paths = nil
		}
		ids := []string{secondItem, absentItem, firstItem, secondItem, "itm_../../other", ""}
		for range 2 {
			items, err := service.ItemMetadata(ctx, profile, token, ids)
			if err != nil || len(items) != 2 || items[0].ID != firstItem || items[1].ID != secondItem || len(items[0].Fields) != 1 {
				t.Fatal(items, err)
			}
			wants("/"+firstItem, "/"+secondItem)
			items, err = service.OrganizationItemMetadata(ctx, profile, token, sharedVault, ids)
			if err != nil || len(items) != 2 || items[0].ID != firstItem || items[1].ID != secondItem {
				t.Fatal(items, err)
			}
			wants("/"+firstItem, "/"+secondItem)
		}
		if items, err := service.ItemMetadata(ctx, profile, token, nil); err != nil || len(items) != 0 {
			t.Fatal(items, err)
		}
		wants()
		if items, err := service.MetadataItems(ctx, profile, token); err != nil || len(items) != 2 {
			t.Fatal(items, err)
		}
		if items, err := service.OrganizationItems(ctx, profile, token, sharedVault); err != nil || len(items) != 2 {
			t.Fatal(items, err)
		}
		wants("", "", "") // One page of the Personal vault, two of the other one.

		// A change copies the sealed values that it leaves alone, so it needs those of its item.
		revision, title := uint64(1), "Renamed"
		edit := []actionintent.ItemChange{{Op: "edit", ItemID: firstItem, Revision: &revision, Title: &title}}
		if written, err := service.ApplyChanges(ctx, profile, token, edit); written != 1 || err != nil {
			t.Fatal(written, err)
		}
		wants("/" + firstItem + " with values")
		if written, err := service.ApplyOrganizationChanges(ctx, profile, token, sharedVault, edit); written != 1 || err != nil {
			t.Fatal(written, err)
		}
		wants("/" + firstItem + " with values")
	}
}

func TestServerCannotPassOffAnotherItem(t *testing.T) {
	service, h, profile, token, root := organizationVaultFixture(t)
	ctx := context.Background()
	if err := service.EnrolHybridKeys(ctx, profile, token, directDevice); err != nil {
		t.Fatal(err)
	}
	h.convert(bytes.Repeat([]byte{9}, 32), root)
	h.publish(bytes.Repeat([]byte{9}, 32), 1)
	changes := []actionintent.ItemChange{createChange(firstItem), createChange(secondItem)}
	if _, err := service.ApplyChanges(ctx, profile, token, changes); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ApplyOrganizationChanges(ctx, profile, token, sharedVault, changes); err != nil {
		t.Fatal(err)
	}
	personal, team := h.items[secondItem], h.shared[secondItem]
	for name, change := range map[string]func(map[string]any){
		"another item": func(item map[string]any) { item["id"] = secondItem },
		"another item under this ID": func(item map[string]any) {
			item["metadataEnvelope"] = personal.MetadataEnvelope
			if item["vaultId"] == nil {
				item["metadataEnvelope"] = team.MetadataEnvelope
			}
		},
		"another revision": func(item map[string]any) { item["revision"] = 2 },
		"no content":       func(item map[string]any) { item["metadataEnvelope"] = nil },
	} {
		service.http = &itemReads{HTTPClient: h, change: change}
		if items, err := service.ItemMetadata(ctx, profile, token, []string{firstItem}); err == nil {
			t.Error(name, items)
		}
		if items, err := service.OrganizationItemMetadata(ctx, profile, token, sharedVault, []string{firstItem}); err == nil {
			t.Error(name, "in an organization", items)
		}
	}
}

// A command that reads one item, or none, notices new keys as the list does.
func TestNamedItemsFollowAConversion(t *testing.T) {
	service, h, profile, token, root := hybridFixture(t, false)
	ctx := context.Background()
	if err := service.EnrolHybridKeys(ctx, profile, token, directDevice); err != nil {
		t.Fatal(err)
	}
	h.convert(bytes.Repeat([]byte{9}, 32), root)
	keys := service.rootKeys.(*memoryState)
	before := maps.Clone(keys.values)
	if _, err := service.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{createChange(firstItem)}); err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][]string{{firstItem}, {absentItem}, nil} {
		keys.values = maps.Clone(before)
		if _, err := service.ItemMetadata(ctx, profile, token, ids); err != nil {
			t.Fatal(ids, err)
		}
		if converted, err := service.Converted(profile.ID); err != nil || !converted {
			t.Fatal("kept the old keys after reading", ids, err)
		}
	}
}

// A missing item must not hide that the vault has new keys, which open no values.
func TestMissingItemStillFollowsAConversion(t *testing.T) {
	service, h, profile, token, root := hybridFixture(t, true)
	ctx := context.Background()
	if items, err := service.Items(ctx, profile, token, absentItem); err != nil || len(items) != 0 {
		t.Fatal(items, err)
	}
	if err := service.EnrolHybridKeys(ctx, profile, token, directDevice); err != nil {
		t.Fatal(err)
	}
	h.convert(bytes.Repeat([]byte{9}, 32), root)
	if items, err := service.Items(ctx, profile, token, absentItem); !errors.Is(err, ErrRootless) {
		t.Fatal(items, err)
	}
}

func TestItemAtRevisionOpensNoOtherRevision(t *testing.T) {
	service, h, profile, token, _ := hybridFixture(t, true)
	ctx := context.Background()
	item := archiveBackupFixture().Items[0]
	item.ID, item.Revision = firstItem, 1
	if err := service.Put(ctx, profile, token, item); err != nil {
		t.Fatal(err)
	}
	if items, err := service.ItemAtRevision(ctx, profile, token, firstItem, 1); err != nil || len(items) != 1 || items[0].ID != firstItem {
		t.Fatal(items, err)
	}
	// Opening these values fails, so a read without an error did not try.
	service.http = &itemReads{HTTPClient: h, change: func(item map[string]any) { item["secretEnvelope"] = "AAAA" }}
	if items, err := service.ItemAtRevision(ctx, profile, token, firstItem, 1); err == nil {
		t.Fatal("opened damaged values", items)
	}
	if items, err := service.ItemAtRevision(ctx, profile, token, firstItem, 2); err != nil || len(items) != 0 {
		t.Fatal(items, err)
	}
	if _, err := service.ItemAtRevision(ctx, profile, token, firstItem, 0); err == nil {
		t.Fatal("accepted no revision")
	}
}

func TestReadEachStopsAtTheFirstError(t *testing.T) {
	failure := errors.New("synthetic failure")
	ids := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}
	_, err := readEach(context.Background(), ids, func(ctx context.Context, id string) (*string, error) {
		if id == "1" {
			return nil, failure
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != failure {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := readEach(canceled, ids, func(context.Context, string) (*string, error) { return nil, nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
