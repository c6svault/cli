package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/typedvault"
	"github.com/c6svault/cli/internal/vaultarchive"
)

const archiveVault = "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"

func TestArchiveDuplicateTitlesHaveStableSnapshotComparison(t *testing.T) {
	h := newArchiveHTTP()
	s, p, token := archiveServiceFixture(t, h)
	b := archiveBackupFixture()
	second := b.Items[0]
	second.ID = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	b.Items = append(b.Items, second)
	b.Attachments = nil
	digest := strings.Repeat("cd", 32)
	plan, err := s.PlanRestore(p, b, digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyRestore(context.Background(), p, token, b, digest, plan); err != nil {
		t.Fatal(err)
	}
	result, err := s.Archive(context.Background(), p, token)
	defer result.Clear()
	if err != nil || len(result.Items) != 2 {
		t.Fatal("stable equal-title items changed", err)
	}
}

func TestRestoreLostItemResponseAndDeletedAttachmentRemainSafe(t *testing.T) {
	h := newArchiveHTTP()
	h.failAfterItem = true
	s, p, token := archiveServiceFixture(t, h)
	b := archiveBackupFixture()
	digest := strings.Repeat("cd", 32)
	plan, err := s.PlanRestore(p, b, digest)
	if err != nil {
		t.Fatal(err)
	}
	if progress, err := s.ApplyRestore(context.Background(), p, token, b, digest, plan); err == nil || progress.Items != 0 || h.newItems != 1 {
		t.Fatal("lost item response did not stop safely", progress, err)
	}
	if _, err := s.ApplyRestore(context.Background(), p, token, b, digest, plan); err != nil || h.newItems != 1 || h.newFiles != 1 {
		t.Fatal("item resume duplicated data", err)
	}
	delete(h.files, plan.Attachments[0].ID)
	delete(h.bodies, plan.Attachments[0].ID)
	if _, err := s.ApplyRestore(context.Background(), p, token, b, digest, plan); err == nil || h.newFiles != 1 {
		t.Fatal("deleted file was silently resurrected")
	}
}

type archiveHTTP struct {
	items                                   map[string]encryptedItem
	files                                   map[string]encryptedAttachment
	bodies                                  map[string][]byte
	keys                                    map[string]string
	newItems, newFiles, uploadCalls, writes int
	failAfterReserve                        bool
	failAfterItem                           bool
	listCalls                               int
	writeKeys                               string // JSON of GET write-keys; empty means a server without them
}

func newArchiveHTTP() *archiveHTTP {
	return &archiveHTTP{items: map[string]encryptedItem{}, files: map[string]encryptedAttachment{}, bodies: map[string][]byte{}, keys: map[string]string{}}
}

func (h *archiveHTTP) Do(r *http.Request) (*http.Response, error) {
	respond := func(value any) (*http.Response, error) {
		data, _ := json.Marshal(value)
		return jsonResponse(string(data)), nil
	}
	reject := func() (*http.Response, error) {
		return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(`{"code":"conflict"}`)), Header: http.Header{}}, nil
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 || parts[2] != archiveVault {
		return reject()
	}
	if r.Method == http.MethodGet && len(parts) == 4 && parts[3] == "write-keys" {
		if h.writeKeys == "" {
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{"code":"not_found"}`)), Header: http.Header{}}, nil
		}
		return jsonResponse(h.writeKeys), nil
	}
	if r.Method == http.MethodGet && len(parts) == 4 {
		h.listCalls++
		values := []encryptedItem{}
		for _, i := range h.items {
			values = append(values, i)
		}
		sort.Slice(values, func(i, j int) bool {
			if h.listCalls%2 == 0 {
				return values[i].ID > values[j].ID
			}
			return values[i].ID < values[j].ID
		})
		return respond(encryptedItemPage{Items: values})
	}
	if r.Method == http.MethodGet && len(parts) == 5 {
		item, found := h.items[parts[4]]
		if !found {
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{"code":"not_found"}`)), Header: http.Header{}}, nil
		}
		return respond(item)
	}
	if r.Method == http.MethodGet && len(parts) == 6 {
		values := []encryptedAttachment{}
		for _, a := range h.files {
			if a.ItemID == parts[4] {
				values = append(values, a)
			}
		}
		return respond(encryptedAttachmentPage{Items: values})
	}
	if r.Method == http.MethodGet && len(parts) == 8 {
		a, ok := h.files[parts[6]]
		if !ok || a.State != "ready" || r.URL.Query().Get("revision") != strconv.FormatUint(a.Revision, 10) {
			return reject()
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"X-C6s-Ciphertext-Sha256": []string{a.CiphertextSHA256}}, Body: io.NopCloser(bytes.NewReader(h.bodies[a.ID]))}, nil
	}
	if r.Method != http.MethodPut {
		return reject()
	}
	h.writes++
	body, _ := io.ReadAll(r.Body)
	key := r.Header.Get("Idempotency-Key")
	if key == "" {
		return reject()
	}
	digest := vaultarchive.Digest(append([]byte(r.URL.Path), body...))
	old, repeated := h.keys[key]
	if repeated && old != digest {
		return reject()
	}
	if len(parts) == 5 {
		id := parts[4]
		if repeated {
			return respond(h.items[id])
		}
		if _, ok := h.items[id]; ok {
			return reject()
		}
		var write struct {
			Revision                         uint64
			MetadataEnvelope, SecretEnvelope string
		}
		if json.Unmarshal(body, &write) != nil || write.Revision != 1 {
			return reject()
		}
		h.items[id] = encryptedItem{ID: id, VaultID: archiveVault, Revision: 1, MetadataEnvelope: &write.MetadataEnvelope, SecretEnvelope: &write.SecretEnvelope}
		h.keys[key] = digest
		h.newItems++
		if h.failAfterItem {
			h.failAfterItem = false
			return nil, io.ErrUnexpectedEOF
		}
		return respond(h.items[id])
	}
	if len(parts) == 7 {
		id := parts[6]
		var write struct {
			Revision         uint64
			MetadataEnvelope string
			CiphertextLength int64
			CiphertextSha256 string
		}
		if json.Unmarshal(body, &write) != nil {
			return reject()
		}
		if repeated {
			a, ok := h.files[id]
			if !ok || a.Revision != write.Revision {
				return reject()
			}
			return respond(a)
		}
		current, exists := h.files[id]
		if i, ok := h.items[parts[4]]; !ok || i.Deleted {
			return reject()
		}
		if (!exists && write.Revision != 1) || (exists && (write.Revision != current.Revision+1 || current.State == "deleted")) {
			return reject()
		}
		h.files[id] = encryptedAttachment{ID: id, ItemID: parts[4], VaultID: archiveVault, Revision: write.Revision, MetadataEnvelope: write.MetadataEnvelope, CiphertextLength: write.CiphertextLength, CiphertextSHA256: write.CiphertextSha256, State: "awaiting_upload"}
		delete(h.bodies, id)
		h.keys[key] = digest
		if !exists {
			h.newFiles++
		}
		if h.failAfterReserve {
			h.failAfterReserve = false
			return nil, io.ErrUnexpectedEOF
		}
		return respond(h.files[id])
	}
	if len(parts) == 8 {
		id := parts[6]
		a, ok := h.files[id]
		if repeated {
			if !ok || r.Header.Get("X-C6S-Attachment-Revision") != strconv.FormatUint(a.Revision, 10) {
				return reject()
			}
			return respond(a)
		}
		if !ok || a.State != "awaiting_upload" || r.Header.Get("X-C6S-Attachment-Revision") != strconv.FormatUint(a.Revision, 10) || int64(len(body)) != a.CiphertextLength || vaultarchive.Digest(body) != a.CiphertextSHA256 {
			return reject()
		}
		a.State = "ready"
		h.files[id] = a
		h.bodies[id] = append([]byte(nil), body...)
		h.keys[key] = digest
		h.uploadCalls++
		return respond(a)
	}
	return reject()
}

func archiveServiceFixture(t *testing.T, h HTTPClient) (*VaultService, account.Profile, string) {
	t.Helper()
	now := time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC)
	p := account.Profile{ID: "archive-owner", Server: "https://c6s.example", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	state := &memoryState{values: map[string][]byte{vaultStateAccount(p.ID): []byte(`{"version":1,"profileId":"archive-owner","initializationKey":"test-only","vaultId":"` + archiveVault + `","deviceId":"dev_01ARZ3NDEKTSV4RRFFQ69G5FAV","updatedAt":"2026-09-11T00:00:00Z"}`)}}
	root := &memoryState{values: map[string][]byte{rootAccount(p.ID): bytes.Repeat([]byte{8}, 32)}}
	return NewVaultServiceForTest(h, state, root, rand.Reader, func() time.Time { return now }), p, strings.Repeat("T", 43)
}

func archiveBackupFixture() vaultarchive.Backup {
	item := typedvault.Item{ID: "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV", Title: "Synthetic archive", Kind: "api_credential", Revision: 7, Sections: []typedvault.Section{{ID: "sec_main", Title: "Keys", Fields: []typedvault.Field{{ID: "fld_key", Label: "Private key", Kind: "private_key", Sensitivity: "secret", AgentPolicy: "approved_injection", Role: "private_key", Value: "synthetic one\r\nsynthetic two\n"}}}}}
	data := []byte{0, 2, 255, 10, 13}
	return vaultarchive.Backup{SchemaVersion: 1, Kind: "personal_backup", ArchiveID: strings.Repeat("ab", 16), CreatedAt: "2026-09-11T00:00:00Z", Items: []typedvault.Item{item}, Attachments: []vaultarchive.Attachment{{ID: "att_01ARZ3NDEKTSV4RRFFQ69G5FAV", ItemID: item.ID, Revision: 4, Filename: "synthetic.bin", MediaType: "application/octet-stream", AgentPolicy: "never_agent", Data: data, SHA256: vaultarchive.Digest(data)}}}
}

func TestRestoreLostReserveResponseResumesExactCiphertextAndKeys(t *testing.T) {
	h := newArchiveHTTP()
	h.failAfterReserve = true
	s, p, token := archiveServiceFixture(t, h)
	backup := archiveBackupFixture()
	digest := strings.Repeat("cd", 32)
	plan, err := s.PlanRestore(p, backup, digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckRestore(context.Background(), p, token, backup, digest, plan); err != nil {
		t.Fatal(err)
	}
	if h.writes != 0 {
		t.Fatal("preview wrote data")
	}
	progress, err := s.ApplyRestore(context.Background(), p, token, backup, digest, plan)
	if err == nil || progress.Items != 1 || progress.Attachments != 0 {
		t.Fatal("lost response not bounded", progress, err)
	}
	progress, err = s.ApplyRestore(context.Background(), p, token, backup, digest, plan)
	if err != nil || progress.Items != 1 || progress.Attachments != 1 || h.newItems != 1 || h.newFiles != 1 || h.uploadCalls != 1 {
		t.Fatal("resume failed", progress, err)
	}
	if _, err = s.ApplyRestore(context.Background(), p, token, backup, digest, plan); err != nil || h.newItems != 1 || h.uploadCalls != 1 {
		t.Fatal("idempotent repeat failed", err)
	}
	readback, err := s.CheckRestore(context.Background(), p, token, backup, digest, plan)
	if err != nil || readback.ExistingItems != 1 || readback.ExistingAttachments != 1 {
		t.Fatal("readback failed", err)
	}
	archived, err := s.Archive(context.Background(), p, token)
	if err != nil {
		t.Fatal("full export failed", err)
	}
	defer archived.Clear()
	if len(archived.Items) != 1 || archived.Items[0].Fields()[0].Value != backup.Items[0].Fields()[0].Value || !bytes.Equal(archived.Attachments[0].Data, backup.Attachments[0].Data) || archived.Attachments[0].AgentPolicy != "never_agent" {
		t.Fatal("lossy export")
	}
}

func TestRestoreRejectsTamperedJournalWrongDestinationAndSourceBeforeWrites(t *testing.T) {
	for _, name := range []string{"destination", "digest", "ciphertext", "key", "source", "missing file"} {
		t.Run(name, func(t *testing.T) {
			h := newArchiveHTTP()
			s, p, token := archiveServiceFixture(t, h)
			b := archiveBackupFixture()
			digest := strings.Repeat("cd", 32)
			plan, err := s.PlanRestore(p, b, digest)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "destination":
				plan.VaultID = "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAW"
			case "digest":
				plan.ArchiveDigest = strings.Repeat("ef", 32)
			case "ciphertext":
				plan.Attachments[0].Ciphertext[0] ^= 1
			case "key":
				plan.Items[0].Key = "short"
			case "source":
				b.Items[0].Sections[0].Fields[0].Value = "changed"
			case "missing file":
				plan.Attachments = nil
			}
			if _, err := s.ApplyRestore(context.Background(), p, token, b, digest, plan); !errors.Is(err, ErrRestoreJournal) {
				t.Fatal("mismatch accepted", err)
			}
			if h.writes != 0 {
				t.Fatal("wrote before validation")
			}
		})
	}
}

func TestRestorePreservesTombstonesAndChangedBranches(t *testing.T) {
	for _, deleted := range []bool{true, false} {
		t.Run(strconvBool(deleted), func(t *testing.T) {
			h := newArchiveHTTP()
			s, p, token := archiveServiceFixture(t, h)
			b := archiveBackupFixture()
			digest := strings.Repeat("cd", 32)
			plan, _ := s.PlanRestore(p, b, digest)
			if deleted {
				h.items[plan.Items[0].ID] = encryptedItem{ID: plan.Items[0].ID, VaultID: archiveVault, Revision: 2, Deleted: true}
			} else {
				if _, err := s.ApplyRestore(context.Background(), p, token, b, digest, plan); err != nil {
					t.Fatal(err)
				}
				changed := restoredItem(b.ArchiveID, b.Items[0])
				changed.Title = "Changed after restore"
				changed.Revision = 2
				root, _ := s.rootKeys.Get(rootAccount(p.ID))
				m, v, _ := typedvault.Seal(root, p.OrganizationID, archiveVault, changed, rand.Reader)
				ms, vs := base64.RawURLEncoding.EncodeToString(m), base64.RawURLEncoding.EncodeToString(v)
				h.items[changed.ID] = encryptedItem{ID: changed.ID, VaultID: archiveVault, Revision: 2, MetadataEnvelope: &ms, SecretEnvelope: &vs}
			}
			before := h.writes
			if _, err := s.ApplyRestore(context.Background(), p, token, b, digest, plan); !errors.Is(err, ErrRestoreConflict) {
				t.Fatal("conflict accepted", err)
			}
			if h.writes != before {
				t.Fatal("conflict mutated")
			}
		})
	}
}

func strconvBool(v bool) string {
	if v {
		return "deleted"
	}
	return "active"
}

func TestExportFailsOnUnfinishedAttachment(t *testing.T) {
	h := newArchiveHTTP()
	h.failAfterReserve = true
	s, p, token := archiveServiceFixture(t, h)
	b := archiveBackupFixture()
	digest := strings.Repeat("cd", 32)
	plan, _ := s.PlanRestore(p, b, digest)
	_, _ = s.ApplyRestore(context.Background(), p, token, b, digest, plan)
	if _, err := s.Archive(context.Background(), p, token); !errors.Is(err, ErrArchiveChanged) {
		t.Fatal("partial archive accepted", err)
	}
}

func TestSnapshotReadsAllPagesAndRejectsCyclesOrDuplicateIDs(t *testing.T) {
	for _, mode := range []string{"pages", "cycle", "duplicate", "empty"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			h := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				id := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
				if calls > 1 && mode != "duplicate" {
					id = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAW"
				}
				page := encryptedItemPage{Items: []encryptedItem{{ID: id, VaultID: archiveVault, Revision: 2, Deleted: true}}}
				if calls == 1 || mode == "cycle" {
					cursor := "next"
					page.NextCursor = &cursor
				}
				if mode == "empty" {
					page.Items = nil
				}
				if calls == 2 && r.URL.Query().Get("cursor") != "next" {
					t.Fatal("cursor missing")
				}
				data, _ := json.Marshal(page)
				return jsonResponse(string(data)), nil
			})
			s, p, token := archiveServiceFixture(t, h)
			snapshot, err := s.Snapshot(context.Background(), p, token)
			if mode == "pages" {
				if err != nil || len(snapshot.Tombstones) != 2 || calls != 2 {
					t.Fatal("page failure", err)
				}
			} else if err == nil {
				t.Fatal("invalid paging accepted")
			}
		})
	}
}
