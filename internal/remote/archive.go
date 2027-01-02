package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/endpointpolicy"
	"github.com/c6svault/cli/internal/typedvault"
	"github.com/c6svault/cli/internal/vaultarchive"
)

var ErrArchiveChanged = errors.New("vault changed or contains unfinished attachments; no complete archive was created")
var ErrRestoreConflict = errors.New("restore target changed, was deleted, or belongs to another journal")
var ErrRestoreJournal = errors.New("restore journal does not match the archive and destination")

type RestoreItem struct {
	ID       string `json:"id"`
	Metadata []byte `json:"metadata"`
	Secret   []byte `json:"secret"`
	Key      string `json:"key"`
}

type RestoreAttachment struct {
	ID         string `json:"id"`
	ItemID     string `json:"itemId"`
	Metadata   []byte `json:"metadata"`
	Ciphertext []byte `json:"ciphertext"`
	SHA256     string `json:"sha256"`
	ReserveKey string `json:"reserveKey"`
	UploadKey  string `json:"uploadKey"`
}

type RestorePlan struct {
	SchemaVersion  int                 `json:"schemaVersion"`
	Kind           string              `json:"kind"`
	ArchiveDigest  string              `json:"archiveDigest"`
	Server         string              `json:"server"`
	ProfileID      string              `json:"profileId"`
	OrganizationID string              `json:"organizationId"`
	VaultID        string              `json:"vaultId"`
	Items          []RestoreItem       `json:"items"`
	Attachments    []RestoreAttachment `json:"attachments"`
}

type RestoreProgress struct {
	Items               int `json:"items"`
	Attachments         int `json:"attachments"`
	ExistingItems       int `json:"existingItems"`
	ExistingAttachments int `json:"existingAttachments"`
}

// Archive never changes owner or agent policy, and returns data only for sealing.
func (s *VaultService) Archive(ctx context.Context, profile account.Profile, token string) (result vaultarchive.Backup, err error) {
	first, err := s.Snapshot(ctx, profile, token)
	if err != nil {
		return result, err
	}
	sort.Slice(first.Items, func(i, j int) bool { return first.Items[i].ID < first.Items[j].ID })
	defer func() {
		if err != nil {
			result.Clear()
		}
	}()
	result = vaultarchive.Backup{SchemaVersion: 1, Kind: "personal_backup", CreatedAt: s.now().UTC().Format(time.RFC3339), Items: first.Items, Attachments: []vaultarchive.Attachment{}}
	id := make([]byte, 16)
	if _, err = io.ReadFull(s.random, id); err != nil {
		return result, err
	}
	result.ArchiveID = hex.EncodeToString(id)
	connection, err := s.Status(profile.ID)
	if err != nil {
		return result, err
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return result, err
	}
	seenFiles := map[string]bool{}
	heads := map[string][]AttachmentMetadata{}
	totalBytes := 0
	for _, item := range first.Items {
		values, e := s.Attachments(ctx, profile, token, item.ID)
		if e != nil {
			return result, e
		}
		sortAttachmentHeads(values)
		heads[item.ID] = values
		for _, a := range values {
			if a.State != "ready" || seenFiles[a.ID] {
				return result, ErrArchiveChanged
			}
			if a.PlaintextLength == nil {
				return result, ErrRootless
			}
			seenFiles[a.ID] = true
			if len(seenFiles) > vaultarchive.MaximumRecords || totalBytes+*a.PlaintextLength > vaultarchive.MaximumPlaintext/2 {
				return result, vaultarchive.ErrInvalid
			}
			prepared, e := s.prepareAttachment(ctx, profile, token, item.ID, a.ID, a.Revision)
			if e != nil {
				return result, e
			}
			metadata, plain, e := attachmentcrypto.Open(root, prepared.MetadataEnvelope, prepared.Ciphertext, prepared.CiphertextSHA256, prepared.Context)
			if e != nil {
				return result, e
			}
			if prepared.Context.VaultID != connection.VaultID || prepared.CiphertextSHA256 != a.CiphertextSHA256 ||
				base64.RawURLEncoding.EncodeToString(prepared.MetadataEnvelope) != a.MetadataEnvelope {
				clear(plain)
				return result, ErrArchiveChanged
			}
			totalBytes += len(plain)
			result.Attachments = append(result.Attachments, vaultarchive.Attachment{ID: a.ID, ItemID: item.ID, Revision: a.Revision,
				Filename: metadata.Filename, MediaType: metadata.MediaType, AgentPolicy: metadata.AgentPolicy, SHA256: metadata.PlaintextSHA256, Data: plain})
		}
	}
	last, err := s.Snapshot(ctx, profile, token)
	if err != nil {
		return result, err
	}
	sort.Slice(last.Items, func(i, j int) bool { return last.Items[i].ID < last.Items[j].ID })
	if !reflect.DeepEqual(first, last) {
		return result, ErrArchiveChanged
	}
	for id, previous := range heads {
		current, e := s.Attachments(ctx, profile, token, id)
		if e != nil {
			return result, e
		}
		sortAttachmentHeads(current)
		if !reflect.DeepEqual(previous, current) {
			return result, ErrArchiveChanged
		}
	}
	err = result.Validate()
	return result, err
}

func restoredItem(archiveID string, source typedvault.Item) typedvault.Item {
	item := source
	item.ID = vaultarchive.RestoredID(archiveID, source.ID, "itm_")
	item.Revision = 1
	return item
}

func (s *VaultService) PlanRestore(profile account.Profile, backup vaultarchive.Backup, digest string) (RestorePlan, error) {
	if backup.Validate() != nil || len(digest) != 64 {
		return RestorePlan{}, vaultarchive.ErrInvalid
	}
	connection, err := s.Status(profile.ID)
	if err != nil || !connection.Connected {
		return RestorePlan{}, ErrNotRegistered
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return RestorePlan{}, err
	}
	plan := RestorePlan{SchemaVersion: 1, Kind: "personal_restore", ArchiveDigest: digest, Server: profile.Server,
		ProfileID: profile.ID, OrganizationID: profile.OrganizationID, VaultID: connection.VaultID,
		Items: []RestoreItem{}, Attachments: []RestoreAttachment{}}
	for _, source := range backup.Items {
		item := restoredItem(backup.ArchiveID, source)
		metadata, secret, err := typedvault.Seal(root, profile.OrganizationID, connection.VaultID, item, s.random)
		if err != nil || len(metadata) > 65536 || len(secret) > 65536 {
			return RestorePlan{}, vaultarchive.ErrInvalid
		}
		key, err := randomToken(s.random)
		if err != nil {
			return RestorePlan{}, err
		}
		plan.Items = append(plan.Items, RestoreItem{ID: item.ID, Metadata: metadata, Secret: secret, Key: key})
	}
	for _, a := range backup.Attachments {
		id, itemID := vaultarchive.RestoredID(backup.ArchiveID, a.ID, "att_"), vaultarchive.RestoredID(backup.ArchiveID, a.ItemID, "itm_")
		metadata, ciphertext, sha, err := attachmentcrypto.Seal(root, a.Data, a.Filename, a.MediaType, a.AgentPolicy,
			attachmentcrypto.Context{OrganizationID: profile.OrganizationID, VaultID: connection.VaultID, ItemID: itemID, AttachmentID: id, Revision: 1}, s.random)
		if err != nil {
			return RestorePlan{}, err
		}
		reserve, e1 := randomToken(s.random)
		upload, e2 := randomToken(s.random)
		if errors.Join(e1, e2) != nil {
			return RestorePlan{}, ErrRestoreJournal
		}
		plan.Attachments = append(plan.Attachments, RestoreAttachment{ID: id, ItemID: itemID, Metadata: metadata, Ciphertext: ciphertext, SHA256: sha, ReserveKey: reserve, UploadKey: upload})
	}
	return plan, nil
}

// ValidateRestore authenticates every prepared ciphertext against its source before
// any HTTP write. Possession of a journal cannot change destination or contents.
func (s *VaultService) ValidateRestore(profile account.Profile, backup vaultarchive.Backup, digest string, plan RestorePlan) error {
	connection, err := s.Status(profile.ID)
	if err != nil || !connection.Connected {
		return ErrNotRegistered
	}
	if backup.Validate() != nil || plan.SchemaVersion != 1 || plan.Kind != "personal_restore" || plan.ArchiveDigest != digest ||
		!endpointpolicy.SameService(plan.Server, profile.Server) || plan.ProfileID != profile.ID || plan.OrganizationID != profile.OrganizationID || plan.VaultID != connection.VaultID ||
		len(plan.Items) != len(backup.Items) || len(plan.Attachments) != len(backup.Attachments) {
		return ErrRestoreJournal
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return err
	}
	keys := map[string]bool{}
	validKey := func(key string) bool {
		decoded, err := base64.RawURLEncoding.DecodeString(key)
		if err != nil || len(decoded) != 32 || keys[key] {
			return false
		}
		keys[key] = true
		return true
	}
	for i, prepared := range plan.Items {
		want := restoredItem(backup.ArchiveID, backup.Items[i])
		if prepared.ID != want.ID || len(prepared.Metadata) > 65536 || len(prepared.Secret) > 65536 || !validKey(prepared.Key) {
			return ErrRestoreJournal
		}
		got, err := typedvault.Open(root, profile.OrganizationID, connection.VaultID, prepared.ID, 1, prepared.Metadata, prepared.Secret)
		if err != nil || !sameItem(got, want) {
			return ErrRestoreJournal
		}
	}
	for i, prepared := range plan.Attachments {
		source := backup.Attachments[i]
		if prepared.ID != vaultarchive.RestoredID(backup.ArchiveID, source.ID, "att_") || prepared.ItemID != vaultarchive.RestoredID(backup.ArchiveID, source.ItemID, "itm_") ||
			!validKey(prepared.ReserveKey) || !validKey(prepared.UploadKey) {
			return ErrRestoreJournal
		}
		metadata, plaintext, err := attachmentcrypto.Open(root, prepared.Metadata, prepared.Ciphertext, prepared.SHA256,
			attachmentcrypto.Context{OrganizationID: profile.OrganizationID, VaultID: connection.VaultID, ItemID: prepared.ItemID, AttachmentID: prepared.ID, Revision: 1})
		matches := err == nil && metadata.Filename == source.Filename && metadata.MediaType == source.MediaType && metadata.AgentPolicy == source.AgentPolicy && bytes.Equal(plaintext, source.Data)
		clear(plaintext)
		if !matches {
			return ErrRestoreJournal
		}
	}
	return nil
}

func sameItem(a, b typedvault.Item) bool {
	if a.ID != b.ID || a.Title != b.Title || a.Kind != b.Kind || a.Revision != b.Revision || a.Favorite != b.Favorite || !reflect.DeepEqual(a.SortIndex, b.SortIndex) || len(a.Sections) != len(b.Sections) {
		return false
	}
	for i, section := range a.Sections {
		other := b.Sections[i]
		if section.ID != other.ID || section.Title != other.Title || len(section.Fields) != len(other.Fields) {
			return false
		}
		for j, field := range section.Fields {
			if field != other.Fields[j] {
				return false
			}
		}
	}
	return true
}

// CheckRestore is read-only and checks the entire target set before application.
func (s *VaultService) CheckRestore(ctx context.Context, profile account.Profile, token string, backup vaultarchive.Backup, digest string, plan RestorePlan) (RestoreProgress, error) {
	progress := RestoreProgress{}
	if err := s.ValidateRestore(profile, backup, digest, plan); err != nil {
		return progress, err
	}
	snapshot, err := s.Snapshot(ctx, profile, token)
	if err != nil {
		return progress, err
	}
	items := map[string]typedvault.Item{}
	deleted := map[string]bool{}
	for _, i := range snapshot.Items {
		items[i.ID] = i
	}
	for _, i := range snapshot.Tombstones {
		deleted[i.ID] = true
	}
	heads := map[string]AttachmentMetadata{}
	for _, source := range backup.Items {
		want := restoredItem(backup.ArchiveID, source)
		if deleted[want.ID] {
			return progress, ErrRestoreConflict
		}
		if current, ok := items[want.ID]; ok {
			if !sameItem(current, want) {
				return progress, ErrRestoreConflict
			}
			progress.ExistingItems++
			attachments, err := s.Attachments(ctx, profile, token, want.ID)
			if err != nil {
				return progress, err
			}
			for _, a := range attachments {
				if _, duplicate := heads[a.ID]; duplicate {
					return progress, ErrRestoreConflict
				}
				heads[a.ID] = a
			}
		}
	}
	plannedFiles := map[string]bool{}
	for _, a := range plan.Attachments {
		plannedFiles[a.ID] = true
		if current, ok := heads[a.ID]; ok {
			if current.ItemID != a.ItemID || current.Revision != 1 || current.MetadataEnvelope != base64.RawURLEncoding.EncodeToString(a.Metadata) || current.CiphertextSHA256 != a.SHA256 ||
				(current.State != "ready" && current.State != "awaiting_upload") {
				return progress, ErrRestoreConflict
			}
			if current.State == "ready" {
				progress.ExistingAttachments++
			}
		}
	}
	for id := range heads {
		if !plannedFiles[id] {
			return progress, ErrRestoreConflict
		}
	}
	return progress, nil
}

func (s *VaultService) ApplyRestore(ctx context.Context, profile account.Profile, token string, backup vaultarchive.Backup, digest string, plan RestorePlan) (RestoreProgress, error) {
	progress, err := s.CheckRestore(ctx, profile, token, backup, digest, plan)
	if err != nil {
		return progress, err
	}
	// The fixed journal keys make lost-response retries safe. The server still
	// checks revision and active-parent preconditions on each individual request.
	for _, item := range plan.Items {
		body := map[string]any{"revision": 1, "metadataEnvelope": base64.RawURLEncoding.EncodeToString(item.Metadata), "secretEnvelope": base64.RawURLEncoding.EncodeToString(item.Secret)}
		var stored encryptedItem
		if err := s.restoreJSON(ctx, profile, token, 1, "/v1/vaults/"+plan.VaultID+"/items/"+item.ID, item.Key, body, &stored); err != nil {
			return progress, err
		}
		if stored.ID != item.ID || stored.VaultID != plan.VaultID || stored.Revision != 1 || stored.Deleted || stored.MetadataEnvelope == nil || stored.SecretEnvelope == nil ||
			*stored.MetadataEnvelope != body["metadataEnvelope"] || *stored.SecretEnvelope != body["secretEnvelope"] {
			return progress, ErrRestoreConflict
		}
		progress.Items++
	}
	for _, a := range plan.Attachments {
		if err := s.applyPreparedAttachment(ctx, profile, token, 1, plan.VaultID, a); err != nil {
			return progress, err
		}
		progress.Attachments++
	}
	return progress, nil
}

// All callers authenticate the complete prepared file before reaching this
// shared two-phase writer. Never regenerate IDs or idempotency keys on retry.
func (s *VaultService) applyPreparedAttachment(ctx context.Context, profile account.Profile, token string, generation int, vaultID string, a RestoreAttachment) error {
	return s.applyPreparedAttachmentRevision(ctx, profile, token, generation, vaultID, a, 1)
}

func (s *VaultService) applyPreparedAttachmentRevision(ctx context.Context, profile account.Profile, token string, generation int, vaultID string, a RestoreAttachment, revision uint64) error {
	path := "/v1/vaults/" + vaultID + "/items/" + a.ItemID + "/attachments/" + a.ID
	body := map[string]any{"revision": revision, "metadataEnvelope": base64.RawURLEncoding.EncodeToString(a.Metadata), "ciphertextLength": len(a.Ciphertext), "ciphertextSha256": a.SHA256}
	var stored encryptedAttachment
	if err := s.restoreJSON(ctx, profile, token, generation, path, a.ReserveKey, body, &stored); err != nil {
		return err
	}
	if !matchesPreparedFileRevision(stored, a, vaultID, revision) {
		return ErrRestoreConflict
	}
	if stored.State == "ready" {
		return nil
	}
	if stored.State != "awaiting_upload" {
		return ErrRestoreConflict
	}
	url, err := endpoint(profile.Server, path+"/content")
	if err != nil {
		return err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(a.Ciphertext))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", a.UploadKey)
	request.Header.Set("X-C6S-Attachment-Revision", strconv.FormatUint(revision, 10))
	nameKeys(request, generation)
	if err := s.sendJSON(request, &stored); err != nil {
		return err
	}
	if !matchesPreparedFileRevision(stored, a, vaultID, revision) || stored.State != "ready" {
		return ErrRestoreConflict
	}
	return nil
}

func matchesPreparedFile(stored encryptedAttachment, a RestoreAttachment, vaultID string) bool {
	return matchesPreparedFileRevision(stored, a, vaultID, 1)
}

func matchesPreparedFileRevision(stored encryptedAttachment, a RestoreAttachment, vaultID string, revision uint64) bool {
	return stored.ID == a.ID && stored.ItemID == a.ItemID && stored.VaultID == vaultID && stored.Revision == revision &&
		stored.MetadataEnvelope == base64.RawURLEncoding.EncodeToString(a.Metadata) && stored.CiphertextLength == int64(len(a.Ciphertext)) && stored.CiphertextSHA256 == a.SHA256
}

func (s *VaultService) restoreJSON(ctx context.Context, profile account.Profile, token string, generation int, path, key string, body, result any) error {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return err
	}
	data, err := json.Marshal(body)
	if err != nil {
		return ErrRestoreJournal
	}
	url, err := endpoint(profile.Server, path)
	if err != nil {
		return err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(data))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", key)
	nameKeys(request, generation)
	return s.sendJSON(request, result)
}

// Stable order is used only for metadata comparisons, never to normalize values.
func sortAttachmentHeads(values []AttachmentMetadata) {
	sort.Slice(values, func(i, j int) bool { return values[i].ID < values[j].ID })
}
