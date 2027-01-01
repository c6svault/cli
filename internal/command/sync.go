package command

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

var (
	remoteItemIDPattern  = regexp.MustCompile(`^itm_[0-9A-HJKMNP-TV-Z]{26}$`)
	localItemIDPattern   = regexp.MustCompile(`^itm_[0-9a-f]{24}$`)
	remoteItemIDEncoding = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)
)

type localVaultExporter interface {
	Export() ([]localvault.Item, error)
}

type hostedBindingRecorder interface {
	RecordHostedBinding(id string, expectedRevision uint64, hostedID string, hostedRevision uint64, contentDigest string) error
}

type localVaultBootstrap interface {
	localVaultExporter
	ExportItem(string) (localvault.Item, error)
	hostedBindingRecorder
	ResolveKeepRemote(id string, expectedRevision uint64) (localvault.ItemSummary, error)
}

type remoteVaultUploader interface {
	Snapshot(context.Context, account.Profile, string) (remote.VaultSnapshot, error)
	Put(context.Context, account.Profile, string, typedvault.Item) error
}

type tombstoneConflict struct {
	LocalItemID       string
	RemoteItemID      string
	TombstoneRevision uint64
}

type activeItemConflict struct {
	LocalItemID    string
	RemoteItemID   string
	RemoteRevision uint64
	Replacement    bool
}

func (conflict *activeItemConflict) Error() string { return "active hosted item differs" }

type activeItemConflictOutput struct {
	LocalCreated       bool              `json:"localCreated,omitempty"`
	Code               string            `json:"code"`
	Message            string            `json:"message"`
	LocalItemID        string            `json:"localItemId"`
	HostedItemID       string            `json:"hostedItemId"`
	HostedRevision     uint64            `json:"hostedRevision"`
	ConflictKind       string            `json:"conflictKind"`
	WritesApplied      int               `json:"writesApplied"`
	ReconcileAllowed   bool              `json:"reconcileAllowed"`
	NextCommands       []string          `json:"nextCommands"`
	ResolutionCommands map[string]string `json:"resolutionCommands"`
}

const vaultUploadUsage = "usage: c6s vault upload [--item <local-item-id>] --yes [--json]"

func parseVaultUpload(args []string) (itemID string, machineReadable bool, valid bool) {
	if len(args) == 0 || args[0] != "upload" {
		return "", false, false
	}
	confirmed := false
	for index := 1; index < len(args); index++ {
		argument := args[index]
		switch argument {
		case "--yes":
			if confirmed {
				return "", false, false
			}
			confirmed = true
		case "--json":
			if machineReadable {
				return "", false, false
			}
			machineReadable = true
		case "--item":
			if itemID != "" || index+1 >= len(args) {
				return "", false, false
			}
			index++
			itemID = args[index]
			if !localItemIDPattern.MatchString(itemID) && !remoteItemIDPattern.MatchString(itemID) {
				return "", false, false
			}
		default:
			return "", false, false
		}
	}
	return itemID, machineReadable, confirmed
}

func runVaultUpload(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, local localVaultBootstrap, remoteVault remoteVaultUploader) int {
	itemID, machineReadable, valid := parseVaultUpload(args)
	if !valid {
		fmt.Fprintln(stderr, vaultUploadUsage)
		return 2
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	var localItems []localvault.Item
	if itemID == "" {
		localItems, err = local.Export()
	} else {
		var item localvault.Item
		item, err = local.ExportItem(itemID)
		localItems = []localvault.Item{item}
	}
	defer clearLocalItemValues(localItems)
	if err != nil {
		fmt.Fprintln(stderr, "local vault export failed or selected item was not found; no items were uploaded and no secret values were printed")
		return 1
	}
	if itemID != "" && (len(localItems) != 1 || localItems[0].ID != itemID || localItems[0].SyncDisposition == localvault.SyncLocalOnlyConflictCopy) {
		fmt.Fprintln(stderr, "selected local item is unavailable for initial upload; no items were uploaded")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	snapshot, err := remoteVault.Snapshot(ctx, profile, string(token))
	if err != nil {
		writeRemoteItemReadError(stderr, machineReadable, err)
		return 1
	}
	defer clearTypedItemValues(snapshot.Items)
	queued, unchanged, tombstones, err := planUploadSnapshot(localItems, snapshot)
	if err != nil {
		var conflict *activeItemConflict
		if errors.As(err, &conflict) {
			writeActiveItemConflict(stderr, machineReadable, profile.ID, conflict, false)
		} else {
			fmt.Fprintln(stderr, "remote vault conflict; no items were uploaded")
		}
		return 1
	}
	if len(tombstones) > 0 {
		conflict := tombstones[0]
		fmt.Fprintf(stderr, "remote tombstone conflict for local item %s at hosted revision %d; no items were uploaded\n", conflict.LocalItemID, conflict.TombstoneRevision)
		fmt.Fprintf(stderr, "recover it as a new hosted item with `%s`\n", profileCommand(profile.ID, "vault", "reconcile", conflict.LocalItemID, "--tombstone-revision", strconv.FormatUint(conflict.TombstoneRevision, 10), "--keep-local-as-new", "--yes"))
		return 1
	}
	if err := recordUnchangedHostedBindings(local, localItems, snapshot); err != nil {
		fmt.Fprintln(stderr, "local hosted-binding receipt could not be recorded; no items were uploaded")
		return 1
	}
	defer clearTypedItemValues(queued)
	uploaded := 0
	for index := range queued {
		if err := remoteVault.Put(ctx, profile, string(token), queued[index]); err != nil {
			fmt.Fprintf(stderr, "encrypted upload stopped after %d items: %s\n", uploaded, remoteDeviceError(err))
			return 1
		}
		localItem := findLocalItemByRemoteID(localItems, queued[index].ID)
		if localItem == nil {
			fmt.Fprintln(stderr, "local hosted-binding receipt could not be resolved after upload")
			return 1
		}
		if err := recordUploadBinding(local, *localItem, queued[index]); err != nil {
			fmt.Fprintln(stderr, "encrypted item was uploaded, but its local hosted-binding receipt could not be recorded; retry is safe")
			return 1
		}
		uploaded++
	}
	result := map[string]any{"localItems": len(localItems), "uploaded": uploaded, "unchanged": unchanged}
	if itemID != "" {
		result["localItemId"] = itemID
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, result)
	}
	if itemID != "" {
		fmt.Fprintf(stdout, "Encrypted item upload complete for %s: %d uploaded, %d unchanged\n", itemID, uploaded, unchanged)
	} else {
		fmt.Fprintf(stdout, "Encrypted vault upload complete: %d uploaded, %d unchanged\n", uploaded, unchanged)
	}
	fmt.Fprintln(stdout, "Secret values were encrypted locally and were not printed.")
	return 0
}

type activeResolutionOutput struct {
	Strategy                 string `json:"strategy"`
	FormerLocalItemID        string `json:"formerLocalItemId"`
	PreservedLocalItemID     string `json:"preservedLocalItemId"`
	HostedItemID             string `json:"hostedItemId"`
	HostedRevision           uint64 `json:"hostedRevision"`
	HostedWritesApplied      int    `json:"hostedWritesApplied"`
	LocalWritesApplied       int    `json:"localWritesApplied"`
	PreservedSyncDisposition string `json:"preservedSyncDisposition"`
}

func runVaultResolve(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, local localVaultBootstrap, remoteVault remoteVaultUploader) int {
	machineReadable, filtered := takeFlag(args, "--json")
	confirmed, filtered := takeFlag(filtered, "--yes")
	keepRemote, filtered := takeFlag(filtered, "--keep-remote")
	preserveLocal, filtered := takeFlag(filtered, "--preserve-local-as-copy")
	if len(filtered) < 2 || filtered[0] != "resolve" {
		fmt.Fprintln(stderr, "usage: c6s vault resolve <local-item-id> --hosted-item-id <id> --hosted-revision <revision> --keep-remote --preserve-local-as-copy --yes [--json]")
		return 2
	}
	localItemID := filtered[1]
	hostedItemID, rest, hasHostedID := takeOption(filtered[2:], "--hosted-item-id")
	revisionValue, rest, hasRevision := takeOption(rest, "--hosted-revision")
	hostedRevision, revisionError := strconv.ParseUint(revisionValue, 10, 64)
	if !confirmed || !keepRemote || !preserveLocal || !hasHostedID || !hasRevision || revisionError != nil || hostedRevision == 0 || len(rest) != 0 || !remoteItemIDPattern.MatchString(hostedItemID) {
		fmt.Fprintln(stderr, "usage: c6s vault resolve <local-item-id> --hosted-item-id <id> --hosted-revision <revision> --keep-remote --preserve-local-as-copy --yes [--json]")
		return 2
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	localItems, err := local.Export()
	if err != nil {
		fmt.Fprintln(stderr, "local vault export failed; no secret values were printed")
		return 1
	}
	defer clearLocalItemValues(localItems)
	var selected *localvault.Item
	for index := range localItems {
		if localItems[index].ID == localItemID {
			selected = &localItems[index]
			break
		}
	}
	if selected == nil {
		fmt.Fprintln(stderr, "local vault item was not found; nothing was changed")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	snapshot, err := remoteVault.Snapshot(ctx, profile, string(token))
	if err != nil {
		writeRemoteItemReadError(stderr, machineReadable, err)
		return 1
	}
	_, _, _, planError := planUploadSnapshot([]localvault.Item{*selected}, snapshot)
	var conflict *activeItemConflict
	if !errors.As(planError, &conflict) {
		fmt.Fprintln(stderr, "the selected branches no longer form an active hosted-item conflict; nothing was changed")
		return 1
	}
	if conflict.RemoteItemID != hostedItemID || conflict.RemoteRevision != hostedRevision {
		fmt.Fprintf(stderr, "hosted conflict changed: expected %s revision %d, found %s revision %d; nothing was changed\n", hostedItemID, hostedRevision, conflict.RemoteItemID, conflict.RemoteRevision)
		return 1
	}
	preserved, err := local.ResolveKeepRemote(selected.ID, selected.Revision)
	if err != nil {
		fmt.Fprintln(stderr, "local conflict resolution failed; both branches remain unchanged")
		return 1
	}
	result := activeResolutionOutput{
		Strategy: "keep_remote", FormerLocalItemID: selected.ID,
		PreservedLocalItemID: preserved.ID, HostedItemID: hostedItemID,
		HostedRevision: hostedRevision, HostedWritesApplied: 0, LocalWritesApplied: 1,
		PreservedSyncDisposition: localvault.SyncLocalOnlyConflictCopy,
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, result)
	}
	fmt.Fprintf(stdout, "Kept active hosted item %s at revision %d.\n", hostedItemID, hostedRevision)
	fmt.Fprintf(stdout, "Preserved the losing local branch as local-only encrypted item %s.\n", preserved.ID)
	fmt.Fprintln(stdout, "No hosted items were written and no secret values were printed.")
	return 0
}

func writeActiveItemConflict(stderr io.Writer, machineReadable bool, profileID string, conflict *activeItemConflict, localCreated bool) {
	conflictKind, kindLabel := "active_item", "active hosted item"
	if conflict.Replacement {
		conflictKind, kindLabel = "active_reconciled_replacement", "active reconciled replacement"
	}
	// The local inspection still uses the shared channel-local vault; the selector
	// only preserves account context for this set of follow-up commands.
	localInspect := profileCommand(profileID, "item", "inspect", conflict.LocalItemID, "--json")
	remoteInspect := profileCommand(profileID, "item", "inspect", conflict.RemoteItemID, "--remote", "--json")
	keepRemote := profileCommand(profileID, "vault", "resolve", conflict.LocalItemID, "--hosted-item-id", conflict.RemoteItemID, "--hosted-revision", strconv.FormatUint(conflict.RemoteRevision, 10), "--keep-remote", "--preserve-local-as-copy", "--yes")
	if machineReadable {
		_ = json.NewEncoder(stderr).Encode(activeItemConflictOutput{
			LocalCreated: localCreated, Code: "vault_active_item_conflict", Message: "The local and active hosted items have different encrypted content.",
			LocalItemID: conflict.LocalItemID, HostedItemID: conflict.RemoteItemID,
			HostedRevision: conflict.RemoteRevision, ConflictKind: conflictKind,
			WritesApplied: 0, ReconcileAllowed: false, NextCommands: []string{localInspect, remoteInspect},
			ResolutionCommands: map[string]string{"keepRemote": keepRemote},
		})
		return
	}
	if localCreated {
		fmt.Fprintf(stderr, "Created local item %s.\n", conflict.LocalItemID)
	}
	fmt.Fprintf(stderr, "Vault upload stopped: local item %s differs from %s %s at revision %d.\n",
		conflict.LocalItemID, kindLabel, conflict.RemoteItemID, conflict.RemoteRevision)
	fmt.Fprintln(stderr, "No items were uploaded.")
	fmt.Fprintf(stderr, "Next: inspect value-free metadata with `%s` and `%s`.\n", localInspect, remoteInspect)
	fmt.Fprintln(stderr, "Reconcile is unavailable because the hosted item is active, not an unoccupied tombstone.")
	fmt.Fprintf(stderr, "After reviewing both branches, keep the hosted revision and preserve the local loser with `%s`.\n", keepRemote)
}

func runVaultReconcile(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, local localVaultExporter, remoteVault remoteVaultUploader) int {
	machineReadable, filtered := takeFlag(args, "--json")
	confirmed, filtered := takeFlag(filtered, "--yes")
	keepLocal, filtered := takeFlag(filtered, "--keep-local-as-new")
	if len(filtered) < 2 || filtered[0] != "reconcile" {
		fmt.Fprintln(stderr, "usage: c6s vault reconcile <local-item-id> --tombstone-revision <revision> --keep-local-as-new --yes [--json]")
		return 2
	}
	itemID := filtered[1]
	revisionValue, rest, hasRevision := takeOption(filtered[2:], "--tombstone-revision")
	confirmedRevision, revisionError := strconv.ParseUint(revisionValue, 10, 64)
	if !confirmed || !keepLocal || !hasRevision || revisionError != nil || confirmedRevision < 2 || len(rest) != 0 {
		fmt.Fprintln(stderr, "usage: c6s vault reconcile <local-item-id> --tombstone-revision <revision> --keep-local-as-new --yes [--json]")
		return 2
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	localItems, err := local.Export()
	if err != nil {
		fmt.Fprintln(stderr, "local vault export failed; no secret values were printed")
		return 1
	}
	defer clearLocalItemValues(localItems)
	var selected *localvault.Item
	for index := range localItems {
		if localItems[index].ID == itemID {
			selected = &localItems[index]
			break
		}
	}
	if selected == nil {
		fmt.Fprintln(stderr, "local vault item was not found")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	snapshot, err := remoteVault.Snapshot(ctx, profile, string(token))
	if err != nil {
		writeRemoteItemReadError(stderr, machineReadable, err)
		return 1
	}
	oldRemoteID := remoteItemID(selected.ID)
	var deletedRevision uint64
	for _, tombstone := range snapshot.Tombstones {
		if tombstone.ID == oldRemoteID {
			deletedRevision = tombstone.Revision
			break
		}
	}
	if deletedRevision == 0 {
		fmt.Fprintln(stderr, "the selected local item does not have a matching hosted tombstone; nothing was reconciled")
		return 1
	}
	if deletedRevision != confirmedRevision {
		fmt.Fprintf(stderr, "hosted tombstone revision changed: expected %d, found %d; nothing was reconciled\n", confirmedRevision, deletedRevision)
		return 1
	}
	replacementID := remoteReplacementItemID(oldRemoteID, deletedRevision)
	candidate := mapLocalItem(*selected)
	candidate.ID, candidate.Revision = replacementID, 1
	defer clearTypedItemValues([]typedvault.Item{candidate})
	for _, existing := range snapshot.Items {
		if existing.ID != replacementID {
			continue
		}
		candidate.Revision = existing.Revision
		if !reflect.DeepEqual(existing, candidate) {
			fmt.Fprintln(stderr, "replacement hosted item differs; no item was uploaded")
			return 1
		}
		return writeReconcileResult(stdout, stderr, machineReadable, oldRemoteID, replacementID, existing.Revision, false)
	}
	candidate.Revision = 1
	if err := remoteVault.Put(ctx, profile, string(token), candidate); err != nil {
		fmt.Fprintf(stderr, "encrypted reconciliation failed: %s\n", remoteDeviceError(err))
		return 1
	}
	return writeReconcileResult(stdout, stderr, machineReadable, oldRemoteID, replacementID, 1, true)
}

func writeReconcileResult(stdout, stderr io.Writer, machineReadable bool, oldID, replacementID string, revision uint64, created bool) int {
	result := map[string]any{"tombstonedItemId": oldID, "replacementItemId": replacementID, "revision": revision, "created": created}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, result)
	}
	fmt.Fprintf(stdout, "Encrypted local item reconciled as new hosted item %s at revision %d\n", replacementID, revision)
	fmt.Fprintf(stdout, "The tombstoned item %s was preserved and was not resurrected.\n", oldID)
	return 0
}

func clearLocalItemValues(items []localvault.Item) {
	for itemIndex := range items {
		for fieldIndex := range items[itemIndex].Fields {
			items[itemIndex].Fields[fieldIndex].Value = ""
		}
	}
}

func clearTypedItemValues(items []typedvault.Item) {
	for itemIndex := range items {
		for sectionIndex := range items[itemIndex].Sections {
			for fieldIndex := range items[itemIndex].Sections[sectionIndex].Fields {
				items[itemIndex].Sections[sectionIndex].Fields[fieldIndex].Value = ""
			}
		}
	}
}

func planInitialUpload(localItems []localvault.Item, remoteItems []typedvault.Item) ([]typedvault.Item, int, error) {
	queued, unchanged, _, err := planUploadSnapshot(localItems, remote.VaultSnapshot{Items: remoteItems})
	return queued, unchanged, err
}

func planUploadSnapshot(localItems []localvault.Item, snapshot remote.VaultSnapshot) ([]typedvault.Item, int, []tombstoneConflict, error) {
	remoteByID := make(map[string]typedvault.Item, len(snapshot.Items))
	for _, item := range snapshot.Items {
		remoteByID[item.ID] = item
	}
	tombstonesByID := make(map[string]uint64, len(snapshot.Tombstones))
	for _, tombstone := range snapshot.Tombstones {
		tombstonesByID[tombstone.ID] = tombstone.Revision
	}
	queued := make([]typedvault.Item, 0, len(localItems))
	unchanged := 0
	tombstoneConflicts := make([]tombstoneConflict, 0)
	for _, localItem := range localItems {
		if localItem.SyncDisposition == localvault.SyncLocalOnlyConflictCopy {
			unchanged++
			continue
		}
		if localItem.SyncDisposition == localvault.SyncHosted {
			existing, ok := remoteByID[localItem.HostedItemID]
			if !ok || localItem.HostedContentDigest == "" || localContentDigest(localItem) != localItem.HostedContentDigest {
				return nil, 0, nil, &activeItemConflict{
					LocalItemID: localItem.ID, RemoteItemID: localItem.HostedItemID,
					RemoteRevision: existing.Revision,
				}
			}
			unchanged++
			continue
		}
		candidate := mapLocalItem(localItem)
		if existing, ok := remoteByID[candidate.ID]; ok {
			// Local edits use their own monotonic revision counter. The remote
			// revision is part of the encryption context, but is not semantic item
			// content, so normalize it before deciding whether an initial upload
			// is already present. Any actual metadata or secret difference still
			// fails closed instead of overwriting the remote item.
			candidate.Revision = existing.Revision
			if !reflect.DeepEqual(existing, candidate) {
				return nil, 0, nil, &activeItemConflict{
					LocalItemID: localItem.ID, RemoteItemID: existing.ID, RemoteRevision: existing.Revision,
				}
			}
			unchanged++
			continue
		}
		if deletedRevision := tombstonesByID[candidate.ID]; deletedRevision > 0 {
			replacementID := remoteReplacementItemID(candidate.ID, deletedRevision)
			if existing, ok := remoteByID[replacementID]; ok {
				candidate.ID, candidate.Revision = replacementID, existing.Revision
				if !reflect.DeepEqual(existing, candidate) {
					return nil, 0, nil, &activeItemConflict{
						LocalItemID: localItem.ID, RemoteItemID: existing.ID,
						RemoteRevision: existing.Revision, Replacement: true,
					}
				}
				unchanged++
				continue
			}
			tombstoneConflicts = append(tombstoneConflicts, tombstoneConflict{
				LocalItemID:       localItem.ID,
				RemoteItemID:      candidate.ID,
				TombstoneRevision: deletedRevision,
			})
			continue
		}
		// The server requires revision 1 for a new remote item. A locally
		// created item can already be at revision 2+ after fields are added,
		// even though it has never existed remotely.
		candidate.Revision = 1
		queued = append(queued, candidate)
	}
	return queued, unchanged, tombstoneConflicts, nil
}

func localContentDigest(item localvault.Item) string {
	payload := struct {
		Title    string             `json:"title"`
		Kind     string             `json:"kind"`
		Favorite bool               `json:"favorite"`
		Fields   []localvault.Field `json:"fields"`
	}{Title: item.Title, Kind: item.Kind, Favorite: item.Favorite, Fields: item.Fields}
	encoded, _ := json.Marshal(payload)
	digest := sha256.Sum256(encoded)
	return fmt.Sprintf("%x", digest[:])
}

func findLocalItemByRemoteID(items []localvault.Item, hostedID string) *localvault.Item {
	for index := range items {
		if remoteItemID(items[index].ID) == hostedID {
			return &items[index]
		}
	}
	return nil
}

func recordUploadBinding(local hostedBindingRecorder, item localvault.Item, hosted typedvault.Item) error {
	return local.RecordHostedBinding(item.ID, item.Revision, hosted.ID, hosted.Revision, localContentDigest(item))
}

func recordUnchangedHostedBindings(local hostedBindingRecorder, localItems []localvault.Item, snapshot remote.VaultSnapshot) error {
	remoteByID := make(map[string]typedvault.Item, len(snapshot.Items))
	for _, item := range snapshot.Items {
		remoteByID[item.ID] = item
	}
	for index := range localItems {
		item := &localItems[index]
		if item.SyncDisposition == localvault.SyncLocalOnlyConflictCopy {
			continue
		}
		hostedID := remoteItemID(item.ID)
		if item.SyncDisposition == localvault.SyncHosted {
			hostedID = item.HostedItemID
		}
		hosted, ok := remoteByID[hostedID]
		if !ok {
			continue
		}
		if item.SyncDisposition != localvault.SyncHosted {
			candidate := mapLocalItem(*item)
			candidate.Revision = hosted.Revision
			if !reflect.DeepEqual(candidate, hosted) {
				continue
			}
		}
		if err := recordUploadBinding(local, *item, hosted); err != nil {
			return err
		}
	}
	return nil
}

func mapLocalItem(item localvault.Item) typedvault.Item {
	fields := make([]typedvault.Field, 0, len(item.Fields))
	for _, field := range item.Fields {
		sensitivity := "protected"
		if field.Sensitive {
			sensitivity = "secret"
		}
		fields = append(fields, typedvault.Field{
			ID: field.ID, Label: field.Label, Kind: field.Kind, Sensitivity: sensitivity,
			AgentPolicy: field.AgentPolicy, OTPCodePolicy: field.OTPCodePolicy, Value: field.Value,
		})
	}
	return typedvault.Item{
		ID: remoteItemID(item.ID), Title: item.Title, Kind: item.Kind, Favorite: item.Favorite, Revision: item.Revision,
		Sections: []typedvault.Section{{ID: "sec_main", Title: "", Fields: fields}},
	}
}

func remoteItemID(localID string) string {
	if remoteItemIDPattern.MatchString(localID) {
		return localID
	}
	digest := sha256.Sum256(append([]byte("c6s.remote-item-id.v1\x00"), []byte(localID)...))
	return "itm_" + remoteItemIDEncoding.EncodeToString(digest[:16])
}

func remoteReplacementItemID(tombstonedID string, revision uint64) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("c6s.remote-replacement-id.v1\x00%s\x00%d", tombstonedID, revision)))
	return "itm_" + remoteItemIDEncoding.EncodeToString(digest[:16])
}
