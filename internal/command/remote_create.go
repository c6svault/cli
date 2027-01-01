package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

type localItemCreator interface {
	hostedBindingRecorder
	ExportItem(string) (localvault.Item, error)
	Create(localvault.CreateInput) (localvault.ItemSummary, error)
}

type connectedItemUploader interface {
	Snapshot(context.Context, account.Profile, string) (remote.VaultSnapshot, error)
	PutForConnection(context.Context, account.Profile, string, typedvault.Item, remote.VaultConnection) error
}

type registrationResult struct {
	LocalCreated    bool   `json:"localCreated"`
	LocalID         string `json:"localItemId"`
	HostedID        string `json:"hostedItemId"`
	HostedStatus    string `json:"hostedStatus"`
	ReceiptRecorded bool   `json:"receiptRecorded"`
	Code            string `json:"code,omitempty"`
	Message         string `json:"message,omitempty"`
}

func runRemoteCreate(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, local localItemCreator, hosted connectedItemUploader) int {
	machine, args := takeFlag(args, "--json")
	selected, args := takeFlag(args, "--remote")
	confirmed, args := takeFlag(args, "--yes")
	input, ok := parseCreateInput(args)
	if !selected || !confirmed || !ok || !utf8.ValidString(input.Title) || localvault.ValidateCreateInput(input) != nil {
		fmt.Fprintln(stderr, "usage: c6s item create --remote --yes --kind <kind> --title <title> [--favorite] [--json]")
		return 2
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machine)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	snapshot, err := hosted.Snapshot(ctx, profile, string(token))
	if err != nil {
		writeRemoteItemReadError(stderr, machine, err)
		return 1
	}
	defer clearTypedItemValues(snapshot.Items)
	connection := snapshot.Connection
	if !connection.Connected || connection.VaultID == "" || connection.DeviceID == "" {
		writeRemoteItemReadError(stderr, machine, remote.ErrNotRegistered)
		return 1
	}
	created, err := local.Create(input)
	if err != nil {
		writeVaultError(stderr, err, machine)
		return 1
	}
	result := registrationResult{LocalCreated: true, LocalID: created.ID, HostedID: remoteItemID(created.ID), HostedStatus: "not_attempted"}
	fail := func(code, message string) int {
		result.Code, result.Message = code, message
		if machine {
			_ = json.NewEncoder(stderr).Encode(result)
		} else {
			fmt.Fprintf(stderr, "Created local item %s. Hosted status for %s: %s. %s\n", created.ID, result.HostedID, result.HostedStatus, message)
		}
		return 1
	}
	// Never let an empty selector become a bulk export or include a concurrent edit.
	if !localItemIDPattern.MatchString(created.ID) && !remoteItemIDPattern.MatchString(created.ID) {
		return fail("invalid_local_id", "Cannot select the new local item.")
	}
	item, err := local.ExportItem(created.ID)
	items := []localvault.Item{item}
	defer clearLocalItemValues(items)
	if err != nil || item.ID != created.ID || item.Revision != 1 || item.Revision != created.Revision || item.SyncDisposition != "" || len(item.Fields) != 0 {
		return fail("local_item_unavailable", "The new item changed or could not be exported.")
	}
	queued, _, tombstones, err := planUploadSnapshot(items, snapshot)
	defer clearTypedItemValues(queued)
	if err != nil {
		var conflict *activeItemConflict
		if errors.As(err, &conflict) {
			writeActiveItemConflict(stderr, machine, profile.ID, conflict, true)
			return 1
		}
		return fail("vault_upload_conflict", "Registration stopped before upload.")
	}
	if len(tombstones) > 0 {
		return fail("vault_tombstone_conflict", fmt.Sprintf("Hosted item was deleted at revision %d. No upload attempted.", tombstones[0].TombstoneRevision))
	}
	if len(queued) == 0 {
		// The planner may also recognize a prior tombstone replacement. Never
		// claim registration at the original ID without a live exact match.
		if !slices.ContainsFunc(snapshot.Items, func(i typedvault.Item) bool { return i.ID == result.HostedID }) {
			return fail("vault_tombstone_conflict", "The original hosted ID is unavailable.")
		}
		result.HostedStatus = "unchanged"
		err = recordUnchangedHostedBindings(local, items, snapshot)
	} else {
		candidate := queued[0]
		if err = hosted.PutForConnection(ctx, profile, string(token), candidate, connection); err != nil {
			result.HostedStatus = "unknown"
			var rejection *remote.Rejection
			if errors.Is(err, remote.ErrNotRegistered) {
				result.HostedStatus = "not_attempted"
			} else if errors.Is(err, remote.ErrApprovalRequired) || errors.Is(err, remote.ErrSessionExpired) ||
				(errors.As(err, &rejection) && rejection.StatusCode >= 400 && rejection.StatusCode < 500) {
				result.HostedStatus = "rejected"
			}
			return fail("vault_upload_failed", remoteDeviceError(err))
		}
		result.HostedStatus = "uploaded"
		err = recordUploadBinding(local, item, candidate)
	}
	if err != nil {
		return fail("vault_receipt_failed", "Could not save the local hosted binding.")
	}
	result.ReceiptRecorded = true
	if machine {
		return encodeDeviceResult(stdout, stderr, result)
	}
	fmt.Fprintf(stdout, "Created local item %s. Hosted item %s: %s.\n", created.ID, result.HostedID, result.HostedStatus)
	return 0
}
