package command

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

const remoteGroupUsage = "usage: c6s item group <item> --remote --expected-revision <revision> --name-stdin [--json]"
const remoteGroupListUsage = "usage: c6s item list --remote [--vault <vault>] [--group-state|--ungrouped] [--json]"

type remoteGroupingService interface {
	GroupingSummaries(context.Context, account.Profile, string) ([]typedvault.GroupSummary, error)
	RequestItems(context.Context, account.Profile, string, []remote.RequestItemReference) ([]typedvault.Item, error)
	Status(string) (remote.VaultConnection, error)
	PutForConnection(context.Context, account.Profile, string, typedvault.Item, remote.VaultConnection) error
}

func runRemoteGroupingList(args []string, machine bool, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteItemService) int {
	if len(args) != 1 || (args[0] != "--group-state" && args[0] != "--ungrouped") {
		fmt.Fprintln(stderr, remoteGroupListUsage)
		return 2
	}
	parent, stop := processcontrol.NotifyContext(context.Background())
	defer stop()
	return readRemoteGroupingMetadata(parent, args[0], machine, stdout, stderr, profiles, tokens, service)
}

func readRemoteGroupingMetadata(parent context.Context, filter string, machine bool, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteItemService) int {
	if parent.Err() != nil {
		return writeItemMetadataInterrupted(stderr, machine, parent.Err())
	}
	groups, ok := service.(interface {
		GroupingSummaries(context.Context, account.Profile, string) ([]typedvault.GroupSummary, error)
	})
	if !ok {
		fmt.Fprintln(stderr, "metadata-only grouping unavailable")
		return 1
	}
	profile, token, e := loadAuthenticatedProfile(profiles, tokens)
	if parent.Err() != nil {
		return writeItemMetadataInterrupted(stderr, machine, parent.Err())
	}
	if e != nil {
		writeAuthenticatedProfileError(stderr, e, machine)
		return 1
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	summaries, e := groups.GroupingSummaries(ctx, profile, string(token))
	if ctx.Err() != nil {
		return writeItemMetadataInterrupted(stderr, machine, ctx.Err())
	}
	if known, ok := errors.AsType[remote.OrganizationVaultError](e); ok {
		fmt.Fprintln(stderr, known)
		return 1
	}
	if e != nil {
		fmt.Fprintln(stderr, "metadata-only grouping list failed")
		return 1
	}
	selected := make([]typedvault.GroupSummary, 0, len(summaries))
	for _, s := range summaries {
		if filter == "--ungrouped" && s.GroupState != typedvault.GroupUngrouped {
			continue
		}
		selected = append(selected, s)
	}
	if machine {
		return encodeDeviceResult(stdout, stderr, selected)
	}
	for _, s := range selected {
		fmt.Fprintf(stdout, "%s  %s · %s · r%d · %s\n", remoteItemPath(service, s.ID), s.Kind, s.Title, s.Revision, s.GroupState)
	}
	return 0
}

func runRemoteGroup(args []string, machine bool, stdin io.Reader, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteItemService) int {
	if len(args) < 1 || !strings.HasPrefix(args[0], "itm_") || len(args[0]) > 128 {
		fmt.Fprintln(stderr, remoteGroupUsage)
		return 2
	}
	id := args[0]
	revText, rest, hasRev := takeOption(args[1:], "--expected-revision")
	nameStdin, rest := takeFlag(rest, "--name-stdin")
	revision, e := strconv.ParseUint(revText, 10, 63)
	if !hasRev || !nameStdin || len(rest) != 0 || e != nil || revision == 0 || revision == 1<<63-1 || strconv.FormatUint(revision, 10) != revText {
		fmt.Fprintln(stderr, remoteGroupUsage)
		return 2
	}
	raw, e := io.ReadAll(io.LimitReader(stdin, 513))
	if e != nil || len(raw) > 512 {
		fmt.Fprintln(stderr, "invalid group name")
		return 2
	}
	defer clear(raw)
	name, e := typedvault.NormalizeGroupName(string(stripOneFinalNewline(raw)))
	if e != nil {
		fmt.Fprintln(stderr, "invalid group name")
		return 2
	}
	groups, ok := service.(remoteGroupingService)
	if !ok {
		fmt.Fprintln(stderr, "group assignment unavailable")
		return 1
	}
	profile, token, e := loadAuthenticatedProfile(profiles, tokens)
	if e != nil {
		writeAuthenticatedProfileError(stderr, e, machine)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	connection, e := groups.Status(profile.ID)
	if e != nil || !connection.Connected {
		fmt.Fprintln(stderr, "connected Personal vault required")
		return 1
	}
	// Refuse malformed, assigned or stale metadata before opening even the
	// selected item's secret envelope. The exact revision is checked again.
	summaries, e := groups.GroupingSummaries(ctx, profile, string(token))
	if e != nil {
		fmt.Fprintln(stderr, "metadata-only grouping list failed")
		return 1
	}
	matches := 0
	for _, summary := range summaries {
		if summary.ID == id && summary.Revision == revision && summary.GroupState == typedvault.GroupUngrouped {
			matches++
		}
	}
	if matches != 1 {
		fmt.Fprintln(stderr, "exact explicitly ungrouped revision unavailable; refresh metadata")
		return 1
	}
	// The exact selected live revision is opened solely for encrypted resealing;
	// never open other items or expose/examine field values for classification.
	items, e := groups.RequestItems(ctx, profile, string(token), []remote.RequestItemReference{{ItemID: id, Revision: revision}})
	if e != nil || len(items) != 1 || items[0].ID != id || items[0].Revision != revision {
		fmt.Fprintln(stderr, "exact current item revision unavailable; refresh metadata")
		return 1
	}
	item, e := typedvault.AssignUngrouped(items[0], revision, name, rand.Reader)
	if e != nil {
		fmt.Fprintln(stderr, "item is not explicitly ungrouped or cannot be updated")
		return 1
	}
	if e = groups.PutForConnection(ctx, profile, string(token), item, connection); e != nil {
		fmt.Fprintln(stderr, "group assignment failed; refresh metadata before any new write")
		return 1
	}
	result := struct {
		ID         string `json:"id"`
		Revision   uint64 `json:"revision"`
		GroupState string `json:"groupState"`
	}{id, item.Revision, typedvault.GroupAssigned}
	if machine {
		return encodeDeviceResult(stdout, stderr, result)
	}
	fmt.Fprintf(stdout, "Assigned group to %s at revision %d; name concealed\n", id, item.Revision)
	return 0
}
