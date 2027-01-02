package command

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
)

type remoteAttachmentService interface {
	OrganizationAttachments(context.Context, account.Profile, string, actionintent.VaultReference, string) ([]remote.AttachmentMetadata, error)
	Attachments(context.Context, account.Profile, string, string) ([]remote.AttachmentMetadata, error)
}

type attachmentDeleter interface {
	DeleteOrganizationAttachment(context.Context, account.Profile, string, actionintent.VaultReference, string, string) error
	DeleteAttachment(context.Context, account.Profile, string, string, string, uint64) error
}

func deleteRemoteAttachment(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service attachmentDeleter) int {
	machineReadable, rest := takeFlag(args, "--json")
	confirmed, rest := takeFlag(rest, "--yes")
	value, rest, ok := takeOption(rest, "--revision")
	revision, err := strconv.ParseUint(value, 10, 63)
	if !ok || !confirmed || err != nil || revision == 0 || len(rest) != 2 {
		fmt.Fprintln(stderr, "usage: c6s attachment delete <item> <attachment-id> --revision <revision> --yes [--json]")
		return 2
	}
	vault, itemID, ok := actionintent.ParseItemPath(rest[0])
	if !ok || (vault != nil && revision != 1) {
		fmt.Fprintln(stderr, organizationItemMessage+". Its files are always at revision 1")
		return 2
	}
	profile, credential, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if vault != nil {
		err = service.DeleteOrganizationAttachment(ctx, profile, string(credential), *vault, itemID, rest[1])
	} else {
		err = service.DeleteAttachment(ctx, profile, string(credential), itemID, rest[1], revision)
	}
	if err != nil {
		fmt.Fprintf(stderr, "attachment delete failed: %s\n", remoteDeviceError(err))
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, map[string]any{"deleted": true, "id": rest[1], "itemId": rest[0]})
	}
	fmt.Fprintf(stdout, "Deleted attachment %s\n", rest[1])
	return 0
}

func runRemoteAttachments(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteAttachmentService, channels ...releasechannel.Channel) int {
	if len(args) > 0 && args[0] == "policy" {
		editor, ok := service.(attachmentPolicyEditor)
		if !ok {
			return 1
		}
		return runAttachmentPolicy(args[1:], stdout, stderr, profiles, tokens, editor, channels...)
	}
	if len(args) > 0 && args[0] == "upload" {
		uploader, ok := service.(attachmentUploader)
		if !ok {
			return 1
		}
		return runAttachmentUpload(args[1:], stdout, stderr, profiles, tokens, uploader, channels...)
	}
	if len(args) == 0 {
		writeCommandHelp(stdout, "attachment", helpSpecs["attachment"])
		return 0
	}
	if args[0] == "delete" {
		deleter, ok := service.(attachmentDeleter)
		if !ok {
			return 1
		}
		return deleteRemoteAttachment(args[1:], stdout, stderr, profiles, tokens, deleter)
	}
	machineReadable, filtered := takeFlag(args, "--json")
	if len(filtered) != 2 || filtered[0] != "list" {
		fmt.Fprintln(stderr, "usage: c6s attachment <list|upload|policy|delete> [options]; see c6s attachment --help")
		return 2
	}
	parent, stop := processcontrol.NotifyContext(context.Background())
	defer stop()
	return readAttachmentMetadata(parent, filtered[1], machineReadable, stdout, stderr, profiles, tokens, service)
}

func readAttachmentMetadata(parent context.Context, item string, machineReadable bool, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteAttachmentService) int {
	if parent.Err() != nil {
		return writeAttachmentMetadataInterrupted(stderr, machineReadable, parent.Err())
	}
	vault, itemID, ok := actionintent.ParseItemPath(item)
	if !ok {
		fmt.Fprintln(stderr, organizationItemMessage)
		return 2
	}
	profile, credential, err := loadAuthenticatedProfile(profiles, tokens)
	if parent.Err() != nil {
		return writeAttachmentMetadataInterrupted(stderr, machineReadable, parent.Err())
	}
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	var attachments []remote.AttachmentMetadata
	if vault != nil {
		attachments, err = service.OrganizationAttachments(ctx, profile, string(credential), *vault, itemID)
	} else {
		attachments, err = service.Attachments(ctx, profile, string(credential), itemID)
	}
	if ctx.Err() != nil {
		return writeAttachmentMetadataInterrupted(stderr, machineReadable, ctx.Err())
	}
	if err != nil {
		fmt.Fprintf(stderr, "attachment metadata read failed: %s\n", remoteDeviceError(err))
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, attachments)
	}
	if len(attachments) == 0 {
		fmt.Fprintln(stdout, "No encrypted attachments")
		return 0
	}
	for _, attachment := range attachments {
		if attachment.Filename == "" {
			fmt.Fprintf(stdout, "%s  revision %d  %s (name visible in the c6s app)\n", attachment.ID, attachment.Revision, attachment.State)
			continue
		}
		fmt.Fprintf(stdout, "%s  %s  revision %d  %s  %d bytes  %s\n",
			attachment.ID, attachment.Filename, attachment.Revision, attachment.MediaType,
			*attachment.PlaintextLength, attachment.AgentPolicy)
	}
	return 0
}

// Never publish late metadata as a successful result after cancellation or
// timeout, including when the remote service returns success despite the signal.
func writeAttachmentMetadataInterrupted(stderr io.Writer, machineReadable bool, err error) int {
	code, message := "attachment_metadata_read_canceled", "attachment metadata read canceled"
	if err == context.DeadlineExceeded {
		code, message = "attachment_metadata_read_timeout", "attachment metadata read timed out"
	}
	writeAuthenticationError(stderr, machineReadable, code, message)
	return 1
}
