package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/vaultarchive"
)

const maximumAttachmentJournal = 24 << 20

type attachmentUploader interface {
	PlanAttachmentUpload(account.Profile, string, string, string, string, []byte) (remote.AttachmentUploadPlan, error)
	PlanDirectAttachmentUpload(context.Context, account.Profile, string, string, string, string, string, []byte) (remote.AttachmentUploadPlan, error)
	PlanOrganizationAttachmentUpload(context.Context, account.Profile, string, actionintent.VaultReference, string, string, string, string, []byte) (remote.AttachmentUploadPlan, error)
	ApplyAttachmentUpload(context.Context, account.Profile, string, remote.AttachmentUploadPlan) (remote.AttachmentUploadResult, error)
}

type attachmentUploadOptions struct {
	vault                                            *actionintent.VaultReference // nil for the Personal one
	item, file, name, media, policy, journal, resume string
	machine                                          bool
}

func parseAttachmentUpload(args []string) (attachmentUploadOptions, bool) {
	o := attachmentUploadOptions{media: "application/octet-stream", policy: "reference_only"}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--json" {
			if seen[a] {
				return o, false
			}
			seen[a] = true
			o.machine = true
			continue
		}
		if !strings.HasPrefix(a, "--") {
			if o.item != "" {
				return o, false
			}
			o.item = a
			continue
		}
		var target *string
		switch a {
		case "--file":
			target = &o.file
		case "--name":
			target = &o.name
		case "--media-type":
			target = &o.media
		case "--agent-policy":
			target = &o.policy
		case "--journal":
			target = &o.journal
		case "--resume":
			target = &o.resume
		default:
			return o, false
		}
		if seen[a] || i+1 == len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
			return o, false
		}
		seen[a] = true
		i++
		*target = args[i]
	}
	if strings.IndexFunc(o.journal+o.resume, unicode.IsControl) >= 0 {
		return o, false
	}
	if o.resume != "" {
		return o, o.item == "" && len(seen) == 1+btoi(o.machine) && o.resume != "-"
	}
	var ok bool
	if o.vault, o.item, ok = actionintent.ParseItemPath(o.item); !ok {
		return o, false
	}
	if o.name == "" {
		o.name = filepath.Base(o.file)
	}
	return o, o.file != "" && o.file != "-" && o.journal != "-" && remote.ValidateAttachmentUploadInput(o.item, o.name, o.media, o.policy)
}

func btoi(value bool) int {
	if value {
		return 1
	}
	return 0
}

func runAttachmentUpload(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service attachmentUploader, channels ...releasechannel.Channel) int {
	o, valid := parseAttachmentUpload(args)
	if !valid {
		machine := false
		for _, a := range args {
			machine = machine || a == "--json"
		}
		attachmentUploadFailure(stderr, machine, "", "attachment_usage", "Use c6s attachment upload --help for file upload or exact journal resume.", "")
		return 2
	}
	var profileID string
	fail := func(code, message, journal string) int {
		return attachmentUploadFailure(stderr, o.machine, profileID, code, message, journal)
	}
	var plan remote.AttachmentUploadPlan
	var data []byte
	var err error
	journal := o.resume
	if journal != "" {
		journal, err = filepath.Abs(journal)
		if err != nil {
			return fail("attachment_journal_invalid", "Choose a valid journal path.", "")
		}
	}
	if o.resume != "" {
		encoded, e := privatefile.Read(o.resume, maximumAttachmentJournal, true)
		if e != nil || vaultarchive.Decode(encoded, &plan) != nil {
			return fail("attachment_journal_invalid", "The private upload journal could not be read. Do not edit it or recreate the attachment to bypass a conflict.", "")
		}
	} else {
		if o.journal != "" {
			if _, e := os.Lstat(o.journal); !errors.Is(e, os.ErrNotExist) {
				return fail("attachment_journal_exists", "Choose a new journal path or use --resume with the existing upload journal.", "")
			}
		}
		data, err = privatefile.Read(o.file, attachmentcrypto.MaximumCiphertextBytes-28, false)
		if err != nil {
			return fail("attachment_file_invalid", "Choose an unchanged regular, non-symlink file no larger than 16 MiB minus 28 bytes.", "")
		}
		defer clear(data)
	}
	profile, credential, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		return fail("attachment_auth_required", "The selected account could not be authenticated; check c6s whoami and sign in if needed.", journal)
	}
	profileID = profile.ID
	ctx, cancel := processcontrol.NotifyContext(context.Background())
	defer cancel()
	ctx, timeout := context.WithTimeout(ctx, 5*time.Minute)
	defer timeout()
	if o.resume == "" {
		if o.vault != nil {
			plan, err = service.PlanOrganizationAttachmentUpload(ctx, profile, string(credential), *o.vault, o.item, o.name, o.media, o.policy, data)
		} else if plan, err = service.PlanAttachmentUpload(profile, o.item, o.name, o.media, o.policy, data); errors.Is(err, remote.ErrRootless) {
			plan, err = service.PlanDirectAttachmentUpload(ctx, profile, string(credential), o.item, o.name, o.media, o.policy, data)
		}
		clear(data)
		if err != nil {
			return attachmentUploadServiceFailure(stderr, o.machine, profileID, err, "")
		}
		journal = o.journal
		if journal == "" {
			journal, err = defaultAttachmentJournal(plan.Attachment.ID, channels...)
			if err != nil {
				return fail("attachment_journal_write_failed", "The private retry directory is unavailable; choose a new --journal path.", "")
			}
		}
		journal, err = filepath.Abs(journal)
		if err != nil {
			return fail("attachment_journal_write_failed", "Choose a valid new journal path.", "")
		}
		encoded, err := json.Marshal(plan)
		if err != nil || len(encoded) > maximumAttachmentJournal || privatefile.WriteNew(journal, encoded) != nil {
			return fail("attachment_journal_write_failed", "The encrypted retry journal could not be published. No remote write was attempted.", "")
		}
	}
	// Emit the recovery path before network I/O so interruption never strands an
	// unknown reservation. JSON mode keeps stderr empty unless an error occurs.
	if !o.machine {
		fmt.Fprintf(stderr, "Encrypted retry journal: %q\n", journal)
	}
	result, err := service.ApplyAttachmentUpload(ctx, profile, string(credential), plan)
	if err != nil {
		return attachmentUploadServiceFailure(stderr, o.machine, profileID, err, journal)
	}
	if o.resume == "" {
		result.AgentPolicy = o.policy
	}
	if o.machine {
		return encodeDeviceResult(stdout, stderr, struct {
			remote.AttachmentUploadResult
			Journal string `json:"journal"`
		}{result, journal})
	}
	details := fmt.Sprintf("revision %d, %d bytes", result.Revision, result.PlaintextLength)
	if result.AgentPolicy != "" {
		details += ", " + result.AgentPolicy
	}
	fmt.Fprintf(stdout, "Encrypted attachment ready: %s (%s)\n", result.ID, details)
	return 0
}

func defaultAttachmentJournal(id string, channels ...releasechannel.Channel) (string, error) {
	if !vaultarchive.ValidID(id, "att_") {
		return "", privatefile.ErrUnsafe
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return attachmentJournalInCache(base, id, channels...)
}

func attachmentJournalInCache(base, id string, channels ...releasechannel.Channel) (string, error) {
	if !vaultarchive.ValidID(id, "att_") {
		return "", privatefile.ErrUnsafe
	}
	channel := releasechannel.Stable
	if len(channels) > 1 {
		return "", privatefile.ErrUnsafe
	}
	if len(channels) == 1 {
		var err error
		channel, err = releasechannel.Parse(string(channels[0]))
		if err != nil {
			return "", privatefile.ErrUnsafe
		}
	}
	// UserCacheDir computes a location; it does not create that directory or
	// its parents. Initialize it without following an unsafe cache boundary.
	base, err := prepareAttachmentCache(base)
	if err != nil {
		return "", err
	}
	for _, part := range []string{channel.StateDirectory(), "attachment-uploads"} {
		base = filepath.Join(base, part)
		if err := prepareAttachmentSubdirectory(base); err != nil {
			return "", err
		}
	}
	return filepath.Join(base, id+".json"), nil
}

func attachmentUploadServiceFailure(stderr io.Writer, machine bool, profileID string, err error, journal string) int {
	code, message := "attachment_upload_failed", "Upload did not finish. The remote state may be incomplete; resume this journal, not a new upload."
	var rejected *remote.Rejection
	var organization remote.OrganizationVaultError
	switch {
	case errors.Is(err, remote.ErrOrganizationKeyChanged):
		// The file is sealed under the older key, so this journal can't finish.
		code, message, journal = "attachment_vault_key_changed", "The vault got a new key meanwhile. Upload the file again, without this journal.", ""
	case errors.As(err, &organization):
		code, message = "attachment_vault_unavailable", "Nothing more was uploaded: "+organization.Error()+"."
	case errors.Is(err, remote.ErrAttachmentJournal):
		// The current profile has not authenticated this journal binding.
		profileID = ""
		code, message = "attachment_journal_invalid", "Journal authentication or destination binding failed. Select the original profile and connected vault; do not edit or remap the journal."
	case errors.Is(err, remote.ErrNoWriteKey):
		code, message = "attachment_write_key_required", "This CLI cannot add files yet. Open c6s on your iPhone or Mac once, then try again. Nothing was uploaded."
	case errors.Is(err, remote.ErrNotRegistered), errors.Is(err, remote.ErrApprovalRequired):
		code, message = "attachment_connection_required", "A connected vault and trusted device are required; check c6s vault remote-status and c6s device remote-status."
	case errors.Is(err, remote.ErrRestoreConflict):
		code, message = "attachment_conflict", "The attachment changed or was deleted. Do not overwrite, regenerate its ID, or delete the parent item."
	case errors.As(err, &rejected):
		switch rejected.StatusCode {
		case 409:
			code, message = "attachment_conflict", "The server rejected the exact revision or idempotency binding. Do not overwrite or regenerate the attachment ID."
		case 404:
			code, message = "attachment_parent_unavailable", "The target item is unavailable in this vault. Check its remote ID; no replacement item was created."
		case 413:
			code, message = "attachment_size_rejected", "The service rejected the file size; retain the journal and check the attachment limit."
		}
	}
	return attachmentUploadFailure(stderr, machine, profileID, code, message, journal)
}

func attachmentUploadFailure(stderr io.Writer, machine bool, profileID, code, message, journal string) int {
	if machine {
		_ = json.NewEncoder(stderr).Encode(map[string]any{"code": code, "message": message, "journal": journal})
	} else {
		fmt.Fprintf(stderr, "%s: %s\n", code, message)
		if journal != "" {
			if command := profileCommand(profileID, "attachment", "upload", "--resume", journal); command != "" {
				fmt.Fprintf(stderr, "Retry only when appropriate, with the same profile: %s\n", command)
			} else {
				fmt.Fprintf(stderr, "Preserve the encrypted journal %q and select its original profile before retrying.\n", journal)
			}
		}
	}
	return 1
}
