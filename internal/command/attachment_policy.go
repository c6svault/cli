package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/vaultarchive"
)

type attachmentPolicyEditor interface {
	PlanAttachmentPolicy(context.Context, account.Profile, string, string, string, uint64, string) (remote.AttachmentPolicyPreparation, error)
	ApplyAttachmentPolicy(context.Context, account.Profile, string, remote.AttachmentPolicyPlan) (remote.AttachmentPolicyResult, error)
}

type attachmentPolicyOptions struct {
	item, attachment, policy, journal, resume string
	revision                                  uint64
	machine                                   bool
}

func parseAttachmentPolicy(args []string) (attachmentPolicyOptions, bool) {
	var o attachmentPolicyOptions
	seen := map[string]bool{}
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			positional = append(positional, a)
			continue
		}
		if seen[a] {
			return o, false
		}
		seen[a] = true
		if a == "--json" {
			o.machine = true
			continue
		}
		if i+1 == len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
			return o, false
		}
		i++
		switch a {
		case "--revision":
			v, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil || strconv.FormatUint(v, 10) != args[i] {
				return o, false
			}
			o.revision = v
		case "--agent-policy":
			o.policy = args[i]
		case "--journal":
			o.journal = args[i]
		case "--resume":
			o.resume = args[i]
		default:
			return o, false
		}
	}
	if strings.IndexFunc(o.journal+o.resume, unicode.IsControl) >= 0 || o.journal == "-" || o.resume == "-" {
		return o, false
	}
	if o.resume != "" {
		return o, len(positional) == 0 && len(seen) == 1+btoi(o.machine)
	}
	if len(positional) != 2 {
		return o, false
	}
	o.item, o.attachment = positional[0], positional[1]
	return o, remote.ValidateAttachmentPolicyInput(o.item, o.attachment, o.policy, o.revision)
}

func runAttachmentPolicy(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service attachmentPolicyEditor, channels ...releasechannel.Channel) int {
	o, valid := parseAttachmentPolicy(args)
	if !valid {
		machine, _ := takeFlag(args, "--json")
		attachmentPolicyFailure(stderr, machine, "", "attachment_usage", "Use c6s attachment policy --help for an exact revision change or journal resume.", "")
		return 2
	}
	var profileID string
	fail := func(code, message, journal string) int {
		return attachmentPolicyFailure(stderr, o.machine, profileID, code, message, journal)
	}
	var plan remote.AttachmentPolicyPlan
	journal := o.resume
	var err error
	if o.resume != "" {
		journal, err = filepath.Abs(o.resume)
		if err != nil {
			return fail("attachment_journal_invalid", "Choose a valid policy journal path.", "")
		}
		data, e := privatefile.Read(journal, maximumAttachmentJournal, true)
		if e != nil || vaultarchive.Decode(data, &plan) != nil || plan.SchemaVersion != 1 || plan.Kind != "attachment_policy" {
			return fail("attachment_journal_invalid", "The private policy journal could not be read. Do not edit it or recreate the attachment.", "")
		}
	} else if o.journal != "" {
		if _, e := os.Lstat(o.journal); !errors.Is(e, os.ErrNotExist) {
			return fail("attachment_journal_exists", "Choose a new journal path or resume the original policy journal.", "")
		}
	}
	profile, credential, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		return fail("attachment_auth_required", "The selected account could not be authenticated; check c6s whoami. Do not reset account or vault state.", journal)
	}
	profileID = profile.ID
	ctx, cancel := processcontrol.NotifyContext(context.Background())
	defer cancel()
	ctx, timeout := context.WithTimeout(ctx, 5*time.Minute)
	defer timeout()
	if o.resume == "" {
		prepared, e := service.PlanAttachmentPolicy(ctx, profile, string(credential), o.item, o.attachment, o.revision, o.policy)
		if e != nil {
			return attachmentPolicyServiceFailure(stderr, o.machine, profileID, e, "")
		}
		if prepared.Plan == nil {
			return writeAttachmentPolicyResult(stdout, stderr, o.machine, prepared.Result, "")
		}
		plan = *prepared.Plan
		journal = o.journal
		if journal == "" {
			journal, err = defaultAttachmentJournal(plan.Attachment.ID, channels...)
			if err != nil {
				return fail("attachment_journal_write_failed", "The private retry directory is unavailable; choose a new --journal path.", "")
			}
			journal = strings.TrimSuffix(journal, ".json") + "-policy-r" + strconv.FormatUint(plan.BaseRevision, 10) + ".json"
		}
		journal, err = filepath.Abs(journal)
		if err != nil {
			return fail("attachment_journal_write_failed", "Choose a valid new journal path.", "")
		}
		data, e := json.Marshal(plan)
		if e != nil || len(data) > maximumAttachmentJournal || privatefile.WriteNew(journal, data) != nil {
			return fail("attachment_journal_write_failed", "The encrypted policy journal could not be published. No remote write was attempted; preserve existing journals and choose a new --journal path.", "")
		}
	}
	if !o.machine {
		fmt.Fprintf(stderr, "Encrypted policy journal: %q\nThe file may be temporarily unavailable until this transfer completes.\n", journal)
	}
	result, err := service.ApplyAttachmentPolicy(ctx, profile, string(credential), plan)
	if err != nil {
		return attachmentPolicyServiceFailure(stderr, o.machine, profileID, err, journal)
	}
	return writeAttachmentPolicyResult(stdout, stderr, o.machine, result, journal)
}

func writeAttachmentPolicyResult(stdout, stderr io.Writer, machine bool, result remote.AttachmentPolicyResult, journal string) int {
	if machine {
		return encodeDeviceResult(stdout, stderr, struct {
			remote.AttachmentPolicyResult
			Journal string `json:"journal,omitempty"`
		}{result, journal})
	}
	status := "unchanged"
	if result.Changed {
		status = "updated"
	}
	fmt.Fprintf(stdout, "Attachment policy %s: %s (revision %d, %s, %s)\n", status, result.ID, result.Revision, result.AgentPolicy, result.State)
	return 0
}

func attachmentPolicyServiceFailure(stderr io.Writer, machine bool, profileID string, err error, journal string) int {
	code, message := "attachment_policy_failed", "Policy update did not finish. If a journal exists, inspect metadata and resume that exact journal; do not create another upload."
	var rejection *remote.Rejection
	switch {
	case errors.Is(err, remote.ErrAttachmentJournal):
		// The current profile has not authenticated this journal binding.
		profileID = ""
		code, message = "attachment_journal_invalid", "Journal authentication, unchanged-file or destination binding failed. Use the original profile/vault; do not edit the journal."
	case errors.Is(err, remote.ErrNotRegistered), errors.Is(err, remote.ErrApprovalRequired):
		code, message = "attachment_connection_required", "A connected vault and trusted device are required; check c6s vault remote-status and c6s device remote-status."
	case errors.Is(err, remote.ErrRestoreConflict):
		code, message = "attachment_conflict", "The file is missing, unfinished or no longer matches the exact revision. Do not delete, recreate or overwrite it."
	case errors.As(err, &rejection):
		if rejection.StatusCode == 409 || rejection.StatusCode == 404 {
			code, message = "attachment_conflict", "The server rejected the exact file, parent or revision. Do not delete, recreate or overwrite it."
		}
	}
	return attachmentPolicyFailure(stderr, machine, profileID, code, message, journal)
}

func attachmentPolicyFailure(stderr io.Writer, machine bool, profileID, code, message, journal string) int {
	if machine {
		_ = json.NewEncoder(stderr).Encode(map[string]any{"code": code, "message": message, "journal": journal})
	} else {
		fmt.Fprintf(stderr, "%s: %s\n", code, message)
		if journal != "" {
			if command := profileCommand(profileID, "attachment", "policy", "--resume", journal); command != "" {
				fmt.Fprintf(stderr, "Retry only when appropriate, with the same profile: %s\n", command)
			} else {
				fmt.Fprintf(stderr, "Preserve the encrypted journal %q and select its original profile before retrying.\n", journal)
			}
		}
	}
	return 1
}
