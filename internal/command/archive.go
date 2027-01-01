package command

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/vaultarchive"
)

type archiveService interface {
	Status(string) (remote.VaultConnection, error)
	Archive(context.Context, account.Profile, string) (vaultarchive.Backup, error)
	PlanRestore(account.Profile, vaultarchive.Backup, string) (remote.RestorePlan, error)
	CheckRestore(context.Context, account.Profile, string, vaultarchive.Backup, string, remote.RestorePlan) (remote.RestoreProgress, error)
	ApplyRestore(context.Context, account.Profile, string, vaultarchive.Backup, string, remote.RestorePlan) (remote.RestoreProgress, error)
}

func runArchive(args []string, stdin io.Reader, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service archiveService) int {
	if len(args) == 0 {
		return 2
	}
	operation := args[0]
	machine, rest := takeFlag(args[1:], "--json")
	passwordStdin, rest := takeFlag(rest, "--password-stdin")
	remoteFlag, rest := takeFlag(rest, "--remote")
	yes, rest := takeFlag(rest, "--yes")
	out, rest, hasOut := takeOption(rest, "--out")
	file, rest, hasFile := takeOption(rest, "--file")
	into, rest, hasInto := takeOption(rest, "--into")
	journal, rest, hasJournal := takeOption(rest, "--journal")
	valid := len(rest) == 0 && passwordStdin
	switch operation {
	case "export":
		valid = valid && remoteFlag && hasOut && out != "-" && out != "" && !hasFile && !hasInto && !hasJournal && !yes
	case "verify":
		valid = valid && hasFile && !hasOut && !hasInto && !hasJournal && !yes && !remoteFlag
	case "import":
		valid = valid && remoteFlag && hasFile && hasInto && vaultarchive.ValidID(into, "vlt_") && !hasOut && (!yes || hasJournal) && (!hasJournal || journal != file)
	default:
		valid = false
	}
	if !valid {
		fmt.Fprintln(stderr, "usage: c6s vault export --remote --out <new-file> --password-stdin [--json]")
		fmt.Fprintln(stderr, "       c6s vault verify --file <archive> --password-stdin [--json]")
		fmt.Fprintln(stderr, "       c6s vault import --remote --file <archive> --into <vault-id> --password-stdin [--journal <file>] [--yes] [--json]")
		return 2
	}
	password, err := io.ReadAll(io.LimitReader(stdin, 1027))
	defer clear(password)
	password = stripOneFinalNewline(password)
	if err != nil || !vaultarchive.ValidPassword(password) {
		return archiveFailure(stderr, machine, "archive_password_invalid", "Read a unique 16–1024-byte UTF-8 archive password from stdin; never put it in arguments.", remote.RestoreProgress{})
	}
	var backup vaultarchive.Backup
	defer backup.Clear()
	digest := ""
	if operation != "export" {
		encrypted, err := vaultarchive.ReadFile(file)
		if err != nil {
			return archiveFailure(stderr, machine, "archive_invalid", "The archive could not be read safely.", remote.RestoreProgress{})
		}
		digest = vaultarchive.Digest(encrypted)
		plaintext, err := vaultarchive.Open(encrypted, password)
		if err != nil {
			return archiveFailure(stderr, machine, "archive_invalid", vaultarchive.ErrInvalid.Error(), remote.RestoreProgress{})
		}
		err = vaultarchive.Decode(plaintext, &backup)
		clear(plaintext)
		if err != nil || backup.Validate() != nil {
			return archiveFailure(stderr, machine, "archive_invalid", vaultarchive.ErrInvalid.Error(), remote.RestoreProgress{})
		}
		if operation == "verify" {
			return archiveSuccess(stdout, stderr, machine, operation, false, len(backup.Items), len(backup.Attachments), remote.RestoreProgress{})
		}
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machine)
		return 1
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx, timeoutCancel := context.WithTimeout(ctx, 30*time.Minute)
	defer timeoutCancel()
	if operation == "export" {
		if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
			return archiveFailure(stderr, machine, "archive_output_exists", "Choose a new output path; existing files are never replaced.", remote.RestoreProgress{})
		}
		if !machine {
			fmt.Fprintln(stderr, "Exporting the hosted Personal vault, including ready attachments. Unsynchronized local branches and account/recovery credentials are not included.")
		}
		backup, err = service.Archive(ctx, profile, string(token))
		if err != nil {
			return archiveServiceFailure(stderr, machine, err, remote.RestoreProgress{})
		}
		if err := sealArchiveFile(out, backup, password); err != nil {
			return archiveFailure(stderr, machine, "archive_write_failed", "Encrypted output could not be published; choose a new writable path. Existing data was not replaced.", remote.RestoreProgress{})
		}
		return archiveSuccess(stdout, stderr, machine, operation, false, len(backup.Items), len(backup.Attachments), remote.RestoreProgress{})
	}
	connection, err := service.Status(profile.ID)
	if err != nil || !connection.Connected || connection.VaultID != into {
		return archiveFailure(stderr, machine, "archive_destination_mismatch", "The selected profile is not connected to the exact --into vault. No restore was applied.", remote.RestoreProgress{})
	}
	var plan remote.RestorePlan
	journalExists := false
	if hasJournal {
		_, err := os.Lstat(journal)
		if err == nil {
			journalExists = true
			data, err := vaultarchive.ReadFile(journal)
			if err != nil {
				return archiveServiceFailure(stderr, machine, remote.ErrRestoreJournal, remote.RestoreProgress{})
			}
			plain, err := vaultarchive.Open(data, password)
			if err != nil {
				return archiveServiceFailure(stderr, machine, remote.ErrRestoreJournal, remote.RestoreProgress{})
			}
			err = vaultarchive.Decode(plain, &plan)
			clear(plain)
			if err != nil {
				return archiveServiceFailure(stderr, machine, remote.ErrRestoreJournal, remote.RestoreProgress{})
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return archiveServiceFailure(stderr, machine, remote.ErrRestoreJournal, remote.RestoreProgress{})
		}
	}
	if !journalExists {
		plan, err = service.PlanRestore(profile, backup, digest)
		if err != nil {
			return archiveServiceFailure(stderr, machine, err, remote.RestoreProgress{})
		}
	}
	progress, err := service.CheckRestore(ctx, profile, string(token), backup, digest, plan)
	if err != nil {
		return archiveServiceFailure(stderr, machine, err, progress)
	}
	if !yes {
		return archiveSuccess(stdout, stderr, machine, operation, true, len(backup.Items), len(backup.Attachments), progress)
	}
	if !journalExists {
		if err := sealArchiveFile(journal, plan, password); err != nil {
			return archiveFailure(stderr, machine, "archive_journal_write_failed", "The encrypted restore journal could not be published. No restore was applied.", progress)
		}
	}
	if !machine {
		fmt.Fprintln(stderr, "Restoring new item IDs only. Keep this encrypted journal to resume after interruption; existing data and tombstones are never overwritten.")
	}
	progress, err = service.ApplyRestore(ctx, profile, string(token), backup, digest, plan)
	if err != nil {
		return archiveServiceFailure(stderr, machine, err, progress)
	}
	verified, err := service.CheckRestore(ctx, profile, string(token), backup, digest, plan)
	if err != nil || verified.ExistingItems != len(backup.Items) || verified.ExistingAttachments != len(backup.Attachments) {
		return archiveFailure(stderr, machine, "archive_restore_unverified", "Restore writes were acknowledged, but final readback did not verify the complete archive. Keep the journal and retry; do not delete target data.", progress)
	}
	return archiveSuccess(stdout, stderr, machine, operation, false, len(backup.Items), len(backup.Attachments), progress)
}

func sealArchiveFile(path string, value any, password []byte) error {
	plain, err := json.Marshal(value)
	if err != nil {
		return vaultarchive.ErrInvalid
	}
	defer clear(plain)
	encrypted, err := vaultarchive.Seal(plain, password, rand.Reader)
	if err != nil {
		return err
	}
	return vaultarchive.WriteNew(path, encrypted)
}

func archiveSuccess(stdout, stderr io.Writer, machine bool, operation string, dryRun bool, items, attachments int, progress remote.RestoreProgress) int {
	if machine {
		return encodeDeviceResult(stdout, stderr, map[string]any{"operation": operation, "dryRun": dryRun, "items": items, "attachments": attachments, "progress": progress})
	}
	verb := map[string]string{"export": "Exported", "verify": "Verified", "import": "Restored"}[operation]
	if dryRun {
		verb = "Would restore"
	}
	if _, err := fmt.Fprintf(stdout, "%s %d items and %d attachments; no secret values were printed.\n", verb, items, attachments); err != nil {
		return archiveOutputFailure(stderr, operation, dryRun, progress)
	}
	if dryRun {
		if _, err := fmt.Fprintln(stdout, "No writes were made. Review the destination and counts, then re-run with --journal <new-file> --yes."); err != nil {
			return archiveOutputFailure(stderr, operation, dryRun, progress)
		}
	}
	return 0
}

func archiveOutputFailure(stderr io.Writer, operation string, dryRun bool, progress remote.RestoreProgress) int {
	message := "Archive result could not be written to stdout. "
	switch {
	case dryRun:
		message += "No restore was applied."
	case operation == "export":
		message += "The encrypted archive was published and was not removed."
	case operation == "verify":
		message += "The archive was verified; no restore was applied."
	case operation == "import":
		message += "Restore completed. Keep the encrypted journal and reuse it if retrying."
	}
	return archiveFailure(stderr, false, "archive_output_failed", message, progress)
}

func archiveFailure(stderr io.Writer, machine bool, code, message string, progress remote.RestoreProgress) int {
	if machine {
		_ = json.NewEncoder(stderr).Encode(map[string]any{"code": code, "message": message, "progress": progress})
	} else {
		fmt.Fprintf(stderr, "%s: %s (acknowledged: %d items, %d attachments)\n", code, message, progress.Items, progress.Attachments)
	}
	return 1
}

func archiveServiceFailure(stderr io.Writer, machine bool, err error, progress remote.RestoreProgress) int {
	switch {
	case errors.Is(err, remote.ErrArchiveChanged):
		return archiveFailure(stderr, machine, "archive_source_changed", err.Error(), progress)
	case errors.Is(err, remote.ErrRestoreConflict):
		return archiveFailure(stderr, machine, "archive_restore_conflict", err.Error()+"; preserve the original journal and do not delete target data", progress)
	case errors.Is(err, remote.ErrRestoreJournal):
		return archiveFailure(stderr, machine, "archive_journal_mismatch", err.Error(), progress)
	case errors.Is(err, vaultarchive.ErrInvalid):
		return archiveFailure(stderr, machine, "archive_invalid", err.Error(), progress)
	default:
		return archiveFailure(stderr, machine, "archive_operation_failed", "Archive operation stopped: "+remoteDeviceError(err)+". A failed response may have committed; keep and reuse the same journal for restore.", progress)
	}
}
