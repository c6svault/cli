package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/remote"
)

type rootHolder interface {
	Status(string) (remote.VaultConnection, error)
	GiveUpRoot(context.Context, account.Profile, string, remote.CLIKeyOwner) error
}

// runVaultRemoveKey takes the vault root away from a CLI that an older release
// connected. It cannot be undone, so no other command does it on the way.
func runVaultRemoveKey(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, vault rootHolder, device remote.CLIKeyOwner) int {
	machineReadable := len(args) == 2 && args[1] == "--json"
	if len(args) == 0 || args[0] != "--yes" || (len(args) > 1 && !machineReadable) {
		fmt.Fprintln(stderr, "usage: c6s vault remove-key --yes [--json]")
		fmt.Fprintln(stderr, "This cannot be undone; see `c6s help vault remove-key`.")
		return 2
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	defer clear(token)
	connection, err := vault.Status(profile.ID)
	if err == nil && !connection.Connected {
		err = remote.ErrNotRegistered
	}
	removed := false
	if err == nil && !connection.Rootless {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err = vault.GiveUpRoot(ctx, profile, string(token), device); err == nil {
			removed = true
			connection, err = vault.Status(profile.ID)
		}
	}
	if err != nil {
		var rejection *remote.Rejection
		if errors.As(err, &rejection) && rejection.StatusCode == 409 {
			fmt.Fprintln(stderr, "The vault key was not removed: no other trusted c6s app holds it. Open the c6s app on your iPhone or Mac first.")
			return 1
		}
		fmt.Fprintf(stderr, "vault key removal failed: %s\n", remoteDeviceError(err))
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, connection)
	}
	if !removed {
		fmt.Fprintln(stdout, "This CLI does not hold your vault key")
		return 0
	}
	fmt.Fprintln(stdout, "This CLI no longer holds your vault key")
	fmt.Fprintln(stdout, "Open the c6s app on your iPhone or Mac once, so this CLI can keep creating items and uploading files without approval")
	return 0
}
