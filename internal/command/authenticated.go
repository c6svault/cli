package command

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
)

type authenticatedProfileError struct {
	credential bool
	err        error
}

func (e *authenticatedProfileError) Error() string { return e.err.Error() }
func (e *authenticatedProfileError) Unwrap() error { return e.err }

// loadAuthenticatedProfile reloads metadata after Get because Get may rotate the
// credential and atomically advance the access expiry in the profile file.
func loadAuthenticatedProfile(profiles *account.FileStore, tokens deviceidentity.Store) (account.Profile, []byte, error) {
	profile, err := profiles.Resolve("")
	if err != nil {
		return account.Profile{}, nil, &authenticatedProfileError{err: err}
	}
	credential, err := tokens.Get(profile.ID)
	if err != nil {
		return account.Profile{}, nil, &authenticatedProfileError{credential: true, err: err}
	}
	refreshed, err := profiles.Resolve(profile.ID)
	if err != nil {
		return account.Profile{}, nil, &authenticatedProfileError{err: err}
	}
	return refreshed, credential, nil
}

func writeAuthenticatedProfileError(stderr io.Writer, err error, jsonOutput ...bool) {
	machineReadable := len(jsonOutput) > 0 && jsonOutput[0]
	if writeCredentialStoreError(stderr, err, machineReadable) {
		return
	}
	var loadError *authenticatedProfileError
	if !errors.As(err, &loadError) || !loadError.credential {
		writeAuthenticationError(stderr, machineReadable, "account_profile_unavailable", accountError(err))
		return
	}
	switch {
	case errors.Is(err, account.ErrSessionMetadataUnavailable):
		writeAuthenticationError(stderr, machineReadable, "session_metadata_unavailable", "session renewed but local profile metadata could not be updated; the new credential was preserved. Check local profile storage and retry without logging out.")
	case errors.Is(err, account.ErrSessionRefreshExpired), errors.Is(err, account.ErrSessionRefreshRejected),
		errors.Is(err, deviceidentity.ErrNotFound):
		writeAuthenticationError(stderr, machineReadable, "session_ended", "session ended; run `c6s login` again")
	case errors.Is(err, account.ErrSessionRefreshUnavailable):
		writeAuthenticationError(stderr, machineReadable, "session_renewal_unavailable", "session renewal could not be verified; check the network and retry")
	default:
		writeAuthenticationError(stderr, machineReadable, "account_credential_unavailable", "account credential could not be read from Keychain; run `c6s doctor` and retry without resetting state")
	}
}

func writeAuthenticationError(stderr io.Writer, machineReadable bool, code, message string) {
	if machineReadable {
		_ = json.NewEncoder(stderr).Encode(map[string]string{"code": code, "message": message})
		return
	}
	fmt.Fprintln(stderr, message)
}
