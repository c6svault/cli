package account

import (
	"context"
	"errors"

	"github.com/c6svault/cli/internal/deviceidentity"
)

var ErrCredentialRemoval = errors.New("account credential could not be removed")
var ErrProfileRemoval = errors.New("account profile could not be removed")

type LogoutResult struct {
	Profile             Profile
	RevocationConfirmed bool
}

// Logout never renews a session. Reading or revoking its stored access token is
// best effort; only successful local deletion allows removing profile metadata.
// The refresh lock covers the read, remote attempt, and both local changes so a
// refresh already in flight cannot restore credentials after logout completes.
func (m Manager) Logout(ctx context.Context, login *LoginService) (LogoutResult, error) {
	unlock, err := m.Profiles.lockSession()
	if err != nil {
		return LogoutResult{}, err
	}
	defer unlock()
	profile, err := m.Profiles.resolveUnlocked("")
	if err != nil {
		return LogoutResult{}, err
	}
	result := LogoutResult{Profile: profile}
	data, readErr := readStoredCredential(m.Tokens, profile.ID)
	if readErr == nil {
		credential, decodeErr := decodeCredential(data)
		clear(data)
		if decodeErr == nil {
			result.RevocationConfirmed = login.Revoke(ctx, profile.Server, credential.AccessToken) == nil
		}
	}
	if err := m.Tokens.Delete(profile.ID); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
		return result, ErrCredentialRemoval
	}
	removed, err := m.Profiles.removeUnlocked(profile.ID)
	if err != nil {
		return result, ErrProfileRemoval
	}
	result.Profile = removed
	return result, nil
}
