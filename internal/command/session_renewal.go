package command

import (
	"context"
	"errors"
	"net/http"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/keystore"
	"github.com/c6svault/cli/internal/remote"
)

// sessionRenewal keeps a command signed in while it waits. Renewing a session ends
// the previous access token at once, and any other c6s command can renew it, so a
// command that runs for minutes cannot rely on the token that it started with.
type sessionRenewal struct {
	profiles *account.FileStore
	tokens   deviceidentity.Store
	profile  account.Profile
	token    string
}

func newSessionRenewal(profiles *account.FileStore, tokens deviceidentity.Store, profile account.Profile, token string) *sessionRenewal {
	return &sessionRenewal{profiles: profiles, tokens: tokens, profile: profile, token: token}
}

// renew reads the stored session again, which also renews one that is about to end.
// It reports ErrSessionExpired when there is no newer session for the same account.
func (s *sessionRenewal) renew() error {
	credential, err := s.tokens.Get(s.profile.ID)
	if err != nil {
		var access *keystore.AccessError
		if errors.Is(err, account.ErrSessionRefreshUnavailable) || errors.Is(err, account.ErrSessionMetadataUnavailable) || errors.As(err, &access) {
			return err
		}
		return remote.ErrSessionExpired
	}
	defer clear(credential)
	profile, err := s.profiles.Resolve(s.profile.ID)
	if err != nil || profile.ID != s.profile.ID || profile.Server != s.profile.Server ||
		profile.UserID != s.profile.UserID || profile.OrganizationID != s.profile.OrganizationID ||
		string(credential) == s.token {
		return remote.ErrSessionExpired
	}
	s.profile, s.token = profile, string(credential)
	return nil
}

// withSession repeats a refused call once, and only with a newer session. The server
// checks the session before anything else, so a refused call has changed nothing.
func withSession[T any](s *sessionRenewal, call func(account.Profile, string) (T, error)) (T, error) {
	result, err := call(s.profile, s.token)
	if !sessionRefused(err) {
		return result, err
	}
	if err := s.renew(); err != nil {
		var none T
		return none, err
	}
	return call(s.profile, s.token)
}

func sessionRefused(err error) bool {
	rejected, ok := errors.AsType[*remote.Rejection](err)
	return errors.Is(err, remote.ErrSessionExpired) || ok && rejected.StatusCode == http.StatusUnauthorized
}

// renewingActions uses the session's current token in place of the caller's.
type renewingActions struct {
	remoteActionService
	session *sessionRenewal
}

func (a renewingActions) List(ctx context.Context, _ account.Profile, _, state string) ([]remote.ActionRequest, error) {
	return withSession(a.session, func(profile account.Profile, token string) ([]remote.ActionRequest, error) {
		return a.remoteActionService.List(ctx, profile, token, state)
	})
}

func (a renewingActions) Grant(ctx context.Context, _ account.Profile, _, requestID string) (remote.OneTimeGrant, error) {
	return withSession(a.session, func(profile account.Profile, token string) (remote.OneTimeGrant, error) {
		return a.remoteActionService.Grant(ctx, profile, token, requestID)
	})
}

func (a renewingActions) Consume(ctx context.Context, _ account.Profile, _, requestID, grantToken string) (remote.OneTimeGrant, error) {
	return withSession(a.session, func(profile account.Profile, token string) (remote.OneTimeGrant, error) {
		return a.remoteActionService.Consume(ctx, profile, token, requestID, grantToken)
	})
}

func (a renewingActions) ReadOTP(ctx context.Context, _ account.Profile, _, requestID, grantToken string) (remote.OneTimeGrant, error) {
	return withSession(a.session, func(profile account.Profile, token string) (remote.OneTimeGrant, error) {
		return a.remoteActionService.ReadOTP(ctx, profile, token, requestID, grantToken)
	})
}

// renewingVault covers the downloads between an approval and its process.
type renewingVault struct {
	connectedRemoteVault
	session *sessionRenewal
}

func (v renewingVault) DownloadAttachment(ctx context.Context, _ account.Profile, _ string, reference actionintent.AttachmentReference) (remote.EncryptedAttachment, error) {
	return withSession(v.session, func(profile account.Profile, token string) (remote.EncryptedAttachment, error) {
		return v.connectedRemoteVault.DownloadAttachment(ctx, profile, token, reference)
	})
}
