package command

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/remote"
)

type expiryAdvancingTokens struct {
	profiles  *account.FileStore
	profileID string
	expiresAt time.Time
	value     []byte
}

func (s expiryAdvancingTokens) Get(string) ([]byte, error) {
	if _, err := s.profiles.UpdateExpiry(s.profileID, s.expiresAt, s.expiresAt.Add(-time.Hour)); err != nil {
		return nil, err
	}
	return append([]byte(nil), s.value...), nil
}
func (s expiryAdvancingTokens) Set(string, []byte) error { return nil }
func (s expiryAdvancingTokens) Delete(string) error      { return nil }
func (s expiryAdvancingTokens) Protection() string       { return "memory" }

type fakeCurrentAccount struct {
	current remote.CurrentAccount
	check   func(account.Profile, string)
}

func (s fakeCurrentAccount) Current(_ context.Context, profile account.Profile, token string) (remote.CurrentAccount, error) {
	if s.check != nil {
		s.check(profile, token)
	}
	return s.current, nil
}

func TestWhoAmIReloadsProfileAfterProactiveRefresh(t *testing.T) {
	now := time.Date(2026, 9, 2, 4, 0, 0, 0, time.UTC)
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert(
		"https://c6s.example", "google", "work", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		"org_01ARZ3NDEKTSV4RRFFQ69G5FAV", now.Add(-time.Minute), now.Add(-time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	newExpiry := now.Add(time.Hour)
	token := strings.Repeat("A", 43)
	tokens := expiryAdvancingTokens{profiles: profiles, profileID: profile.ID, expiresAt: newExpiry, value: []byte(token)}
	current := fakeCurrentAccount{
		current: remote.CurrentAccount{
			ID: profile.UserID, PersonalOrganizationID: profile.OrganizationID,
			State: "active", CreatedAt: now.Add(-24 * time.Hour),
		},
		check: func(received account.Profile, receivedToken string) {
			if !received.ExpiresAt.Equal(newExpiry) || receivedToken != token {
				t.Fatalf("profile = %#v, token length = %d", received, len(receivedToken))
			}
		},
	}
	var stdout, stderr bytes.Buffer
	code := runAccount(
		[]string{"whoami", "--json"}, &stdout, &stderr, profiles, tokens, account.NewLoginService(),
		nil, nil, current, "https://c6s.example",
	)
	if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), `"profile":"work"`) ||
		!strings.Contains(stdout.String(), `"automaticRenewal":true`) || strings.Contains(stdout.String(), token) {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
}

func TestCredentialErrorsDistinguishRetryFromEndedSession(t *testing.T) {
	for _, test := range []struct {
		name      string
		err       error
		want      string
		forbidden string
	}{
		{name: "transient", err: account.ErrSessionRefreshUnavailable, want: "check the network and retry", forbidden: "c6s login"},
		{name: "ended", err: account.ErrSessionRefreshRejected, want: "c6s login", forbidden: "check the network"},
		{name: "metadata", err: account.ErrSessionMetadataUnavailable, want: "new credential was preserved", forbidden: "c6s login"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			writeAuthenticatedProfileError(&output, &authenticatedProfileError{credential: true, err: test.err})
			if !strings.Contains(output.String(), test.want) || strings.Contains(output.String(), test.forbidden) {
				t.Fatalf("output = %q", output.String())
			}
		})
	}
	var output bytes.Buffer
	writeAuthenticatedProfileError(&output, &authenticatedProfileError{credential: true, err: errors.New("keychain denied")})
	if !strings.Contains(output.String(), "Keychain") {
		t.Fatalf("output = %q", output.String())
	}
}
