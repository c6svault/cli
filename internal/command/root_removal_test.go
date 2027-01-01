package command

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/remote"
)

type rootHolderStub struct {
	connection remote.VaultConnection
	err        error
	calls      int
}

func (s *rootHolderStub) Status(string) (remote.VaultConnection, error) { return s.connection, nil }
func (s *rootHolderStub) GiveUpRoot(context.Context, account.Profile, string, remote.CLIKeyOwner) error {
	s.calls++
	if s.err == nil {
		s.connection.Rootless = true
	}
	return s.err
}

func TestVaultRemoveKey(t *testing.T) {
	for name, tc := range map[string]struct {
		args     []string
		rootless bool
		err      error
		code     int
		calls    int
		output   string
	}{
		"needs --yes":       {nil, false, nil, 2, 0, "cannot be undone"},
		"only --json":       {[]string{"--json"}, false, nil, 2, 0, "usage"},
		"removed":           {[]string{"--yes"}, false, nil, 0, 1, "no longer holds your vault key"},
		"removed as JSON":   {[]string{"--yes", "--json"}, false, nil, 0, 1, `"rootless":true`},
		"already removed":   {[]string{"--yes"}, true, nil, 0, 0, "does not hold"},
		"no other holder":   {[]string{"--yes"}, false, &remote.Rejection{StatusCode: 409}, 1, 1, "no other trusted c6s app"},
		"server without it": {[]string{"--yes"}, false, &remote.Rejection{StatusCode: 405}, 1, 1, "HTTP 405"},
	} {
		t.Run(name, func(t *testing.T) {
			profiles, tokens := policyCommandAccounts(t)
			vault := &rootHolderStub{connection: remote.VaultConnection{Connected: true, Rootless: tc.rootless}, err: tc.err}
			var stdout, stderr bytes.Buffer
			code := runVaultRemoveKey(tc.args, &stdout, &stderr, profiles, tokens, vault, nil)
			if code != tc.code || vault.calls != tc.calls || !strings.Contains(stdout.String()+stderr.String(), tc.output) {
				t.Fatalf("code=%d calls=%d stdout=%q stderr=%q", code, vault.calls, stdout.String(), stderr.String())
			}
		})
	}
}
