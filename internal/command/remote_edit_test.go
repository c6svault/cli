package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/typedvault"
)

type remoteEditService struct {
	items   []typedvault.Item
	reads   int
	puts    []typedvault.Item
	readErr error
	putErr  error
}

func (s *remoteEditService) Items(context.Context, account.Profile, string, ...string) ([]typedvault.Item, error) {
	s.reads++
	return s.items, s.readErr
}
func (s *remoteEditService) Put(_ context.Context, _ account.Profile, _ string, item typedvault.Item) error {
	s.puts = append(s.puts, item)
	return s.putErr
}
func (*remoteEditService) Delete(context.Context, account.Profile, string, string, uint64) error {
	return errors.New("unexpected delete")
}

func remoteEditFixture() typedvault.Item {
	item := remotePolicyFixture()
	index := 4
	item.SortIndex, item.Favorite = &index, true
	item.Sections[0].Title = "Credentials"
	item.Sections[0].Fields = append(item.Sections[0].Fields,
		typedvault.Field{ID: "fld_group", Label: "Group", Kind: "text", Sensitivity: "protected", AgentPolicy: "never_agent", Role: "item_group", Value: "Builds"},
		typedvault.Field{ID: "fld_otp", Label: "Code", Kind: "totp_seed", Sensitivity: "secret", AgentPolicy: "never_agent", OTPCodePolicy: "allow_read", Value: "synthetic-seed-value"},
		typedvault.Field{ID: "fld_token", Label: "Token", Kind: "concealed", Sensitivity: "secret", AgentPolicy: "approved_injection", Value: "synthetic-token-value"},
	)
	return item
}

func runRemoteEditFixture(t *testing.T, service *remoteEditService, args []string) (int, string, string) {
	t.Helper()
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := profiles.Upsert("https://c6s.example", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic-session-token")}}
	var stdout, stderr bytes.Buffer
	code := runRemoteItems(args, &stdout, &stderr, profiles, tokens, service)
	for _, value := range []string{"super-secret", "synthetic-seed-value", "synthetic-token-value", "synthetic-session-token", "private-provider-error"} {
		if strings.Contains(stdout.String()+stderr.String(), value) {
			t.Fatal("remote metadata edit exposed a protected value or provider body")
		}
	}
	return code, stdout.String(), stderr.String()
}

func TestRunRemoteItemEditPreservesState(t *testing.T) {
	for _, tc := range []struct {
		name, title, kind string
		options           []string
		writes            int
	}{
		{"title", "Shared build service", "certificate", []string{"--title", "  Shared build service  "}, 1},
		{"kind", "Signing", "api_credential", []string{"--kind", "api_credential"}, 1},
		{"combined", "Shared", "api_credential", []string{"--kind", "api_credential", "--title", "Shared"}, 1},
		{"unchanged", "Signing", "certificate", []string{"--title", " Signing ", "--kind", "certificate"}, 0},
		{"utf8-boundary", strings.Repeat("가", 85) + "a", "certificate", []string{"--title", strings.Repeat("가", 85) + "a"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := remoteEditFixture()
			encoded, err := json.Marshal(source)
			if err != nil {
				t.Fatal(err)
			}
			var expected typedvault.Item
			if err := json.Unmarshal(encoded, &expected); err != nil {
				t.Fatal(err)
			}
			expected.Title, expected.Kind = tc.title, tc.kind
			expected.Revision += uint64(tc.writes)
			service := &remoteEditService{items: []typedvault.Item{source}}
			args := append([]string{"edit", source.ID, "--remote", "--json"}, tc.options...)
			code, stdout, diagnostic := runRemoteEditFixture(t, service, args)
			if code != 0 || diagnostic != "" || service.reads != 1 || len(service.puts) != tc.writes {
				t.Fatalf("code=%d reads=%d writes=%d diagnostic=%q", code, service.reads, len(service.puts), diagnostic)
			}
			if tc.writes == 1 && !reflect.DeepEqual(service.puts[0], expected) {
				t.Fatal("edit changed unrelated field values, identity, order or policies")
			}
			var result typedvault.Summary
			if err := json.Unmarshal([]byte(stdout), &result); err != nil || result.Title != tc.title || result.Kind != tc.kind || result.Revision != expected.Revision {
				t.Fatalf("metadata result mismatch: error=%v", err)
			}
			unchanged, _ := json.Marshal(source)
			if !bytes.Equal(unchanged, encoded) {
				t.Fatal("source item mutated before compare-and-swap")
			}
		})
	}
}

func TestRunRemoteItemEditFailures(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		revision uint64
		readErr  error
		putErr   error
		writes   int
	}{
		{"missing", "itm_missing", 7, nil, nil, 0},
		{"overflow", "itm_remote", ^uint64(0), nil, nil, 0},
		{"conflict", "itm_remote", 7, nil, errors.New("private-provider-error"), 1},
		{"read", "itm_remote", 7, errors.New("private-provider-error"), nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := remoteEditFixture()
			source.Revision = tc.revision
			service := &remoteEditService{items: []typedvault.Item{source}, readErr: tc.readErr, putErr: tc.putErr}
			code, stdout, diagnostic := runRemoteEditFixture(t, service, []string{"edit", tc.id, "--remote", "--title", "Updated", "--json"})
			if code != 1 || stdout != "" || diagnostic == "" || len(service.puts) != tc.writes || service.reads != 1 {
				t.Fatalf("failure retried or wrote output: code=%d reads=%d writes=%d", code, service.reads, len(service.puts))
			}
		})
	}
}

func TestRunRemoteItemEditInvalidInputBeforeCredentials(t *testing.T) {
	cases := [][]string{
		{"edit"}, {"edit", "itm_remote"},
		{"edit", "", "--title", "Updated"},
		{"edit", "itm_remote", "--title"},
		{"edit", "itm_remote", "--title", ""},
		{"edit", "itm_remote", "--title", " \t "},
		{"edit", "itm_remote", "--title", strings.Repeat("x", 257)},
		{"edit", "itm_remote", "--title", strings.Repeat("가", 86)},
		{"edit", "itm_remote", "--title", string([]byte{0xff})},
		{"edit", "itm_remote", "--title", "One", "--title", "Two"},
		{"edit", "itm_remote", "--kind", "login", "--kind", "custom"},
		{"edit", "itm_remote", "--kind", ""},
		{"edit", "itm_remote", "--kind", strings.Repeat("x", 65)},
		{"edit", "itm_remote", "--kind", string([]byte{0xff})},
		{"edit", "itm_remote", "--favorite", "true"},
	}
	for index, args := range cases {
		var stdout, stderr bytes.Buffer
		// Nil dependencies would panic if malformed input reached credentials or I/O.
		if code := runRemoteItems(args, &stdout, &stderr, nil, nil, nil); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("case %d reached dependencies or returned success", index)
		}
	}
}
