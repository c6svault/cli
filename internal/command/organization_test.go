package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
)

const commandPersonalOrg = "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
const commandTeamOrg = "org_01ARZ3NDEKTSV4RRFFQ69G5FAW"

var (
	organizationFixtureCreated = time.Date(2026, 10, 6, 9, 30, 0, 123000000, time.FixedZone("fixture", 9*60*60))
	organizationFixtureUpdated = time.Date(2026, 10, 7, 10, 45, 0, 0, time.FixedZone("fixture", 9*60*60))
)

type fakeOrganizationReader struct {
	calls int
	check func(account.Profile, string, string)
	err   error
}

func (s *fakeOrganizationReader) List(_ context.Context, profile account.Profile, token string) ([]remote.OrganizationSummary, error) {
	s.calls++
	if s.check != nil {
		s.check(profile, token, "")
	}
	if s.err != nil {
		return nil, s.err
	}
	return []remote.OrganizationSummary{{ID: commandTeamOrg, Kind: "team", Name: "Team\n\x1b[31m", Role: "member", CreatedAt: organizationFixtureCreated, UpdatedAt: organizationFixtureUpdated}}, nil
}

func (s *fakeOrganizationReader) Members(_ context.Context, profile account.Profile, token, target string) ([]remote.OrganizationMembership, error) {
	s.calls++
	if s.check != nil {
		s.check(profile, token, target)
	}
	if s.err != nil {
		return nil, s.err
	}
	return []remote.OrganizationMembership{{OrganizationID: target, UserID: profile.UserID, Role: "member", CreatedAt: organizationFixtureCreated, UpdatedAt: organizationFixtureUpdated}}, nil
}

func TestOrganizationSyntaxAndHelpBeforeProfileAccess(t *testing.T) {
	for _, test := range []struct {
		args []string
		code int
	}{
		{[]string{"org"}, 0},
		{[]string{"org", "members"}, 0},
		{[]string{"org", "list", "--help"}, 0},
		{[]string{"help", "org", "list"}, 0},
		{[]string{"org", "members", "list", "--help"}, 0},
		{[]string{"help", "org", "members", "list"}, 0},
		{[]string{"org", "create", "secret argument"}, 2},
		{[]string{"org", "members", "list", "../bad", "--json"}, 2},
		{[]string{"org", "list", "--json", "--json"}, 2},
		{[]string{"org", "members", "list", commandTeamOrg, "extra"}, 2},
	} {
		var stdout, stderr bytes.Buffer
		code := runWithProfilePath(test.args, strings.NewReader(""), &stdout, &stderr, "test", releasechannel.Stable,
			func(releasechannel.Channel) (string, error) {
				t.Fatal("syntax/help accessed account storage")
				return "", nil
			})
		if code != test.code || strings.Contains(stdout.String()+stderr.String(), "secret argument") || strings.Contains(stderr.String(), "../bad") {
			t.Fatalf("args %q code %d, stdout %q stderr %q", test.args, code, stdout.String(), stderr.String())
		}
		switch strings.Join(test.args, " ") {
		case "org list --help", "help org list":
			if !strings.Contains(stdout.String(), "server-verified Personal and Team organizations and roles") ||
				!strings.Contains(stdout.String(), "does not switch accounts or organizations") {
				t.Fatalf("organization list help omitted scope: %q", stdout.String())
			}
		case "org members list --help", "help org members list":
			if !strings.Contains(stdout.String(), "bounded, value-free memberships for the specified organization ID") ||
				!strings.Contains(stdout.String(), "Use `c6s org list` to find the ID.") ||
				!strings.Contains(stdout.String(), "The server checks access.") ||
				!strings.Contains(stdout.String(), "does not switch organizations") ||
				!strings.Contains(stdout.String(), "the Personal organization and credential scope are unchanged") {
				t.Fatalf("membership list help omitted scope: %q", stdout.String())
			}
		}
		if test.code != 0 && stdout.Len() != 0 {
			t.Fatal("syntax error wrote stdout")
		}
	}
}

func TestOrganizationReadsPinProfileAndPreservePersonalScope(t *testing.T) {
	path := t.TempDir() + "/accounts.json"
	profiles := account.NewFileStore(path)
	now := time.Now().UTC()
	selected, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", commandPersonalOrg, now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profiles.Upsert("https://c6s.example", "google", "other", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAW", commandTeamOrg, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	profiles.Select(selected.ID)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("A", 43)
	tokens := &organizationTokens{value: []byte(token)}
	for _, members := range []bool{false, true} {
		args := []string{"list", "--json"}
		if members {
			args = []string{"members", "list", commandTeamOrg, "--json"}
		}
		service := &fakeOrganizationReader{check: func(profile account.Profile, credential, target string) {
			if profile.ID != selected.ID || profile.OrganizationID != commandPersonalOrg || credential != token {
				t.Fatal("read changed selected account or Personal scope")
			}
			if members && target != commandTeamOrg {
				t.Fatal("wrong explicit organization")
			}
		}}
		var stdout, stderr bytes.Buffer
		code := runOrganization(args, &stdout, &stderr, profiles, tokens, service)
		if code != 0 || stderr.Len() != 0 || service.calls != 1 || !strings.Contains(stdout.String(), `"items":[`) || strings.Contains(stdout.String(), token) {
			t.Fatalf("read code %d stdout %q stderr %q", code, stdout.String(), stderr.String())
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("read changed profile metadata")
	}
	if tokens.sets != 0 || tokens.deletes != 0 {
		t.Fatal("read mutated credential store")
	}
	var stdout, stderr bytes.Buffer
	if code := runOrganization([]string{"list"}, &stdout, &stderr, profiles, tokens, &fakeOrganizationReader{}); code != 0 || strings.ContainsRune(stdout.String(), '\x1b') || !strings.Contains(stdout.String(), `\n`) {
		t.Fatal("human output did not quote unsafe name")
	}
}

func TestOrganizationHumanLifecycleMetadataMatchesJSON(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	now := time.Now().UTC()
	profile, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", commandPersonalOrg, now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	profiles.Select(profile.ID)
	tokens := &organizationTokens{value: []byte(strings.Repeat("A", 43))}
	for _, tc := range []struct {
		args   []string
		prefix string
	}{
		{[]string{"list"}, commandTeamOrg + "\tteam\tmember\t" + fmt.Sprintf("%q", "Team\n\x1b[31m")},
		{[]string{"members", "list", commandTeamOrg}, commandTeamOrg + "\t" + profile.UserID + "\tmember"},
	} {
		var stdout, stderr bytes.Buffer
		service := &fakeOrganizationReader{}
		if code := runOrganization(tc.args, &stdout, &stderr, profiles, tokens, service); code != 0 || stderr.Len() != 0 || service.calls != 1 {
			t.Fatalf("human read failed: %d %q", code, stderr.String())
		}
		want := tc.prefix + "\tcreated=2026-10-06T00:30:00.123Z\tupdated=2026-10-07T01:45:00Z\n"
		if stdout.String() != want {
			t.Fatalf("human lifecycle projection: got %q, want %q", stdout.String(), want)
		}
		stdout.Reset()
		stderr.Reset()
		args := append(append([]string{}, tc.args...), "--json")
		if code := runOrganization(args, &stdout, &stderr, profiles, tokens, service); code != 0 || stderr.Len() != 0 || service.calls != 2 {
			t.Fatalf("JSON read failed: %d %q", code, stderr.String())
		}
		var result struct {
			Items []struct {
				CreatedAt time.Time `json:"createdAt"`
				UpdatedAt time.Time `json:"updatedAt"`
			} `json:"items"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || len(result.Items) != 1 || !result.Items[0].CreatedAt.Equal(organizationFixtureCreated) || !result.Items[0].UpdatedAt.Equal(organizationFixtureUpdated) {
			t.Fatalf("JSON lifecycle projection changed: %v", err)
		}
	}
	if tokens.sets != 0 || tokens.deletes != 0 {
		t.Fatal("organization reads mutated credential store")
	}
}

type organizationTokens struct {
	value         []byte
	sets, deletes int
}

func (s *organizationTokens) Get(string) ([]byte, error) { return s.value, nil }
func (s *organizationTokens) Set(string, []byte) error   { s.sets++; return nil }
func (s *organizationTokens) Delete(string) error        { s.deletes++; return nil }
func (s *organizationTokens) Protection() string         { return "memory" }

func TestOrganizationReadErrorsAreRedacted(t *testing.T) {
	for _, err := range []error{errors.New("secret backend token"), &remote.Rejection{StatusCode: 403}, remote.ErrInvalidResponse, remote.ErrSessionExpired} {
		var stderr bytes.Buffer
		if code := writeOrganizationReadError(&stderr, true, err); code != 1 || !strings.Contains(stderr.String(), `"code"`) || strings.Contains(stderr.String(), "secret backend token") {
			t.Fatalf("unsafe error: %q", stderr.String())
		}
	}

	// Missing and forbidden organizations are indistinguishable to the caller.
	const unavailable = "organization metadata is unavailable to this account"
	for _, mode := range []struct {
		name string
		json bool
		want string
	}{
		{"human", false, unavailable + "\n"},
		{"json", true, `{"code":"organization_unavailable","message":"` + unavailable + `"}` + "\n"},
	} {
		t.Run("unavailable parity/"+mode.name, func(t *testing.T) {
			var forbidden, missing bytes.Buffer
			for _, tc := range []struct {
				stderr *bytes.Buffer
				status int
			}{
				{&forbidden, 403},
				{&missing, 404},
			} {
				err := &remote.Rejection{StatusCode: tc.status, Code: "private upstream diagnostic"}
				if code := writeOrganizationReadError(tc.stderr, mode.json, err); code != 1 {
					t.Fatalf("unexpected exit for status %d: %d", tc.status, code)
				}
				if tc.stderr.String() != mode.want {
					t.Fatalf("unexpected redacted diagnostic for status %d", tc.status)
				}
			}
			if !bytes.Equal(forbidden.Bytes(), missing.Bytes()) {
				t.Fatal("forbidden and missing diagnostics differ")
			}
		})
	}
}

type organizationRejectedWriter struct{}

func (organizationRejectedWriter) Write([]byte) (int, error) {
	return 0, errors.New("private output destination")
}

func TestOrganizationOutputFailureReturnsFailureWithoutLeakingWriterError(t *testing.T) {
	now := time.Now().UTC()
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	if _, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", commandPersonalOrg, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	tokens := &organizationTokens{value: []byte(strings.Repeat("A", 43))}
	for _, args := range [][]string{
		{"list"}, {"list", "--json"},
		{"members", "list", commandTeamOrg}, {"members", "list", commandTeamOrg, "--json"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			code := runOrganization(args, organizationRejectedWriter{}, &stderr, profiles, tokens, &fakeOrganizationReader{})
			if code != 1 || !strings.Contains(stderr.String(), "organization metadata could not be written") || strings.Contains(stderr.String(), "private output destination") {
				t.Fatalf("output failure code=%d stderr=%q", code, stderr.String())
			}
		})
	}
}

func TestOrganizationReadsReloadRefreshedExpiry(t *testing.T) {
	now := time.Now().UTC()
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", commandPersonalOrg, now.Add(-time.Minute), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	newExpiry := now.Add(time.Hour)
	tokens := expiryAdvancingTokens{profiles: profiles, profileID: profile.ID, expiresAt: newExpiry, value: []byte(strings.Repeat("A", 43))}
	service := &fakeOrganizationReader{check: func(current account.Profile, _, _ string) {
		if !current.ExpiresAt.Equal(newExpiry) || current.OrganizationID != commandPersonalOrg {
			t.Fatal("stale or rebound profile")
		}
	}}
	var stdout, stderr bytes.Buffer
	if code := runOrganization([]string{"list", "--json"}, &stdout, &stderr, profiles, tokens, service); code != 0 {
		t.Fatalf("refresh read failed: %q", stderr.String())
	}
}

type organizationListHTTP func(*http.Request) (*http.Response, error)

func (f organizationListHTTP) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestOrganizationListOverflowDiagnostic(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	now := time.Now().UTC()
	if _, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", commandPersonalOrg, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	rows := make([]string, 101)
	for i := range rows {
		rows[i] = fmt.Sprintf(`{"id":"org_%026d","kind":"team","name":"private fixture","role":"member","createdAt":"2026-09-01T00:00:00Z","updatedAt":"2026-09-01T00:00:00Z"}`, i)
	}
	const overflow = "the response exceeds the 100-organization limit for c6s org list"
	for _, tc := range []struct{ name, body, message string }{
		{"overflow", `{"items":[` + strings.Join(rows, ",") + `]}`, overflow},
		{"malformed", `{"items":[`, "the server returned invalid organization metadata"},
	} {
		for _, jsonMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/json=%t", tc.name, jsonMode), func(t *testing.T) {
				calls := 0
				service := remote.NewOrganizationServiceForTest(organizationListHTTP(func(r *http.Request) (*http.Response, error) {
					calls++
					if calls != 1 || r.Method != http.MethodGet || r.URL.String() != "https://c6s.example/v1/organizations" {
						t.Fatal("unexpected directory request")
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				}), time.Now)
				args := []string{"list"}
				want := tc.message + "\n"
				if jsonMode {
					args = append(args, "--json")
					want = `{"code":"invalid_organization_response","message":"` + tc.message + `"}` + "\n"
				}
				var stdout, stderr bytes.Buffer
				tokens := &organizationTokens{value: []byte(strings.Repeat("A", 43))}
				code := runOrganization(args, &stdout, &stderr, profiles, tokens, service)
				if code != 1 || calls != 1 || stdout.Len() != 0 || stderr.String() != want {
					t.Fatalf("exit %d, calls %d, stdout bytes %d, diagnostic matches: %t", code, calls, stdout.Len(), stderr.String() == want)
				}
			})
		}
	}
}

func TestOrganizationReadCancellation(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	now := time.Now().UTC()
	profile, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", commandPersonalOrg, now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	profiles.Select(profile.ID)
	for _, org := range []string{"", commandTeamOrg} {
		for _, machine := range []bool{false, true} {
			t.Run(fmt.Sprintf("members=%t/json=%t", org != "", machine), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				tokens := &organizationTokens{value: []byte(strings.Repeat("A", 43))}
				// The reader can finish successfully even as the caller interrupts it.
				service := &fakeOrganizationReader{check: func(_ account.Profile, _ string, _ string) { cancel() }}
				options := organizationOptions{organizationID: org, jsonOutput: machine}
				want := "organization metadata read canceled\n"
				if machine {
					want = `{"code":"organization_read_canceled","message":"organization metadata read canceled"}` + "\n"
				}
				for range 2 {
					var stdout, stderr bytes.Buffer
					code := readOrganization(ctx, options, &stdout, &stderr, profiles, tokens, service)
					if code != 1 || stdout.Len() != 0 || stderr.String() != want || service.calls != 1 {
						t.Fatal("cancellation published metadata, retried or lost the diagnostic")
					}
				}
			})
		}
	}
}
