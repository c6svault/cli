package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"

	"github.com/c6svault/cli/internal/releasechannel"
)

func TestExtractProfileSelectorPrecedenceAndBoundary(t *testing.T) {
	arguments, selector, err := extractProfileSelector(
		[]string{"request", "create", "--profile", "work", "--", "/bin/env", "--profile", "child"},
		"personal",
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"request", "create", "--", "/bin/env", "--profile", "child"}
	if selector != "work" || !reflect.DeepEqual(arguments, want) {
		t.Fatalf("arguments = %#v, selector = %q", arguments, selector)
	}
}

func TestExtractProfileSelectorUsesEnvironmentAndRejectsDuplicates(t *testing.T) {
	arguments, selector, err := extractProfileSelector([]string{"item", "list"}, " work ")
	if err != nil || selector != "work" || !reflect.DeepEqual(arguments, []string{"item", "list"}) {
		t.Fatalf("arguments = %#v, selector = %q, error = %v", arguments, selector, err)
	}
	if _, _, err := extractProfileSelector([]string{"--profile=work", "item", "list", "--profile", "personal"}, ""); err == nil {
		t.Fatal("duplicate profile selectors were accepted")
	}
}

func TestExtractProfileSelectorRejectsMissingValues(t *testing.T) {
	for _, args := range [][]string{
		{"vault", "init", "--profile"},
		{"vault", "init", "--profile", ""},
		{"vault", "init", "--profile", " \t "},
		{"vault", "init", "--profile="},
		{"vault", "init", "--profile= \t "},
		{"vault", "init", "--profile", "--help"},
		{"--profile", "--help", "vault", "init"},
		{"vault", "--profile", "-h", "init"},
		{"vault", "init", "--profile", "--json"},
		{"vault", "init", "--profile", "--unknown"},
		{"vault", "init", "--profile", "--"},
		{"vault", "init", "--profile", "-"},
		{"vault", "init", "--profile", " \t--help "},
		{"vault", "init", "--profile", "--profile=work"},
		{"--profile=work", "vault", "init", "--profile=personal"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			original := append([]string(nil), args...)
			arguments, selector, err := extractProfileSelector(args, "fallback")
			if err == nil || err.Error() != strings.TrimSpace(profileUsage) || arguments != nil || selector != "" {
				t.Fatalf("arguments=%q selector=%q error=%v", arguments, selector, err)
			}
			if !reflect.DeepEqual(args, original) {
				t.Fatal("profile extraction changed the input arguments")
			}
		})
	}
}

func TestExtractProfileSelectorPreservesLiteralValuesAndCommandArguments(t *testing.T) {
	for _, tc := range []struct {
		args        []string
		environment string
		selector    string
		want        []string
	}{
		{[]string{"--profile", "work-team", "vault", "init", "--json"}, "other", "work-team", []string{"vault", "init", "--json"}},
		{[]string{"vault", "--profile", " account_123 ", "init", "--json"}, "other", "account_123", []string{"vault", "init", "--json"}},
		{[]string{"vault", "init", "--json", "--profile", "work.team"}, "other", "work.team", []string{"vault", "init", "--json"}},
		{[]string{"vault", "init", "--profile=work-team", "--json"}, "other", "work-team", []string{"vault", "init", "--json"}},
		{[]string{"--profile=-name", "vault", "init"}, "other", "-name", []string{"vault", "init"}},
		{[]string{"vault", "--profile=--help", "init"}, "other", "--help", []string{"vault", "init"}},
		{[]string{"vault", "init", "--profile= - "}, "other", "-", []string{"vault", "init"}},
		{[]string{"vault", "init"}, " --help ", "--help", []string{"vault", "init"}},
		{[]string{"request", "create", "--", "/bin/example", "--profile", "--help", "--profile="}, "work", "work", []string{"request", "create", "--", "/bin/example", "--profile", "--help", "--profile="}},
		{[]string{"--profile=work", "request", "create", "--", "/bin/example", "--profile", "--json"}, "other", "work", []string{"request", "create", "--", "/bin/example", "--profile", "--json"}},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			original := append([]string(nil), tc.args...)
			arguments, selector, err := extractProfileSelector(tc.args, tc.environment)
			if err != nil || selector != tc.selector || !reflect.DeepEqual(arguments, tc.want) {
				t.Fatalf("arguments=%q selector=%q error=%v", arguments, selector, err)
			}
			if !reflect.DeepEqual(tc.args, original) {
				t.Fatal("profile extraction changed the input arguments")
			}
		})
	}
}

const profileUsage = "usage: c6s [--profile <name>] <command> [options]\n"

type profileInputProbe struct{ reads int }

func (p *profileInputProbe) Read([]byte) (int, error) {
	p.reads++
	return 0, io.EOF
}

func TestRunRejectsMissingProfileValueBeforeDispatch(t *testing.T) {
	// An unavailable configuration directory prevents any real vault/credential
	// access even if this regression returns. The dispatcher must report usage,
	// not a path or service failure. The input probe catches unexpected reads.
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "AppData", "C6S_PROFILE"} {
		t.Setenv(name, "")
	}
	for _, args := range [][]string{
		{"vault", "init", "--profile", "--help"},
		{"--profile", "--help", "vault", "init"},
		{"vault", "init", "--profile", "-h"},
		{"vault", "init", "--profile", "--json"},
		{"vault", "init", "--profile", "--unknown"},
		{"vault", "init", "--profile", "--"},
		{"vault", "init", "--profile"},
		{"import", "bitwarden", "--yes", "--profile", "--json"},
		{"mcp", "--profile", "--json"},
		{"vault", "verify", "--file", "unused", "--password-stdin", "--profile", "--json"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			input := &profileInputProbe{}
			code := RunWithInput(args, input, &stdout, &stderr, "test")
			if code != 2 || stdout.Len() != 0 || stderr.String() != profileUsage || input.reads != 0 {
				t.Fatalf("code=%d stdout=%q stderr=%q inputReads=%d", code, stdout.String(), stderr.String(), input.reads)
			}
		})
	}
}

func TestRunRejectsMissingProfileValueBeforeResolvingProfiles(t *testing.T) {
	for _, args := range [][]string{
		{"mcp", "--profile", "--json"},
		{"logout", "--profile", "--json"},
		{"request", "execute", "synthetic", "--profile", "--json"},
		{"item", "list", "--remote", "--profile", "--json"},
	} {
		var stdout, stderr bytes.Buffer
		pathCalls := 0
		path := func(releasechannel.Channel) (string, error) {
			pathCalls++
			return "", errors.New("unexpected profile access")
		}
		code := runWithProfilePath(args, nil, &stdout, &stderr, "test", releasechannel.Stable, path)
		if code != 2 || stdout.Len() != 0 || stderr.String() != profileUsage || pathCalls != 0 {
			t.Fatalf("Run(%q): code=%d stdout=%q stderr=%q pathCalls=%d", args, code, stdout.String(), stderr.String(), pathCalls)
		}
	}
}

func TestRunPreservesProfileHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{
		{"vault", "init", "--help"},
		{"--profile", "work-team", "vault", "init", "--help"},
		{"vault", "--profile=--help", "init", "-h"},
		{"vault", "init", "--help", "--profile", "work"},
	} {
		var stdout, stderr bytes.Buffer
		code := RunWithInput(args, nil, &stdout, &stderr, "test")
		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "c6s vault init [--json]") {
			t.Fatalf("Run(%q): code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}
	for _, args := range [][]string{{"--profile=-name", "version"}, {"version", "--profile", "work-team"}} {
		var stdout, stderr bytes.Buffer
		code := RunWithInput(args, nil, &stdout, &stderr, "test")
		if code != 0 || stdout.String() != "c6s test\n" || stderr.Len() != 0 {
			t.Fatalf("Run(%q): code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}
}

func TestBareProfileAndHelpDoNotOpenAccounts(t *testing.T) {
	t.Setenv("C6S_PROFILE", "")
	var expected string
	for _, args := range [][]string{{"profile", "--help"}, {"profile"}, {"help", "profile"}} {
		var stdout, stderr bytes.Buffer
		code := runWithProfilePath(args, nil, &stdout, &stderr, "test", releasechannel.Stable, func(releasechannel.Channel) (string, error) {
			t.Fatal("profile help must not resolve an account path")
			return "", errors.New("unexpected account access")
		})
		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "c6s profile <command>") {
			t.Fatalf("Run(%q): code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
		if expected == "" {
			expected = stdout.String()
		} else if stdout.String() != expected {
			t.Fatalf("Run(%q): group help differs", args)
		}
	}
}

func TestProfileListIncludesStableSelector(t *testing.T) {
	t.Setenv("C6S_PROFILE", "")
	path := t.TempDir() + "/accounts.json"
	profiles := account.NewFileStore(path)
	now := time.Date(2026, 9, 2, 4, 0, 0, 0, time.UTC)
	first, err := profiles.Upsert("https://c6s.example", "google", "personal", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := profiles.Upsert("https://c6s.example", "apple", "work", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAW", "org_01ARZ3NDEKTSV4RRFFQ69G5FAW", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profiles.SetDefault(first.ID); err != nil {
		t.Fatal(err)
	}
	resolvePath := func(releasechannel.Channel) (string, error) { return path, nil }
	for _, args := range [][]string{{"profile", "list"}, {"--profile", second.ID, "profile", "list"}} {
		var stdout, stderr bytes.Buffer
		if code := runWithProfilePath(args, nil, &stdout, &stderr, "test", releasechannel.Stable, resolvePath); code != 0 || stderr.Len() != 0 {
			t.Fatalf("Run(%q): code=%d stderr=%q", args, code, stderr.String())
		}
		lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "* personal") || !strings.HasPrefix(lines[1], "  work") ||
			!strings.Contains(lines[0], fmt.Sprintf("profile=%q", first.ID)) || !strings.Contains(lines[1], fmt.Sprintf("profile=%q", second.ID)) ||
			!strings.Contains(lines[0], first.UserID) || !strings.Contains(lines[1], second.UserID) {
			t.Fatal("profile list did not preserve the stored default and expose the stable selectors")
		}
	}
	var stdout, stderr bytes.Buffer
	if code := runWithProfilePath([]string{"profile", "list", "--json"}, nil, &stdout, &stderr, "test", releasechannel.Stable, resolvePath); code != 0 || stderr.Len() != 0 {
		t.Fatalf("JSON profile list: code=%d stderr=%q", code, stderr.String())
	}
	var document account.Document
	if err := json.Unmarshal(stdout.Bytes(), &document); err != nil || document.DefaultProfileID != first.ID ||
		len(document.Profiles) != 2 || document.Profiles[0].ID != first.ID || document.Profiles[1].ID != second.ID {
		t.Fatal("profile list JSON contract changed")
	}
}

func TestProfileDefaultMissingStateReportsAccurately(t *testing.T) {
	t.Setenv("C6S_PROFILE", "")
	path := t.TempDir() + "/accounts.json"
	profiles := account.NewFileStore(path)
	resolvePath := func(releasechannel.Channel) (string, error) { return path, nil }
	check := func(want string) {
		t.Helper()
		for _, args := range [][]string{{"profile", "default"}, {"profile", "default", "--json"}} {
			var stdout, stderr bytes.Buffer
			if code := runWithProfilePath(args, nil, &stdout, &stderr, "test", releasechannel.Stable, resolvePath); code != 1 || stdout.Len() != 0 || strings.TrimSpace(stderr.String()) != want {
				t.Fatalf("Run(%q): code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
			}
		}
	}
	check("no account is configured; run `c6s login`")
	now := time.Date(2026, 9, 2, 4, 0, 0, 0, time.UTC)
	if _, err := profiles.Upsert("https://c6s.example", "google", "personal", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	document, err := profiles.List()
	if err != nil {
		t.Fatal(err)
	}
	document.DefaultProfileID = ""
	if err := profiles.Save(document); err != nil {
		t.Fatal(err)
	}
	check("no default profile is configured; run `c6s profile default set <name>`")
	if after, err := profiles.List(); err != nil || after.DefaultProfileID != "" || len(after.Profiles) != 1 {
		t.Fatal("reading the stored default must not change local profile metadata")
	}
}
