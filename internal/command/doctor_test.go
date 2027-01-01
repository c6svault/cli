package command

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/keystore"
	"github.com/c6svault/cli/internal/releasechannel"
)

func TestDoctorReportsLockedSSHWithoutAuthentication(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c6s")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	// This executable must never run; it would create a marker if executed.
	marker := filepath.Join(dir, "executed")
	if err := os.WriteFile(path, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	deps := doctorDependencies{
		executable: func() (string, error) { return path, nil },
		getenv: func(k string) string {
			if k == "PATH" {
				return dir + string(os.PathListSeparator) + dir
			}
			if k == "SSH_CONNECTION" {
				return "private-connection-details"
			}
			return ""
		},
		diagnose: func() keystore.Diagnostic {
			return keystore.Diagnostic{Backend: "macos_keychain", State: "locked", SessionKnown: true, TerminalAccess: true}
		},
	}
	if code := runDoctor([]string{"--json"}, &out, &stderr, "test", releasechannel.Stable, deps); code != 0 || stderr.Len() != 0 {
		t.Fatalf("code %d: %s", code, &stderr)
	}
	var report doctorOutput
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.AccountVerified || !report.SSH || report.CredentialStore.State != "locked" || len(report.PathCandidates) != 1 {
		t.Fatalf("report: %+v", report)
	}
	if strings.Contains(out.String(), "private-connection-details") {
		t.Fatal("printed SSH details")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("executed PATH candidate")
	}
	if !strings.Contains(out.String(), "advisory metadata") || !strings.Contains(out.String(), "instead of") && !strings.Contains(out.String(), "do not repeat") {
		t.Fatal("missing diagnostic-only and no-repeated-unlock guidance")
	}
	if strings.Contains(out.String(), "agent serve") || strings.Contains(out.String(), "C6S_CONNECTION") {
		t.Fatal("diagnostic prescribes withdrawn connector")
	}
}

func TestDoctorRejectsOptionsBeforeProbe(t *testing.T) {
	var out, stderr bytes.Buffer
	if got := runDoctor([]string{"--unlock"}, &out, &stderr, "test", releasechannel.Stable, doctorDependencies{}); got != 2 || out.Len() != 0 {
		t.Fatalf("code %d", got)
	}
}

func TestDoctorLinuxGuidanceNeverPrescribesAppleKeychain(t *testing.T) {
	for _, state := range []string{"locked", "unlocked", "missing", "unavailable"} {
		var out, stderr bytes.Buffer
		deps := doctorDependencies{
			executable: func() (string, error) { return "/synthetic/c6s-dev", nil },
			getenv:     func(string) string { return "" },
			diagnose:   func() keystore.Diagnostic { return keystore.Diagnostic{Backend: "linux_secret_service", State: state} },
		}
		if code := runDoctor([]string{"--json"}, &out, &stderr, "test", releasechannel.Dev, deps); code != 0 || stderr.Len() != 0 {
			t.Fatal("Linux diagnostic failed")
		}
		var report doctorOutput
		if json.Unmarshal(out.Bytes(), &report) != nil || report.AccountVerified {
			t.Fatal("Linux diagnostic verified an account")
		}
		if strings.Contains(out.String(), "Keychain") || strings.Contains(out.String(), "macOS") || !strings.Contains(out.String(), "plain session") || !strings.Contains(out.String(), "Secret Service") {
			t.Fatal("incorrect platform guidance")
		}
	}
}

func TestDoctorHelpDoesNotOpenProfiles(t *testing.T) {
	t.Setenv("HOME", t.TempDir()+"/absent")
	var out, stderr bytes.Buffer
	if got := Run([]string{"doctor", "--help"}, &out, &stderr, "test"); got != 0 || stderr.Len() != 0 || !strings.Contains(out.String(), "without reading credentials") {
		t.Fatalf("code %d: %s %s", got, &out, &stderr)
	}
}

func TestWithdrawnAgentCommandDoesNotOpenCredentials(t *testing.T) {
	for _, args := range [][]string{{"agent"}, {"agent", "status", "--json"}, {"agent", "serve", "--allow-session", "123"}, {"help", "agent"}} {
		var out, stderr bytes.Buffer
		if code := Run(args, &out, &stderr, "test"); code != 2 || out.Len() != 0 {
			t.Fatalf("withdrawn command unexpectedly available: %v, code %d", args, code)
		}
		if strings.Contains(stderr.String(), "keychain") || strings.Contains(stderr.String(), "run `c6s login`") {
			t.Fatal("unsupported command reached authentication")
		}
	}
}
