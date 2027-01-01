package command

import (
	"bytes"
	"strings"
	"testing"
)

func TestRequestHelpDoesNotRequireAnAccount(t *testing.T) {
	for _, args := range [][]string{{"request", "-h"}, {"request", "--help"}, {"help", "request"}} {
		var stdout, stderr bytes.Buffer
		if code := Run(args, &stdout, &stderr, "test"); code != 0 {
			t.Fatalf("Run(%q) code = %d, stderr = %q", args, code, stderr.String())
		}
		if stderr.Len() != 0 || !strings.Contains(stdout.String(), "c6s request <command>") {
			t.Fatalf("Run(%q) stdout = %q, stderr = %q", args, stdout.String(), stderr.String())
		}
	}
}

func TestLeafHelpUsesTheSpecificCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"request", "create", "--help"}, &stdout, &stderr, "test")
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "c6s request create --summary") || strings.Contains(stdout.String(), "no account") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestHelpFlagAfterArgumentSeparatorIsNotIntercepted(t *testing.T) {
	var stdout, stderr bytes.Buffer
	handled, _ := handleHelp([]string{"request", "create", "--summary", "test", "--inject", "i:f:1:TOKEN", "--", "--help"}, &stdout, &stderr)
	if handled || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("help after -- was intercepted: stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
}

func TestEveryAdvertisedCommandHandlesHelpWithoutDependencies(t *testing.T) {
	for path := range helpSpecs {
		for _, flag := range []string{"-h", "--help"} {
			args := append(strings.Fields(path), flag)
			var stdout, stderr bytes.Buffer
			if code := Run(args, &stdout, &stderr, "test"); code != 0 || stdout.Len() == 0 || stderr.Len() != 0 {
				t.Errorf("Run(%q): code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
			}
		}
	}
}

func TestUnknownHelpTopicUsesStderr(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"help", "nope"}, &stdout, &stderr, "test"); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "unknown help topic") {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
}

func TestBareDeviceAndHelpShareCanonicalOutput(t *testing.T) {
	var bareOut, bareErr, helpOut, helpErr bytes.Buffer
	if code := Run([]string{"device"}, &bareOut, &bareErr, "test"); code != 0 {
		t.Fatalf("bare device code = %d, stderr = %q", code, bareErr.String())
	}
	if code := Run([]string{"device", "--help"}, &helpOut, &helpErr, "test"); code != 0 {
		t.Fatalf("device help code = %d, stderr = %q", code, helpErr.String())
	}
	if bareErr.Len() != 0 || helpErr.Len() != 0 || bareOut.String() != helpOut.String() {
		t.Fatalf("device help drifted: bare=%q help=%q", bareOut.String(), helpOut.String())
	}
	if strings.Contains(bareOut.String(), "--confirm") || !strings.Contains(bareOut.String(), "rename") || !strings.Contains(bareOut.String(), "list") {
		t.Fatalf("device help is stale: %q", bareOut.String())
	}
}

func TestDeviceListHelpDescribesBothFilters(t *testing.T) {
	for _, args := range [][]string{{"device", "list", "--help"}, {"help", "device", "list"}} {
		var stdout, stderr bytes.Buffer
		if code := Run(args, &stdout, &stderr, "test"); code != 0 || stderr.Len() != 0 {
			t.Fatalf("Run(%q): code=%d stderr=%q", args, code, stderr.String())
		}
		for _, line := range []string{"--state <state>      Filter by pending, trusted, or revoked", "--kind <kind>        Filter by ios, macos, windows, or cli registrations", "Both filters must match; cli is a registration kind, not a host operating system.", "--json               Print machine-readable JSON"} {
			if !strings.Contains(stdout.String(), line) {
				t.Errorf("Run(%q): missing %q in %q", args, line, stdout.String())
			}
		}
	}
}
