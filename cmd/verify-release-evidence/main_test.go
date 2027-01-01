package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/releaseevidence"
)

func TestRunSuccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		source string
	}{
		{"default source", []string{"-version", "v1.2.3", "-commit", "expected-commit", "release"}, "."},
		{"explicit source", []string{"-version", "v1.2.3", "-commit", "expected-commit", "-source-dir", "trusted source", "release"}, "trusted source"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			calls := 0
			verify := func(directory string, expected releaseevidence.Expected) error {
				calls++
				if directory != "release" {
					t.Errorf("directory = %q, want release", directory)
				}
				want := releaseevidence.Expected{Version: "v1.2.3", Commit: "expected-commit", SourceDirectory: tc.source}
				if expected != want {
					t.Errorf("expected identity = %#v, want %#v", expected, want)
				}
				return nil
			}
			if code := run(tc.args, &stdout, &stderr, verify); code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			if calls != 1 || stdout.String() != "c6s CLI release evidence verified\n" || stderr.Len() != 0 {
				t.Fatalf("calls = %d, stdout = %q, stderr = %q", calls, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunInvalidArgumentsAreClosed(t *testing.T) {
	valid := []string{"-version", "v1.2.3", "-commit", "expected-commit"}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no arguments", nil},
		{"no directory", valid},
		{"extra directory", append(append([]string{}, valid...), "release", "/private/extra")},
		{"missing version", []string{"-commit", "expected-commit", "release"}},
		{"missing commit", []string{"-version", "v1.2.3", "release"}},
		{"empty source", append(append([]string{}, valid...), "-source-dir", "", "release")},
		{"empty directory", append(append([]string{}, valid...), "")},
		{"unknown option", []string{"-private-token=do-not-print-this"}},
		{"missing option value", []string{"-source-dir"}},
		{"help", []string{"-h"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			called := false
			code := run(tc.args, &stdout, &stderr, func(string, releaseevidence.Expected) error {
				called = true
				return nil
			})
			if code != 2 || called || stdout.Len() != 0 || stderr.String() != failureMessage+"\n" {
				t.Fatalf("exit = %d, called = %t, stdout = %q, stderr = %q", code, called, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunVerificationFailureIsClosed(t *testing.T) {
	const marker = "private-value-do-not-print"
	var stdout, stderr bytes.Buffer
	args := []string{"-version", marker, "-commit", marker, "-source-dir", "/private/" + marker, "/private/release/" + marker}
	code := run(args, &stdout, &stderr, func(string, releaseevidence.Expected) error {
		return errors.New("cannot read /private/" + marker + ": artifact contains " + marker + "\nsecond line")
	})
	if code != 1 || stdout.Len() != 0 || stderr.String() != failureMessage+"\n" {
		t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), marker) {
		t.Fatal("diagnostic exposed a caller or artifact value")
	}
}
