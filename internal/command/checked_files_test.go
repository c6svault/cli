package command

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
)

// recordFiles does what request creation does.
func recordFiles(t *testing.T, intent *actionintent.Intent) {
	t.Helper()
	files, err := checkedFiles(intent.Process)
	if err != nil {
		t.Fatal(err)
	}
	intent.Process.Files = files
}

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestCheckedFilesFindsProgramsAndScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses #! lines and executable permissions")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) string { return filepath.Join(root, name) }
	writeTestFile(t, at("bin/node"), "synthetic node", 0o700)
	writeTestFile(t, at("bin/bash"), "synthetic bash", 0o700)
	writeTestFile(t, at("tool"), "#!"+at("bin/bash")+" -e\n", 0o700)
	writeTestFile(t, at("env-tool"), "#!/usr/bin/env -S node --flag\n", 0o700)
	writeTestFile(t, at("deploy.sh"), "true", 0o600)
	writeTestFile(t, at("sub/release"), "#!/bin/sh\n", 0o600)
	writeTestFile(t, at("plain"), "true", 0o600)
	writeTestFile(t, at("my release.sh"), "true", 0o600)
	writeTestFile(t, at("other/node"), "another node", 0o700)
	writeTestFile(t, at("data.sql"), "select 1", 0o600)
	t.Setenv("PATH", at("bin"))

	for name, tc := range map[string]struct {
		executable string
		arguments  []string
		want       []string
	}{
		"program alone":              {at("bin/node"), []string{"--version"}, []string{"bin/node"}},
		"script and its interpreter": {at("tool"), nil, []string{"tool", "bin/bash"}},
		"env in the #! line":         {at("env-tool"), nil, []string{"env-tool", "/usr/bin/env", "bin/node"}},
		"env as the program":         {"/usr/bin/env", []string{"A=b", "node", "./plain"}, []string{"/usr/bin/env", "bin/node", "plain"}},
		"script argument":            {at("bin/node"), []string{"--require=./deploy.sh", "deploy.sh", "missing.js"}, []string{"bin/node", "deploy.sh"}},
		"interpreted name":           {at("bin/bash"), []string{"-e", "plain", "data.sql"}, []string{"bin/bash", "plain"}},
		"data is left out":           {at("tool"), []string{"plain", "data.sql", "-f=data.sql"}, []string{"tool", "bin/bash"}},
		"shell text":                 {at("bin/bash"), []string{"-c", "./tool && (cd sub; ./release) > data.sql"}, []string{"bin/bash", "tool", "sub/release"}},
		"quoted path in shell text":  {at("bin/bash"), []string{"-c", `'./my release.sh' "a b" && ./my\ release.sh`}, []string{"bin/bash", "my release.sh"}},
		"sourced in shell text":      {at("bin/bash"), []string{"-c", ". ./plain; python3 data.sql"}, []string{"bin/bash", "plain", "data.sql"}},
		"shell text in shell text":   {at("bin/bash"), []string{"-c", "cd sub && sh -c './release now'"}, []string{"bin/bash", "sub/release"}},
		"env with its own PATH":      {"/usr/bin/env", []string{"PATH=other", "node"}, []string{"/usr/bin/env", "other/node"}},
		"text for another program":   {at("bin/node"), []string{"-e", "run ./deploy.sh now"}, []string{"bin/node"}},
	} {
		t.Run(name, func(t *testing.T) {
			files, err := checkedFiles(actionintent.Process{Executable: tc.executable, Arguments: tc.arguments, WorkingDirectory: root})
			if err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for _, file := range files {
				path := strings.TrimPrefix(file.Path, root+"/")
				got = append(got, path)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	if _, err := checkedFiles(actionintent.Process{Executable: at("missing")}); err == nil {
		t.Fatal("accepted a missing program")
	}
	if os.Getuid() != 0 {
		writeTestFile(t, at("unreadable"), "true", 0o300)
		if _, err := checkedFiles(actionintent.Process{Executable: at("unreadable")}); err == nil {
			t.Fatal("accepted a program that can't be read")
		}
	}
}

func TestChangedFilesStopTheRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	type run struct {
		root    string
		process *actionintent.Process
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, r run)
		runs   bool
	}{
		"unchanged":      {func(*testing.T, run) {}, true},
		"same content":   {func(t *testing.T, r run) { writeTestFile(t, filepath.Join(r.root, "deploy.sh"), "true\n", 0o600) }, true},
		"script edited":  {func(t *testing.T, r run) { writeTestFile(t, filepath.Join(r.root, "deploy.sh"), "false\n", 0o600) }, false},
		"script removed": {func(t *testing.T, r run) { _ = os.Remove(filepath.Join(r.root, "deploy.sh")) }, false},
		"program swapped": {func(t *testing.T, r run) {
			writeTestFile(t, filepath.Join(r.root, "shell"), "#!/bin/sh\nfalse\n", 0o700)
		}, false},
		"program removed":   {func(t *testing.T, r run) { _ = os.Remove(filepath.Join(r.root, "shell")) }, false},
		"no recorded files": {func(_ *testing.T, r run) { r.process.Files = nil }, false},
		"another script appears": {func(t *testing.T, r run) {
			writeTestFile(t, filepath.Join(r.root, "later.sh"), "true\n", 0o600)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "shell"), "#!/bin/sh\n. ./\"$1\"\n", 0o700)
			writeTestFile(t, filepath.Join(root, "deploy.sh"), "true\n", 0o600)
			intent, vault := syntheticInput()
			intent.Process.Executable, intent.Process.Arguments = filepath.Join(root, "shell"), []string{"deploy.sh", "later.sh"}
			intent.Process.WorkingDirectory = root
			recordFiles(t, &intent)
			tc.change(t, run{root, &intent.Process})
			request := remote.ActionRequest{ID: "req_synthetic", State: "approved", GrantState: "available", ExpiresAt: time.Now().Add(time.Minute)}
			actions := &lifecycleActions{value: "synthetic-value", requests: []remote.ActionRequest{request}, intents: map[string]actionintent.Intent{request.ID: intent}}
			var out, stderr bytes.Buffer
			code := executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions)
			if tc.runs {
				if code != 0 || actions.consumed != 1 || !strings.Contains(out.String(), `"exitCode":0`) {
					t.Fatalf("code=%d consumed=%d %s%s", code, actions.consumed, out.String(), stderr.String())
				}
				return
			}
			diagnostic, ok := actionintent.ParseInputError(stderr.Bytes())
			if code != 1 || actions.consumed != 0 || out.Len() != 0 || !ok || diagnostic.Code != "request_file_changed" {
				t.Fatalf("code=%d consumed=%d %s%s", code, actions.consumed, out.String(), stderr.String())
			}
		})
	}
}

// lateChange edits a script after the first check, when the sealed result is opened.
type lateChange struct {
	*lifecycleActions
	change func()
}

func (a lateChange) Forget(profile, id string) error {
	a.change()
	return a.lifecycleActions.Forget(profile, id)
}

func TestFileChangedAfterTheGrantStopsTheStart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	root := t.TempDir()
	script, marker := filepath.Join(root, "deploy.sh"), filepath.Join(root, "ran")
	writeTestFile(t, script, "true\n", 0o600)
	intent, vault := syntheticInput()
	intent.Process.Executable, intent.Process.Arguments = "/bin/sh", []string{script}
	recordFiles(t, &intent)
	request := remote.ActionRequest{ID: "req_synthetic", State: "approved", GrantState: "available", ExpiresAt: time.Now().Add(time.Minute)}
	actions := lateChange{&lifecycleActions{value: "synthetic-value", requests: []remote.ActionRequest{request}, intents: map[string]actionintent.Intent{request.ID: intent}},
		func() { writeTestFile(t, script, "touch '"+marker+"'\n", 0o600) }}
	var out, stderr bytes.Buffer
	code := executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions)
	if _, err := os.Stat(marker); code != 1 || err == nil || out.Len() != 0 || !strings.Contains(stderr.String(), "grant was consumed") {
		t.Fatalf("code=%d %s%s", code, out.String(), stderr.String())
	}
}
