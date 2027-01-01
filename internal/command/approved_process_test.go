package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/actionintent"
)

func TestApprovedProcessWorkingDirectoryEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("PWD tracks the working directory only on POSIX platforms")
	}
	callerDirectory := t.TempDir()
	approvedDirectory := t.TempDir()
	for directory, value := range map[string]string{
		callerDirectory:   "caller",
		approvedDirectory: "approved",
	} {
		if err := os.WriteFile(filepath.Join(directory, "synthetic-config"), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(callerDirectory)
	t.Setenv("PWD", callerDirectory)
	t.Setenv("C6S_TEST_APPROVED_PROCESS_INHERITED", "inherited fixture")
	t.Setenv("C6S_TEST_APPROVED_PROCESS_REPLACED", "caller fixture")
	arguments := []string{"-test.run=^TestApprovedProcessEnvironmentHelper$", "--", "argument with spaces", "$PWD; no shell expansion"}
	for _, test := range []struct {
		name           string
		directory      string
		unsetCallerPWD bool
		overridePWD    bool
		wantCWDConfig  string
		wantPWD        string
		wantPWDConfig  string
	}{
		{name: "approved directory", directory: approvedDirectory, wantCWDConfig: "approved", wantPWD: approvedDirectory, wantPWDConfig: "approved"},
		{name: "omitted directory", wantCWDConfig: "caller", wantPWD: callerDirectory, wantPWDConfig: "caller"},
		{name: "approved PWD binding", directory: approvedDirectory, overridePWD: true, wantCWDConfig: "approved", wantPWD: callerDirectory, wantPWDConfig: "caller"},
		{name: "missing inherited PWD", directory: approvedDirectory, unsetCallerPWD: true, wantCWDConfig: "approved", wantPWD: approvedDirectory, wantPWDConfig: "approved"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.unsetCallerPWD {
				t.Setenv("PWD", "")
				if err := os.Unsetenv("PWD"); err != nil {
					t.Fatal(err)
				}
			}
			bindings := map[string]string{
				"C6S_TEST_APPROVED_PROCESS_ENVIRONMENT": "1",
				"C6S_TEST_APPROVED_PROCESS_REPLACED":    "approved fixture",
			}
			if test.overridePWD {
				bindings["PWD"] = test.wantPWD
			}
			var stdout, stderr bytes.Buffer
			err := runApprovedProcess(context.Background(), actionintent.Process{
				Executable:       os.Args[0],
				Arguments:        arguments,
				WorkingDirectory: test.directory,
			}, bindings, &stdout, &stderr)
			if err != nil {
				t.Fatalf("synthetic child failed: %v; stderr: %s", err, &stderr)
			}
			var got approvedProcessEnvironment
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("decode synthetic child output: %v", err)
			}
			want := approvedProcessEnvironment{
				CWDConfig: test.wantCWDConfig,
				PWD:       test.wantPWD,
				PWDConfig: test.wantPWDConfig,
				Inherited: "inherited fixture",
				Replaced:  "approved fixture",
				Arguments: arguments,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("synthetic child environment = %#v, want %#v", got, want)
			}
		})
	}
}

type approvedProcessEnvironment struct {
	CWDConfig string
	PWD       string
	PWDConfig string
	Inherited string
	Replaced  string
	Arguments []string
}

func TestApprovedProcessEnvironmentHelper(t *testing.T) {
	if os.Getenv("C6S_TEST_APPROVED_PROCESS_ENVIRONMENT") != "1" {
		return
	}
	cwdConfig, err := os.ReadFile("synthetic-config")
	if err != nil {
		t.Fatal(err)
	}
	pwd := os.Getenv("PWD")
	pwdConfig, err := os.ReadFile(filepath.Join(pwd, "synthetic-config"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(approvedProcessEnvironment{
		CWDConfig: string(cwdConfig),
		PWD:       pwd,
		PWDConfig: string(pwdConfig),
		Inherited: os.Getenv("C6S_TEST_APPROVED_PROCESS_INHERITED"),
		Replaced:  os.Getenv("C6S_TEST_APPROVED_PROCESS_REPLACED"),
		Arguments: os.Args[1:],
	}); err != nil {
		t.Fatal(err)
	}
	os.Exit(0)
}

func TestApprovedProcessRunsWithoutImplicitDeadline(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if _, ok := ctx.Deadline(); ok {
		t.Fatal("background execution context unexpectedly has a deadline")
	}
	err := runApprovedProcess(ctx, actionintent.Process{
		Executable: os.Args[0],
		Arguments:  []string{"-test.run=TestApprovedProcessHelper"},
	}, map[string]string{"C6S_TEST_APPROVED_PROCESS_DELAY": "100ms"}, io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("approved process failed: %v", err)
	}
}

func TestApprovedProcessCancellationTerminatesPromptly(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	started := time.Now()
	err := runApprovedProcess(ctx, actionintent.Process{
		Executable: os.Args[0],
		Arguments:  []string{"-test.run=TestApprovedProcessHelper"},
	}, map[string]string{"C6S_TEST_APPROVED_PROCESS_DELAY": "30s"}, io.Discard, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled process error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("cancelled process took %s to terminate", elapsed)
	}
}

func TestApprovedProcessDoesNotStartAfterCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := runApprovedProcess(ctx, actionintent.Process{
		Executable: os.Args[0],
		Arguments:  []string{"-test.run=TestApprovedProcessHelper"},
	}, map[string]string{"C6S_TEST_APPROVED_PROCESS_DELAY": "30s"}, io.Discard, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled process error = %v", err)
	}
}

func TestApprovedProcessHelper(t *testing.T) {
	delayValue := os.Getenv("C6S_TEST_APPROVED_PROCESS_DELAY")
	if delayValue == "" {
		return
	}
	delay, err := time.ParseDuration(delayValue)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(delay)
}
