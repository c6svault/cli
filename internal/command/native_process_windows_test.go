//go:build windows

package command

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type admissionVault struct {
	inputVaultFixture
	t *testing.T
}

func TestWindowsStartupFailureReportsConsumedGrantWithoutProcessStart(t *testing.T) {
	intent, vault := syntheticInput()
	intent.Process.Executable = filepath.Join(t.TempDir(), "broken.exe")
	if err := os.WriteFile(intent.Process.Executable, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordFiles(t, &intent)
	request := remote.ActionRequest{ID: "req_synthetic", State: "approved", GrantState: "available", ExpiresAt: time.Now().Add(time.Minute)}
	actions := &lifecycleActions{intents: map[string]actionintent.Intent{request.ID: intent}, requests: []remote.ActionRequest{request}}
	var out, diagnostic bytes.Buffer
	if executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &diagnostic, account.Profile{}, "synthetic", vault, actions) != 0 {
		t.Fatal("structured execution result missing")
	}
	var result map[string]any
	if json.Unmarshal(out.Bytes(), &result) != nil || result["processStarted"] != false || result["grantConsumed"] != true || result["exitCode"] != float64(1) || actions.consumed != 1 {
		t.Fatal("startup status did not reflect actual boundaries")
	}
	out.Reset()
	if executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &diagnostic, account.Profile{}, "synthetic", vault, actions) != 1 || actions.consumed != 1 {
		t.Fatal("startup failure retried a consumed grant")
	}
}

func (v admissionVault) ItemMetadata(context.Context, account.Profile, string, []string) ([]typedvault.ItemMetadata, error) {
	v.t.Fatal("invalid Windows process read vault inputs")
	return nil, nil
}

func TestWindowsAdmissionFailsBeforeInputsAndGrant(t *testing.T) {
	changes := []func(*actionintent.Process){
		func(p *actionintent.Process) { p.Executable = "/usr/bin/true" },
		func(p *actionintent.Process) { p.Executable = "demo.exe" },
		func(p *actionintent.Process) { p.Executable = `C:\demo.cmd` },
		func(p *actionintent.Process) { p.Executable = `C:\demo.bat` },
		func(p *actionintent.Process) { p.Executable = `\\server\share\demo.exe` },
		func(p *actionintent.Process) { p.WorkingDirectory = "C:relative" },
		func(p *actionintent.Process) {
			p.Secrets = append(p.Secrets, actionintent.SecretReference{Environment: strings.ToLower(p.Secrets[0].Environment)})
		},
		func(p *actionintent.Process) { p.Secrets[0].Environment = "c6s_internal_cancel_pipe" },
		func(p *actionintent.Process) { p.Arguments = []string{strings.Repeat("x", 32768)} },
	}
	for i, change := range changes {
		intent, _ := syntheticInput()
		intent.Process.Executable = os.Args[0]
		change(&intent.Process)
		actions := &lifecycleActions{intents: map[string]actionintent.Intent{"req_synthetic": intent}, requests: []remote.ActionRequest{{ID: "req_synthetic", State: "approved", GrantState: "available", ExpiresAt: time.Now().Add(time.Minute)}}}
		var out, diagnostic bytes.Buffer
		if executeActionRequest(context.Background(), []string{"req_synthetic", "--json"}, &out, &diagnostic, account.Profile{}, "synthetic", admissionVault{t: t}, actions) != 1 || actions.consumed != 0 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "native_process_unsupported") {
			t.Fatalf("admission case %d crossed authorization boundary", i)
		}
	}
	values := replaceEnvironment([]string{"path=synthetic-old", "PATH=second-old", "OTHER=kept"}, map[string]string{"Path": "synthetic-new"})
	count := 0
	for _, entry := range values {
		if strings.HasPrefix(strings.ToUpper(entry), "PATH=") {
			count++
			if entry != "Path=synthetic-new" {
				t.Fatal("ambient case variant survived")
			}
		}
	}
	if count != 1 {
		t.Fatal("environment destination duplicated")
	}
}
