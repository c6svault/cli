//go:build windows

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/privatefile"
)

// Use the built native CLI over real stdio, including its job-owned CLI wrapper.
// Only an isolated synthetic profile and public metadata tools are exercised.
// This does not enroll a device, read Credential Manager items or contact a host.
func TestWindowsBuiltBinaryMCPUsesOnlyJSONRPCStdout(t *testing.T) {
	root := t.TempDir()
	binaryDirectory := filepath.Join(root, "Program Files & DEMO PREVIEW")
	if err := privatefile.MkdirAll(binaryDirectory); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(binaryDirectory, "c6s-dev.exe")
	// A fresh hosted compiler cache needs its own budget. Compilation must not
	// consume the much smaller protocol/EOF deadline exercised below.
	buildContext, buildCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer buildCancel()
	build := exec.CommandContext(buildContext, filepath.Join(runtime.GOROOT(), "bin", "go.exe"), "build", "-trimpath", "-ldflags", "-X main.version=windows-smoke -X main.channel=dev", "-o", executable, "./cmd/c6s")
	build.Dir = "../.."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("native smoke build: %v (context: %v): %s", err, buildContext.Err(), output)
	}
	buildCancel()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	appData := filepath.Join(root, "isolated-config")
	profilePath := filepath.Join(appData, "c6s-dev", "accounts.json")
	profiles := account.NewFileStore(profilePath)
	now := time.Now().UTC()
	profile, err := profiles.Upsert("https://synthetic.invalid", "google", "demo-preview", "usr_synthetic", "org_synthetic", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, executable, "--profile", profile.ID, "mcp")
	child.Env = append(os.Environ(), "APPDATA="+appData, "LOCALAPPDATA="+filepath.Join(root, "isolated-cache"))
	var diagnostics bytes.Buffer
	child.Stderr = &diagnostics
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		if child.ProcessState == nil {
			cancel()
			_ = child.Wait()
		}
	}()
	encoder, decoder := json.NewEncoder(stdin), json.NewDecoder(stdout)
	frames := []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": protocolVersion, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "DEMO PREVIEW", "version": "test"}}},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]any{}},
		{"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": map[string]any{}},
		{"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": map[string]any{"uri": "c6s://protocol/approval-v1"}},
		{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "c6s_get_capabilities", "arguments": map[string]any{}}},
	}
	for _, frame := range frames {
		if err = encoder.Encode(frame); err != nil {
			cancel()
			child.Wait()
			t.Fatal(err)
		}
		var response map[string]any
		if err = decoder.Decode(&response); err != nil {
			cancel()
			child.Wait()
			t.Fatal("stdout was not JSON-RPC", err)
		}
		if response["jsonrpc"] != "2.0" || response["id"] != float64(frame["id"].(int)) || response["error"] != nil {
			cancel()
			child.Wait()
			t.Fatal("invalid synthetic RPC response")
		}
		if frame["id"] == 2 && len(response["result"].(map[string]any)["tools"].([]any)) != 10 {
			t.Fatal("tool surface changed")
		}
		if frame["id"] == 5 {
			result := response["result"].(map[string]any)
			if result["isError"] == true || result["structuredContent"].(map[string]any)["version"] != "windows-smoke" {
				t.Fatal("native CLI wrapper failed")
			}
		}
	}
	stdin.Close()
	if err = child.Wait(); err != nil {
		t.Fatal("MCP did not exit cleanly on stdin close", err)
	}
	after, err := os.ReadFile(profilePath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("public MCP metadata changed profile state")
	}
	if !bytes.Contains(diagnostics.Bytes(), []byte("MCP stdio server closed")) {
		t.Fatal("MCP lifetime did not report closure")
	}
}
