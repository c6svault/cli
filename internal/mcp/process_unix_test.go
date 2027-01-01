//go:build darwin || linux

package mcp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestCLIProcessAllowsNestedGroupCleanup(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	command := processHelperCommand("wrapper", directory)
	done := make(chan error, 1)
	go func() { done <- runCLIProcess(ctx, command) }()
	waitForFile(t, filepath.Join(directory, "ready"))
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nested process cleanup timed out")
	}
	for _, name := range []string{"child-stopped", "wrapper-cleaned"} {
		if _, err := os.Stat(filepath.Join(directory, name)); err != nil {
			t.Fatalf("missing graceful %s: %v", name, err)
		}
	}
}

func TestCLIProcessEscalatesUnresponsiveGroup(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	command := processHelperCommand("ignore", directory)
	done := make(chan error, 1)
	go func() { done <- runCLIProcessWithGrace(ctx, command, 100*time.Millisecond) }()
	waitForFile(t, filepath.Join(directory, "ready"))
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("unresponsive child was not reaped")
	}
	if command.ProcessState == nil || !command.ProcessState.Exited() && command.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("process state: %v", command.ProcessState)
	}
	if err := syscall.Kill(command.Process.Pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("child remains: %v", err)
	}
}

func TestCLIProcessDoesNotStartAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	command := processHelperCommand("ignore", t.TempDir())
	if err := runCLIProcess(ctx, command); !errors.Is(err, context.Canceled) {
		t.Fatalf("error: %v", err)
	}
	if command.Process != nil {
		t.Fatal("started a cancelled child")
	}
}

func processHelperCommand(mode, directory string) *exec.Cmd {
	command := exec.Command(os.Args[0], "-test.run=^TestCLIProcessHelper$")
	command.Env = append(os.Environ(), "C6S_MCP_TEST_PROCESS="+mode, "C6S_MCP_TEST_DIRECTORY="+directory)
	return command
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("helper readiness timed out: %s", filepath.Base(path))
}

// The synthetic wrapper models the request CLI's independent approved-process
// group. Both must observe graceful termination before the MCP call returns.
func TestCLIProcessHelper(t *testing.T) {
	mode := os.Getenv("C6S_MCP_TEST_PROCESS")
	if mode == "" {
		return
	}
	directory := os.Getenv("C6S_MCP_TEST_DIRECTORY")
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("synthetic"), 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	if mode == "ignore" {
		signal.Ignore(syscall.SIGTERM)
		write("ready")
		for {
			time.Sleep(time.Hour)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if mode == "child" {
		write("ready")
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond)
		write("child-stopped")
		return
	}
	child := processHelperCommand("child", directory)
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		os.Exit(2)
	}
	<-ctx.Done()
	_ = syscall.Kill(-child.Process.Pid, syscall.SIGTERM)
	if err := child.Wait(); err != nil {
		os.Exit(2)
	}
	write("wrapper-cleaned")
}
