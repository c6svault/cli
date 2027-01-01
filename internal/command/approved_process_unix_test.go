//go:build darwin || linux

package command

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/actionintent"
)

func TestApprovedProcessCancellationCompletesGroup(t *testing.T) {
	for _, test := range []struct {
		name, mode string
		pipes      bool
		wantGrace  bool
	}{
		{"cooperative descendant with closed pipes", "cooperative", false, false},
		{"ignoring descendant with closed pipes", "ignore", false, true},
		{"cooperative descendant with inherited pipes", "cooperative", true, false},
		{"ignoring descendant with inherited pipes", "ignore", true, true},
		{"ignoring leader and descendant", "ignore-all", true, true},
		{"leader exits before cancellation", "exit-before-cancel", true, true},
		{"stopped leader and descendant", "stop-all", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			bindings := processGroupBindings(root, test.mode, test.pipes)
			var stdout, stderr bytes.Buffer
			go func() {
				done <- runApprovedProcessWithGrace(ctx, processGroupFixture(), bindings, &stdout, &stderr, 250*time.Millisecond)
			}()
			leader := waitProcessFixturePID(t, root, "leader", cancel, done)
			descendant := waitProcessFixturePID(t, root, "descendant", cancel, done)
			// An unrelated isolated child must remain unaffected by all group signals.
			sentinel := exec.Command(os.Args[0], "-test.run=^TestApprovedProcessGroupHelper$")
			sentinel.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			sentinel.Env = replaceEnvironment(os.Environ(), map[string]string{"C6S_GROUP_ROLE": "sentinel"})
			if err := sentinel.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sentinel.Process.Kill(); _ = sentinel.Wait() })
			if pgid, err := syscall.Getpgid(leader); err != nil || pgid != leader || pgid == syscall.Getpgrp() {
				t.Fatalf("fixture group: pgid=%d error=%v", pgid, err)
			}
			if test.mode == "exit-before-cancel" {
				// Capture and verify the live leader before allowing it to exit.
				// Darwin getpgid cannot inspect a zombie, even while its PID is pinned.
				if err := os.WriteFile(filepath.Join(root, "release-leader"), []byte("exit"), 0600); err != nil {
					t.Fatal(err)
				}
				waitProcessFixtureFile(t, root, "leader-exiting", cancel, done)
				time.Sleep(40 * time.Millisecond)
			}
			if test.mode == "stop-all" {
				if err := syscall.Kill(-leader, syscall.SIGSTOP); err != nil {
					t.Fatal(err)
				}
			}
			started := time.Now()
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("group cancellation timed out")
			}
			elapsed := time.Since(started)
			if test.wantGrace && elapsed < 250*time.Millisecond {
				t.Fatalf("skipped termination grace: %s", elapsed)
			}
			if !test.wantGrace {
				if _, err := os.Stat(filepath.Join(root, "graceful")); err != nil {
					t.Fatalf("descendant cleanup missing: %v", err)
				}
				if test.pipes && !bytes.Contains(stdout.Bytes(), []byte("descendant cleaned")) {
					t.Fatal("graceful output was not drained")
				}
				if elapsed >= time.Second {
					t.Fatalf("cooperative cleanup delayed: %s", elapsed)
				}
			}
			if alive, err := approvedProcessGroupAlive(sentinel.Process.Pid); err != nil || !alive {
				t.Fatalf("unrelated group not alive: %v", err)
			}
			assertProcessFixtureInactive(t, root, descendant)
			if err := syscall.Kill(leader, 0); !errors.Is(err, syscall.ESRCH) {
				t.Fatalf("leader not reaped: %v", err)
			}
			t.Logf("group cleanup: %s", elapsed)
		})
	}
}

func TestApprovedProcessNormalExitPreservesStatusAndOutput(t *testing.T) {
	for _, code := range []int{0, 7} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			var output bytes.Buffer
			err := runApprovedProcess(context.Background(), processGroupFixture(), map[string]string{"C6S_GROUP_ROLE": "normal", "C6S_GROUP_EXIT": strconv.Itoa(code)}, &output, &output)
			if code == 0 && err != nil {
				t.Fatal(err)
			}
			if code != 0 {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != code {
					t.Fatalf("exit status: %v", err)
				}
			}
			if got := output.String(); got != "stdout\nstderr\n" {
				t.Fatalf("output: %q", got)
			}
		})
	}
}

func TestApprovedProcessNormalCompletionLeavesDescendantAlone(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runApprovedProcess(ctx, processGroupFixture(), processGroupBindings(root, "normal-background", false), io.Discard, io.Discard)
	}()
	descendant := waitProcessFixturePID(t, root, "descendant", cancel, done)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("normal completion blocked")
	}
	if err := os.WriteFile(filepath.Join(root, "ping"), []byte("probe"), 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(root, "pong")); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("normal completion changed background descendant %d", descendant)
}

func TestApprovedProcessPreCancelledDoesNotStartFixture(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := runApprovedProcess(ctx, processGroupFixture(), processGroupBindings(root, "ignore", false), io.Discard, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "leader")); !os.IsNotExist(err) {
		t.Fatalf("cancelled fixture started: %v", err)
	}
}

func TestApprovedProcessLaunchFailure(t *testing.T) {
	err := runApprovedProcess(context.Background(), actionintent.Process{Executable: filepath.Join(t.TempDir(), "absent")}, nil, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("launch succeeded")
	}
}

func processGroupFixture() actionintent.Process {
	return actionintent.Process{Executable: os.Args[0], Arguments: []string{"-test.run=^TestApprovedProcessGroupHelper$"}}
}

func processGroupBindings(root, mode string, pipes bool) map[string]string {
	return map[string]string{"C6S_GROUP_ROLE": "leader", "C6S_GROUP_ROOT": root, "C6S_GROUP_MODE": mode, "C6S_GROUP_PIPES": strconv.FormatBool(pipes)}
}

func waitProcessFixtureFile(t *testing.T, root, name string, cancel context.CancelFunc, done <-chan error) []byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(filepath.Join(root, name)); err == nil && len(data) > 0 {
			return data
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	t.Fatalf("fixture not ready: %s", name)
	return nil
}

func waitProcessFixturePID(t *testing.T, root, name string, cancel context.CancelFunc, done <-chan error) int {
	t.Helper()
	data := waitProcessFixtureFile(t, root, name, cancel, done)
	pid, err := strconv.Atoi(string(data))
	if err != nil || pid <= 1 {
		t.Fatalf("invalid fixture PID: %q", data)
	}
	// Capture an OS process handle while the fixture is live (a pidfd on Linux).
	// Group validation additionally guards fallback PID-based platforms.
	process, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	pgid, err := syscall.Getpgid(pid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer process.Release()
		if current, err := syscall.Getpgid(pid); err == nil && current == pgid && pgid != syscall.Getpgrp() {
			_ = process.Kill()
		}
	})
	return pid
}

func assertProcessFixtureInactive(t *testing.T, root string, pid int) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "ping"), []byte("probe after return"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(root, "pong")); !os.IsNotExist(err) {
		t.Fatalf("descendant %d ran after cancellation: %v", pid, err)
	}
}

// Helpers use only temporary files and synthetic environment, have their own
// expiry, and never call service APIs or load any user configuration.
func TestApprovedProcessGroupHelper(t *testing.T) {
	role := os.Getenv("C6S_GROUP_ROLE")
	if role == "" {
		return
	}
	// A safety net for a failing test or an interrupted parent, including children
	// that inherit no output descriptors. SIGKILL can still terminate stopped ones.
	time.AfterFunc(10*time.Second, func() { os.Exit(99) })
	root, mode := os.Getenv("C6S_GROUP_ROOT"), os.Getenv("C6S_GROUP_MODE")
	write := func(name, value string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0600); err != nil {
			os.Exit(70)
		}
	}
	if role == "large-output" {
		signal.Ignore(syscall.SIGPIPE)
		_, _ = os.Stdout.Write(make([]byte, 4<<20))
		os.Exit(0)
	}
	if role == "normal" {
		fmt.Fprintln(os.Stdout, "stdout")
		fmt.Fprintln(os.Stderr, "stderr")
		code, _ := strconv.Atoi(os.Getenv("C6S_GROUP_EXIT"))
		os.Exit(code)
	}
	if role == "sentinel" {
		for {
			time.Sleep(time.Second)
		}
	}
	terms := make(chan os.Signal, 1)
	signal.Notify(terms, syscall.SIGTERM)
	if role == "leader" {
		child := exec.Command(os.Args[0], "-test.run=^TestApprovedProcessGroupHelper$")
		child.Env = replaceEnvironment(os.Environ(), map[string]string{"C6S_GROUP_ROLE": "descendant"})
		if os.Getenv("C6S_GROUP_PIPES") == "true" {
			child.Stdout, child.Stderr = os.Stdout, os.Stderr
		}
		if err := child.Start(); err != nil {
			os.Exit(71)
		}
		write("leader", strconv.Itoa(os.Getpid()))
		for {
			if _, err := os.Stat(filepath.Join(root, "descendant")); err == nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if mode == "exit-before-cancel" || mode == "normal-background" {
			if mode == "exit-before-cancel" {
				for {
					if _, err := os.Stat(filepath.Join(root, "release-leader")); err == nil {
						break
					}
					time.Sleep(time.Millisecond)
				}
			}
			write("leader-exiting", "yes")
			os.Exit(0)
		}
		if mode == "ignore-all" {
			for {
				time.Sleep(time.Second)
			}
		}
		<-terms
		os.Exit(0)
	}
	if role != "descendant" {
		os.Exit(72)
	}
	write("descendant", strconv.Itoa(os.Getpid()))
	ticker := time.NewTicker(5 * time.Millisecond)
	for {
		select {
		case <-terms:
			if mode == "cooperative" {
				time.Sleep(60 * time.Millisecond)
				write("graceful", "yes")
				fmt.Fprintln(os.Stdout, "descendant cleaned")
				os.Exit(0)
			}
		case <-ticker.C:
			if _, err := os.Stat(filepath.Join(root, "ping")); err == nil {
				write("pong", "still running")
			}
		}
	}
}

func TestApprovedProcessOutputWriterFailureClosesPipe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	want := errors.New("synthetic writer failure")
	err := runApprovedProcess(ctx, processGroupFixture(), map[string]string{"C6S_GROUP_ROLE": "large-output"}, approvedProcessRejectWriter{want}, io.Discard)
	if !errors.Is(err, want) {
		t.Fatalf("output error = %v, want writer failure", err)
	}
}

type approvedProcessRejectWriter struct{ err error }

func (writer approvedProcessRejectWriter) Write([]byte) (int, error) { return 0, writer.err }

func TestApprovedProcessAcceptsNonComparableWriterValue(t *testing.T) {
	writer := struct{ io.Writer }{approvedProcessDiscardSlice{1}}
	err := runApprovedProcess(context.Background(), processGroupFixture(), map[string]string{"C6S_GROUP_ROLE": "normal"}, writer, writer)
	if err != nil {
		t.Fatal(err)
	}
}

type approvedProcessDiscardSlice []byte

func (approvedProcessDiscardSlice) Write(data []byte) (int, error) { return len(data), nil }

func TestApprovedProcessKnownOwnershipFailurePreventsSignals(t *testing.T) {
	command := exec.Command(os.Args[0], "-test.run=^TestApprovedProcessGroupHelper$")
	configureApprovedProcess(command)
	command.Env = replaceEnvironment(os.Environ(), map[string]string{"C6S_GROUP_ROLE": "sentinel"})
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	exited := make(chan error, 1)
	exited <- syscall.ECHILD
	if err := stopApprovedProcess(command, exited, false, time.Millisecond); !errors.Is(err, syscall.ECHILD) {
		t.Fatalf("error: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if alive, err := approvedProcessGroupAlive(command.Process.Pid); err != nil || !alive {
		t.Fatalf("unowned group not alive: %v", err)
	}
}
