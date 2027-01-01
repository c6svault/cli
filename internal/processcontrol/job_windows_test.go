//go:build windows

package processcontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsJobFixture(t *testing.T) {
	mode := os.Getenv("C6S_JOB_FIXTURE")
	if mode == "" {
		return
	}
	dir := os.Getenv("C6S_JOB_DIRECTORY")
	if mode == "both" {
		for i := 0; i < 1000; i++ {
			fmt.Fprintln(os.Stdout, "stdout-synthetic")
			fmt.Fprintln(os.Stderr, "stderr-synthetic")
		}
		os.Exit(0)
	}
	if mode == "argv" {
		_ = json.NewEncoder(os.Stdout).Encode(struct {
			Arguments []string
			Value     string
			Directory string
		}{os.Args[3:], os.Getenv("C6S_JOB_VALUE"), dir})
		os.Exit(0)
	}
	if mode == "parent" || mode == "exit" || mode == "cooperative" || mode == "child" {
		next := "child"
		if mode == "child" {
			next = "leaf"
		}
		child := exec.Command(os.Args[0], "-test.run=^TestWindowsJobFixture$")
		child.Env = append(os.Environ(), "C6S_JOB_FIXTURE="+next)
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if child.Start() != nil {
			os.Exit(3)
		}
	}
	if os.WriteFile(filepath.Join(dir, mode), []byte(strconv.Itoa(os.Getpid())), 0600) != nil {
		os.Exit(4)
	}
	if mode == "exit" {
		for {
			if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
				os.Exit(0)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if mode == "cooperative" {
		ctx, stop := NotifyContext(context.Background())
		defer stop()
		if os.WriteFile(filepath.Join(dir, "synthetic-private"), []byte("synthetic payload"), 0600) != nil {
			os.Exit(5)
		}
		_ = os.WriteFile(filepath.Join(dir, "ready"), nil, 0600)
		<-ctx.Done()
		_ = os.Remove(filepath.Join(dir, "synthetic-private"))
		_ = os.WriteFile(filepath.Join(dir, "cleaned"), nil, 0600)
		os.Exit(0)
	}
	for {
		time.Sleep(time.Second)
	}
}

func TestWindowsJobSharesCombinedOutputWriter(t *testing.T) {
	command := exec.Command(os.Args[0], "-test.run=^TestWindowsJobFixture$")
	command.Env = append(os.Environ(), "C6S_JOB_FIXTURE=both")
	var combined bytes.Buffer
	command.Stdout, command.Stderr = &combined, &combined
	if err := RunJob(context.Background(), command, 0, false); err != nil {
		t.Fatal(err)
	}
	if strings.Count(combined.String(), "stdout-synthetic\n") != 1000 || strings.Count(combined.String(), "stderr-synthetic\n") != 1000 {
		t.Fatal("combined output was corrupted")
	}
}

func waitFixture(t *testing.T, path string) []byte {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			return data
		}
		if err == nil && filepath.Base(path) == "ready" {
			return data
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("child fixture was not ready")
	return nil
}

func TestWindowsJobOwnsGrandchildrenAfterLeaderExitAndCancel(t *testing.T) {
	for _, mode := range []string{"parent", "exit", "cooperative"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsJobFixture$")
			cmd.Env = append(os.Environ(), "C6S_JOB_FIXTURE="+mode, "C6S_JOB_DIRECTORY="+dir)
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			done := make(chan error, 1)
			go func() { done <- RunJob(ctx, cmd, 100*time.Millisecond, mode == "cooperative") }()
			var handles []windows.Handle
			for _, name := range []string{mode, "child", "leaf"} {
				pid, err := strconv.Atoi(string(waitFixture(t, filepath.Join(dir, name))))
				if err != nil {
					t.Fatal("invalid fixture pid")
				}
				h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
				if err != nil {
					t.Fatal("open owned fixture", err)
				}
				handles = append(handles, h)
				defer windows.CloseHandle(h)
			}
			if mode == "exit" {
				if os.WriteFile(filepath.Join(dir, "release"), nil, 0600) != nil {
					t.Fatal("release fixture")
				}
			} else {
				if mode == "cooperative" {
					waitFixture(t, filepath.Join(dir, "ready"))
				}
				cancel()
			}
			select {
			case err := <-done:
				if mode == "exit" && err != nil {
					t.Fatal(err)
				}
				if mode != "exit" && !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation not preserved", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("job did not finish")
			}
			for _, h := range handles {
				result, err := windows.WaitForSingleObject(h, 2000)
				if err != nil || result != windows.WAIT_OBJECT_0 {
					t.Fatal("descendant survived owned job")
				}
			}
			if mode == "cooperative" {
				if _, err := os.Stat(filepath.Join(dir, "cleaned")); err != nil {
					t.Fatal("foreground cleanup did not run")
				}
				if _, err := os.Stat(filepath.Join(dir, "synthetic-private")); !os.IsNotExist(err) {
					t.Fatal("temporary input survived")
				}
			}
		})
	}
}

func TestWindowsJobArgvEnvironmentAndCreationFailure(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsJobFixture$", "--", "space and \"quote\"", `C:\synthetic\trailing\`, "$literal; & no shell")
	dir := t.TempDir()
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "C6S_JOB_FIXTURE=argv", "C6S_JOB_DIRECTORY="+dir, "C6S_JOB_VALUE=synthetic value")
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	if err := RunJob(context.Background(), cmd, time.Second, false); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Arguments []string
		Value     string
		Directory string
	}
	if json.Unmarshal(output.Bytes(), &result) != nil || strings.Join(result.Arguments, "\x00") != strings.Join(cmd.Args[3:], "\x00") || result.Value != "synthetic value" || result.Directory != dir {
		t.Fatal("argv/environment changed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	missing := exec.Command(filepath.Join(dir, "absent.exe"))
	if err := RunJob(ctx, missing, 0, false); !errors.Is(err, context.Canceled) || missing.Process != nil {
		t.Fatal("started after cancellation")
	}
	if err := RunJob(context.Background(), missing, 0, false); err == nil || missing.Process != nil {
		t.Fatal("creation failure did not close safely")
	}
}
