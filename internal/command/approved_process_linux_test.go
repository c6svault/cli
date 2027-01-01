package command

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestApprovedProcessObservationFailureIsBounded(t *testing.T) {
	for _, failure := range []error{syscall.EPERM, syscall.EACCES, syscall.ENOSYS, syscall.ECHILD} {
		t.Run(failure.Error(), func(t *testing.T) {
			root := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			command := exec.Command(os.Args[0], "-test.run=^TestApprovedProcessGroupHelper$")
			configureApprovedProcess(command)
			command.Env = replaceEnvironment(os.Environ(), processGroupBindings(root, "ignore-all", false))
			command.Stdout, command.Stderr = io.Discard, io.Discard
			gate := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- runApprovedCommandObserved(ctx, command, 50*time.Millisecond, func(int) error { <-gate; return failure })
			}()
			leader := waitProcessFixturePID(t, root, "leader", cancel, done)
			descendant := waitProcessFixturePID(t, root, "descendant", cancel, done)
			close(gate)
			select {
			case err := <-done:
				if !errors.Is(err, failure) {
					t.Fatalf("error: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("failed observation blocked cleanup")
			}
			if errors.Is(failure, syscall.ECHILD) {
				if err := syscall.Kill(leader, 0); err != nil {
					t.Fatalf("uncertain leader signalled: %v", err)
				}
				if err := syscall.Kill(descendant, 0); err != nil {
					t.Fatalf("uncertain descendant signalled: %v", err)
				}
			} else {
				assertProcessFixtureInactive(t, root, descendant)
			}
		})
	}
}

func TestApprovedProcessObservationFailureJoinsOutputWriter(t *testing.T) {
	command := exec.Command(os.Args[0], "-test.run=^TestApprovedProcessGroupHelper$")
	configureApprovedProcess(command)
	command.Env = replaceEnvironment(os.Environ(), map[string]string{"C6S_GROUP_ROLE": "normal"})
	writer := &approvedProcessDelayedWriter{entered: make(chan struct{}), release: make(chan struct{})}
	command.Stdout, command.Stderr = writer, io.Discard
	done := make(chan error, 1)
	go func() {
		done <- runApprovedCommandObserved(context.Background(), command, time.Millisecond, func(int) error { <-writer.entered; return syscall.ECHILD })
	}()
	select {
	case <-writer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("writer not called")
	}
	select {
	case err := <-done:
		close(writer.release)
		t.Fatalf("returned while destination Write was active: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(writer.release)
	select {
	case err := <-done:
		if !errors.Is(err, syscall.ECHILD) {
			t.Fatalf("error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writer did not complete")
	}
}

type approvedProcessDelayedWriter struct {
	entered, release chan struct{}
	once             sync.Once
}

func (writer *approvedProcessDelayedWriter) Write(data []byte) (int, error) {
	writer.once.Do(func() { close(writer.entered) })
	<-writer.release
	return len(data), nil
}
