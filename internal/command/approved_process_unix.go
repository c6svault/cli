//go:build darwin || linux

package command

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const approvedProcessPollInterval = 10 * time.Millisecond
const approvedProcessKillGrace = time.Second

func configureApprovedProcess(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// The leader stays unreaped until the last group signal. Its reserved PID keeps
// this process-group ID from being recycled for an unrelated command.
func runApprovedCommand(ctx context.Context, command *exec.Cmd, grace time.Duration) error {
	return runApprovedCommandObserved(ctx, command, grace, waitApprovedProcessExit)
}

func runApprovedCommandObserved(ctx context.Context, command *exec.Cmd, grace time.Duration, observeExit func(int) error) error {
	output, err := prepareApprovedProcessOutput(command)
	if err != nil {
		return err
	}
	defer output.close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		return err
	}
	output.start()
	exited := make(chan error, 1)
	go func() { exited <- observeExit(command.Process.Pid) }()
	var exitErr error
	var leaderExited, outputDone bool
	exitReady, outputReady := (<-chan error)(exited), (<-chan struct{})(output.done)
	for {
		select {
		case exitErr = <-exitReady:
			leaderExited = true
			exitReady = nil
			if exitErr != nil {
				// Only known non-reaping syscall failures retain ownership.
				// Missing-child errors must never trigger another group signal.
				cleanupErr := errors.Join(errors.New("approved process ownership could not be confirmed"), exitErr)
				if approvedProcessObservationRetainsChild(exitErr) {
					cleanupErr = errors.Join(exitErr, stopApprovedProcess(command, nil, true, grace))
				}
				output.close()
				output.finish()
				go func() { _ = command.Wait() }()
				return cleanupErr
			}
		case <-outputReady:
			outputDone = true
			outputReady = nil
		case <-ctx.Done():
			cleanupErr := stopApprovedProcess(command, exited, leaderExited, grace)
			// SIGKILL cannot bound a kernel's uninterruptible sleep. Leave a single
			// reaper, without any further signals, if the bounded observation timed out.
			if cleanupErr != nil {
				output.close()
				output.finish()
				go func() { _ = command.Wait() }()
				return errors.Join(ctx.Err(), cleanupErr)
			}
			_ = command.Wait()
			output.finish()
			return ctx.Err()
		}
		if leaderExited && outputDone {
			err := command.Wait()
			if err != nil {
				return err
			}
			return output.err
		}
	}
}

func signalApprovedProcess(command *exec.Cmd, signal syscall.Signal) error {
	// configureApprovedProcess creates exactly this isolated group. Never derive
	// a target from the caller's group/session, or signal PID 0 or -1.
	if command.Process == nil || command.Process.Pid <= 1 {
		return os.ErrProcessDone
	}
	err := syscall.Kill(-command.Process.Pid, signal)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

func stopApprovedProcess(command *exec.Cmd, exited <-chan error, leaderExited bool, grace time.Duration) error {
	var observationErr error
	observe := func(err error) error {
		exited = nil
		if err != nil && !approvedProcessObservationRetainsChild(err) {
			return errors.Join(errors.New("approved process ownership could not be confirmed"), err)
		}
		observationErr = err
		// With a known non-reaping observation failure, group metadata must
		// establish quiescence, including the leader, before any normal wait.
		leaderExited = true
		return nil
	}
	select {
	case err := <-exited:
		if err := observe(err); err != nil {
			return err
		}
	default:
	}
	_ = signalApprovedProcess(command, syscall.SIGTERM)
	timer := time.NewTimer(grace)
	defer timer.Stop()
	ticker := time.NewTicker(approvedProcessPollInterval)
	defer ticker.Stop()
	for {
		if leaderExited {
			alive, err := approvedProcessGroupAlive(command.Process.Pid)
			if err == nil && !alive {
				break
			}
		}
		select {
		case err := <-exited:
			if err := observe(err); err != nil {
				return err
			}
		case <-ticker.C:
		case <-timer.C:
			goto force
		}
	}
force:
	// Also fence a no-live-members snapshot: a descendant may fork and exit
	// while process metadata is being read. The unreaped leader still pins PGID.
	if err := signalApprovedProcess(command, syscall.SIGKILL); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	killTimer := time.NewTimer(approvedProcessKillGrace)
	defer killTimer.Stop()
	for {
		if leaderExited {
			alive, err := approvedProcessGroupAlive(command.Process.Pid)
			if err == nil && !alive {
				return observationErr
			}
		}
		select {
		case err := <-exited:
			if err := observe(err); err != nil {
				return err
			}
		case <-ticker.C:
		case <-killTimer.C:
			return errors.New("approved process group termination could not be confirmed")
		}
	}
}
