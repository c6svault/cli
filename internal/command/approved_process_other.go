//go:build !darwin && !linux && !windows

package command

import (
	"context"
	"os"
	"os/exec"
	"time"
)

func configureApprovedProcess(*exec.Cmd) {}

func terminateApprovedProcess(command *exec.Cmd) error {
	return command.Process.Signal(os.Interrupt)
}

func killApprovedProcess(command *exec.Cmd) error {
	return command.Process.Kill()
}

func runApprovedCommand(ctx context.Context, command *exec.Cmd, grace time.Duration) error {
	if err := command.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = terminateApprovedProcess(command)
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-done:
			return ctx.Err()
		case <-timer.C:
			_ = killApprovedProcess(command)
			<-done
			return ctx.Err()
		}
	}
}
