//go:build !windows

package mcp

import (
	"context"
	"os/exec"
	"time"
)

func runCLIProcess(ctx context.Context, command *exec.Cmd) error {
	return runCLIProcessWithGrace(ctx, command, cliTerminationGrace)
}
func runCLIProcessWithGrace(ctx context.Context, command *exec.Cmd, grace time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	configureCLICommand(command)
	command.WaitDelay = time.Second
	if err := command.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = terminateCLICommand(command)
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-done:
			return ctx.Err()
		case <-timer.C:
			_ = killCLICommand(command)
			<-done
			return ctx.Err()
		}
	}
}
