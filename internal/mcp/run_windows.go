//go:build windows

package mcp

import (
	"context"
	"github.com/c6svault/cli/internal/processcontrol"
	"os/exec"
	"time"
)

func runCLIProcess(ctx context.Context, command *exec.Cmd) error {
	return runCLIProcessWithGrace(ctx, command, cliTerminationGrace)
}
func runCLIProcessWithGrace(ctx context.Context, command *exec.Cmd, grace time.Duration) error {
	return processcontrol.RunJob(ctx, command, grace, true)
}
