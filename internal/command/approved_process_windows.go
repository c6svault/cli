//go:build windows

package command

import (
	"context"
	"github.com/c6svault/cli/internal/processcontrol"
	"os/exec"
	"time"
)

func configureApprovedProcess(*exec.Cmd) {}
func runApprovedCommand(ctx context.Context, command *exec.Cmd, grace time.Duration) error {
	return processcontrol.RunJob(ctx, command, grace, false)
}
