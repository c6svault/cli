//go:build !darwin && !linux && !windows

package mcp

import (
	"os"
	"os/exec"
)

func configureCLICommand(*exec.Cmd)               {}
func terminateCLICommand(command *exec.Cmd) error { return command.Process.Signal(os.Interrupt) }
func killCLICommand(command *exec.Cmd) error      { return command.Process.Kill() }
