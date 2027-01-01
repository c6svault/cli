//go:build darwin || linux

package mcp

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func configureCLICommand(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func signalCLICommand(command *exec.Cmd, signal syscall.Signal) error {
	err := syscall.Kill(-command.Process.Pid, signal)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

func terminateCLICommand(command *exec.Cmd) error {
	return signalCLICommand(command, syscall.SIGTERM)
}

func killCLICommand(command *exec.Cmd) error {
	return signalCLICommand(command, syscall.SIGKILL)
}
