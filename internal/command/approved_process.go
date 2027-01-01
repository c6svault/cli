package command

import (
	"context"
	"io"
	"os/exec"
	"time"

	"errors"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/processcontrol"
)

const approvedProcessTerminationGrace = 5 * time.Second

func runApprovedProcess(ctx context.Context, process actionintent.Process, bindings map[string]string, stdout, stderr io.Writer) error {
	return runApprovedProcessWithGrace(ctx, process, bindings, stdout, stderr, approvedProcessTerminationGrace)
}

func runApprovedProcessWithGrace(ctx context.Context, process actionintent.Process, bindings map[string]string, stdout, stderr io.Writer, grace time.Duration) error {
	_, err := runApprovedProcessWithStatus(ctx, process, bindings, stdout, stderr, grace)
	return err
}

func runApprovedProcessWithStatus(ctx context.Context, process actionintent.Process, bindings map[string]string, stdout, stderr io.Writer, grace time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := validateNativeProcess(process); err != nil {
		return false, err
	}
	command := exec.Command(process.Executable, process.Arguments...)
	configureApprovedProcess(command)
	command.Dir = process.WorkingDirectory
	command.Env = replaceEnvironment(command.Environ(), bindings)
	command.Stdout, command.Stderr = stdout, stderr
	defer func() {
		for index := range command.Env {
			command.Env[index] = ""
		}
		command.Env = nil
	}()
	err := runApprovedCommand(ctx, command, grace)
	var started *processcontrol.StartedError
	return command.Process != nil || errors.As(err, &started), err
}
