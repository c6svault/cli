//go:build windows

package command

import (
	"errors"
	"strings"

	"github.com/c6svault/cli/internal/actionintent"
	"golang.org/x/sys/windows"
)

func validateNativeProcess(process actionintent.Process) error {
	if !actionintent.IsWindowsPath(process.Executable) || !strings.HasSuffix(strings.ToLower(process.Executable), ".exe") ||
		(process.WorkingDirectory != "" && !actionintent.IsWindowsPath(process.WorkingDirectory)) {
		return errors.New("Windows execution requires an absolute local .exe path and local working directory")
	}
	names := make(map[string]bool)
	for _, reference := range process.Secrets {
		name := strings.ToUpper(reference.Environment)
		if names[name] || name == "C6S_INTERNAL_CANCEL_PIPE" {
			return errors.New("Windows environment destinations conflict")
		}
		names[name] = true
	}
	for _, reference := range process.Attachments {
		name := strings.ToUpper(reference.Environment)
		if names[name] || name == "C6S_INTERNAL_CANCEL_PIPE" {
			return errors.New("Windows environment destinations conflict")
		}
		names[name] = true
	}
	line, err := windows.UTF16FromString(windows.ComposeCommandLine(append([]string{process.Executable}, process.Arguments...)))
	if err != nil || len(line) > 32767 {
		return errors.New("approved arguments exceed Windows command-line limits")
	}
	return nil
}
