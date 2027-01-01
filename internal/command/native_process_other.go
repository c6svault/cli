//go:build !windows

package command

import (
	"errors"
	"github.com/c6svault/cli/internal/actionintent"
	"path/filepath"
)

func validateNativeProcess(process actionintent.Process) error {
	if !filepath.IsAbs(process.Executable) || (process.WorkingDirectory != "" && !filepath.IsAbs(process.WorkingDirectory)) {
		return errors.New("execution requires a native absolute executable and working directory")
	}
	return nil
}
