//go:build windows

package requestsettings

import (
	"github.com/c6svault/cli/internal/privatefile"
	"golang.org/x/sys/windows"
	"os"
)

func lock(path string) (func(), error) {
	file, err := privatefile.OpenPrivate(path, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	overlapped := &windows.Overlapped{}
	handle := windows.Handle(file.Fd())
	if err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, overlapped); err != nil {
		file.Close()
		return nil, err
	}
	return func() { _ = windows.UnlockFileEx(handle, 0, 1, 0, overlapped); _ = file.Close() }, nil
}

// Replace uses the existing flushed Windows publication boundary.
func syncDirectory(string) error { return nil }
