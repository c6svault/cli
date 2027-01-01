//go:build windows

package account

import (
	"os"
	"path/filepath"

	"github.com/c6svault/cli/internal/privatefile"
	"golang.org/x/sys/windows"
)

func readProfileDocument(path string) ([]byte, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, err
	}
	return privatefile.Read(path, 1<<20, true)
}

func lockProfileSession(path string) (func(), error) {
	if err := privatefile.MkdirAll(filepath.Dir(path)); err != nil {
		return nil, err
	}
	lock, err := privatefile.OpenPrivate(path+".session.lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	overlapped := &windows.Overlapped{}
	h := windows.Handle(lock.Fd())
	if err = windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, overlapped); err != nil {
		lock.Close()
		return nil, err
	}
	return func() { _ = windows.UnlockFileEx(h, 0, 1, 0, overlapped); _ = lock.Close() }, nil
}
