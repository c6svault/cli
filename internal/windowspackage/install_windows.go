//go:build windows

package windowspackage

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/c6svault/cli/internal/privatefile"
	"golang.org/x/sys/windows"
)

var ErrInstall = errors.New("Windows per-user development install failed; existing state was preserved")

func lockInstall(directory string) (func(), error) {
	if !filepath.IsAbs(directory) || privatefile.MkdirAll(directory) != nil {
		return nil, ErrInstall
	}
	release, err := privatefile.HoldParents(filepath.Join(directory, "installation.lock"))
	if err != nil {
		return nil, ErrInstall
	}
	file, err := privatefile.OpenPrivate(filepath.Join(directory, "installation.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		release()
		return nil, ErrInstall
	}
	overlapped := &windows.Overlapped{}
	handle := windows.Handle(file.Fd())
	if windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, overlapped) != nil {
		file.Close()
		release()
		return nil, ErrInstall
	}
	return func() { _ = windows.UnlockFileEx(handle, 0, 1, 0, overlapped); file.Close(); release() }, nil
}

func Install(directory string, verified Verified) error {
	// Public callers receive this value only from Verify. Defend the native
	// entry point as well; a cross-built ARM64 package is not native AMD64 proof.
	if verified.Manifest.Architecture != runtime.GOARCH || verified.Manifest.Channel != "dev" || len(verified.Executable) == 0 {
		return ErrInstall
	}
	hash := Hash(verified.Executable)
	matched := false
	for _, file := range verified.Manifest.Files {
		if file.Name == "c6s-dev.exe" && file.SHA256 == hash {
			matched = true
		}
	}
	if !matched {
		return ErrInstall
	}
	unlock, err := lockInstall(directory)
	if err != nil {
		return err
	}
	defer unlock()
	temporary, err := privatefile.CreateTemp(directory, ".c6s-install-*")
	if err != nil {
		return ErrInstall
	}
	defer os.Remove(temporary.Name())
	if _, err = temporary.Write(verified.Executable); err == nil {
		err = temporary.Sync()
	}
	closeErr := temporary.Close()
	if err != nil || closeErr != nil || privatefile.Replace(temporary.Name(), filepath.Join(directory, "c6s-dev.exe")) != nil {
		return ErrInstall
	}
	return nil
}

// Uninstall requires the owner's expected installed hash and removes only the
// development executable. It never enumerates credentials or config/cache state.
func Uninstall(directory, expectedExecutableHash string) error {
	if !hashPattern.MatchString(expectedExecutableHash) {
		return ErrInstall
	}
	unlock, err := lockInstall(directory)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(directory, "c6s-dev.exe")
	contents, err := privatefile.Read(path, 64<<20, true)
	if err != nil || Hash(contents) != expectedExecutableHash {
		return ErrInstall
	}
	if os.Remove(path) != nil {
		return ErrInstall
	}
	return nil
}
