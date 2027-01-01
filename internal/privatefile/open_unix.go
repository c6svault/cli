//go:build darwin || linux

package privatefile

import (
	"os"
	"syscall"
)

func openRegular(path string) (*os.File, error) {
	// O_NONBLOCK prevents a raced replacement with a FIFO/device from blocking;
	// fstat still rejects every non-regular descriptor before reading anything.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
