//go:build linux

package keystore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func (s platformStore) LockIdentity() (func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), secretTimeout)
	defer cancel()
	return s.lock(ctx, "identity")
}

func (s platformStore) lock(ctx context.Context, scope string) (func(), error) {
	directory := s.lockDir
	if directory == "" {
		// Keys are shared across XDG config overrides; so is their setup lock.
		owner, err := user.Current()
		if err != nil || owner.HomeDir == "" {
			return nil, linuxFailure("lock", "unavailable")
		}
		directory = filepath.Join(owner.HomeDir, ".cache", "c6s-credential-locks")
	}
	if !filepath.IsAbs(directory) || !safeLinuxLockParents(directory) || os.MkdirAll(directory, 0700) != nil {
		return nil, linuxFailure("lock", "unavailable")
	}
	dir, err := unix.Open(directory, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, linuxFailure("lock", "invalid")
	}
	defer unix.Close(dir)
	var info unix.Stat_t
	if unix.Fstat(dir, &info) != nil || info.Uid != uint32(os.Geteuid()) || info.Mode&0077 != 0 {
		return nil, linuxFailure("lock", "invalid")
	}
	digest := sha256.Sum256([]byte(s.service + "\x00" + scope))
	fd, err := unix.Openat(dir, hex.EncodeToString(digest[:])+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, linuxFailure("lock", "invalid")
	}
	if unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0077 != 0 ||
		info.Uid != uint32(os.Geteuid()) || info.Nlink != 1 {
		unix.Close(fd)
		return nil, linuxFailure("lock", "invalid")
	}
	for {
		if ctx.Err() != nil {
			unix.Close(fd)
			return nil, linuxFailure("lock", "timeout")
		}
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = unix.Flock(fd, unix.LOCK_UN); _ = unix.Close(fd) }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			unix.Close(fd)
			return nil, linuxFailure("lock", "unavailable")
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			unix.Close(fd)
			return nil, linuxFailure("lock", "timeout")
		case <-timer.C:
		}
	}
}

func safeLinuxLockParents(directory string) bool {
	for parent := filepath.Dir(filepath.Clean(directory)); ; parent = filepath.Dir(parent) {
		var info unix.Stat_t
		err := unix.Lstat(parent, &info)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return false
		}
		if err == nil {
			if info.Mode&unix.S_IFMT != unix.S_IFDIR || (info.Uid != 0 && info.Uid != uint32(os.Geteuid())) ||
				(info.Mode&0022 != 0 && info.Mode&unix.S_ISVTX == 0) {
				return false
			}
		}
		if filepath.Dir(parent) == parent {
			return true
		}
	}
}
