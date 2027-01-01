//go:build darwin || linux

package command

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/c6svault/cli/internal/privatefile"
)

func prepareAttachmentCache(base string) (string, error) {
	if !filepath.IsAbs(base) {
		return "", privatefile.ErrUnsafe
	}
	base = filepath.Clean(base)
	parent, err := attachmentCacheParent(filepath.Dir(base), 0)
	if err != nil {
		return "", err
	}
	base = filepath.Join(parent, filepath.Base(base))
	info, err := attachmentCacheMkdir(base)
	if err != nil || !attachmentCacheDirectorySafe(info, false) {
		return "", privatefile.ErrUnsafe
	}
	return base, nil
}

// Validate ancestors before creating anything beneath them. Other users must not
// be able to replace a checked component while the private journal is published.
// Sticky system temporary directories are safe ancestors, but are never accepted
// as the cache root or one of the owner-private application directories.
func attachmentCacheParent(path string, links int) (string, error) {
	parent := filepath.Dir(path)
	if parent != path {
		resolved, err := attachmentCacheParent(parent, links)
		if err != nil {
			return "", err
		}
		path = filepath.Join(resolved, filepath.Base(path))
		parent = resolved
	}
	info, err := attachmentCacheMkdir(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		// macOS uses root-owned aliases such as /var -> /private/var. Only
		// follow such an alias from a root-owned, non-writable directory;
		// validate every component of its target by the same rules.
		parentInfo, err := os.Lstat(parent)
		if err != nil || links >= 40 || runtime.GOOS != "darwin" || parent != "/" ||
			(path != "/var" && path != "/tmp" && path != "/etc") ||
			!attachmentCacheOwned(info, 0) || !attachmentCacheOwned(parentInfo, 0) || parentInfo.Mode().Perm()&0022 != 0 {
			return "", privatefile.ErrUnsafe
		}
		target, err := os.Readlink(path)
		if err != nil || (target != "/private"+path && target != "private"+path) {
			return "", privatefile.ErrUnsafe
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(parent, target)
		}
		return attachmentCacheParent(filepath.Clean(target), links+1)
	}
	if !info.IsDir() || (!attachmentCacheOwned(info, os.Geteuid()) && !attachmentCacheOwned(info, 0)) ||
		(info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return "", privatefile.ErrUnsafe
	}
	return path, nil
}

// Never chmod existing paths: the OS cache may be shared with other applications.
func attachmentCacheMkdir(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		return os.Lstat(path)
	}
	return info, err
}

func attachmentCacheDirectorySafe(info os.FileInfo, private bool) bool {
	if !info.IsDir() || !attachmentCacheOwned(info, os.Geteuid()) {
		return false
	}
	mask := os.FileMode(0022)
	if private {
		mask = 0077
	}
	return info.Mode().Perm()&mask == 0
}

func attachmentCacheOwned(info os.FileInfo, uid int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(uid)
}

func prepareAttachmentSubdirectory(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !attachmentCacheDirectorySafe(info, true) {
		return privatefile.ErrUnsafe
	}
	return nil
}
