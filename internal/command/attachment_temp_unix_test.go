//go:build darwin || linux

package command

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/c6svault/cli/internal/privatefile"
)

// Attachment journals validate every ancestor. A private t.TempDir can still
// inherit an unsafe TMPDIR (for example a non-sticky group-writable volume).
// Inspect existing candidates without creating or chmodding their ancestors.
func attachmentTestTempDir(t *testing.T) string {
	t.Helper()
	candidates := []string{os.TempDir(), "/tmp"}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates, "/private/tmp")
	}
	dir, err := attachmentTestTempDirIn(candidates)
	if err != nil {
		t.Fatalf("no trusted attachment fixture temporary directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove attachment fixture: %v", err)
		}
	})
	// Prove the fixture's ancestry against the unchanged product validator.
	if _, err := prepareAttachmentCache(dir); err != nil {
		t.Fatalf("attachment fixture baseline rejected: %v", err)
	}
	return dir
}

func attachmentTestTempDirIn(candidates []string) (string, error) {
	for _, candidate := range candidates {
		if err := attachmentTestTempParent(candidate, 0); err != nil {
			continue
		}
		dir, err := os.MkdirTemp(candidate, "c6s-attachment-test-")
		if err != nil {
			continue
		}
		info, err := os.Lstat(dir)
		if err == nil && attachmentCacheDirectorySafe(info, true) && attachmentTestTempParent(dir, 0) == nil {
			// Preserve lexical system aliases for the product to validate.
			return dir, nil
		}
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
	}
	return "", privatefile.ErrUnsafe
}

// This deliberately uses Lstat, never attachmentCacheParent: that production
// function can create missing ancestors, which fixture selection must not do.
func attachmentTestTempParent(path string, links int) error {
	if !filepath.IsAbs(path) {
		return privatefile.ErrUnsafe
	}
	path = filepath.Clean(path)
	parent := filepath.Dir(path)
	if parent != path {
		if err := attachmentTestTempParent(parent, links); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		parentInfo, err := os.Lstat(parent)
		if err != nil || links >= 40 || runtime.GOOS != "darwin" || parent != "/" ||
			(path != "/var" && path != "/tmp" && path != "/etc") ||
			!attachmentCacheOwned(info, 0) || !attachmentCacheOwned(parentInfo, 0) || parentInfo.Mode().Perm()&0022 != 0 {
			return privatefile.ErrUnsafe
		}
		target, err := os.Readlink(path)
		if err != nil || (target != "/private"+path && target != "private"+path) {
			return privatefile.ErrUnsafe
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(parent, target)
		}
		return attachmentTestTempParent(target, links+1)
	}
	if !info.IsDir() || (!attachmentCacheOwned(info, os.Geteuid()) && !attachmentCacheOwned(info, 0)) ||
		(info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return privatefile.ErrUnsafe
	}
	return nil
}

func TestAttachmentFixtureTempSelection(t *testing.T) {
	root := attachmentTestTempDir(t)
	unsafe := filepath.Join(root, "unsafe")
	if err := os.Mkdir(unsafe, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafe, 0775); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(root, "missing")
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	bad := []string{unsafe, missing, file, link, "relative"}
	if dir, err := attachmentTestTempDirIn(bad); dir != "" || !errors.Is(err, privatefile.ErrUnsafe) {
		t.Fatalf("unsafe candidates accepted: %q, %v", dir, err)
	}
	dir, err := attachmentTestTempDirIn(append(bad, root))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if filepath.Dir(dir) != root || attachmentTestTempParent(dir, 0) != nil {
		t.Fatal("fallback did not select the trusted candidate")
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("selection created a missing candidate", err)
	}
	if entries, err := os.ReadDir(unsafe); err != nil || len(entries) != 0 {
		t.Fatal("selection wrote below unsafe candidate", err)
	}
	if info, err := os.Lstat(unsafe); err != nil || info.Mode().Perm() != 0775 {
		t.Fatal("selection changed candidate permissions", err)
	}
}
