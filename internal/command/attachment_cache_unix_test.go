//go:build darwin || linux

package command

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/c6svault/cli/internal/privatefile"
)

type attachmentCacheTestInfo struct {
	os.FileInfo
	mode os.FileMode
	uid  uint32
}

func (i attachmentCacheTestInfo) Mode() os.FileMode { return i.mode }
func (i attachmentCacheTestInfo) IsDir() bool       { return i.mode.IsDir() }
func (i attachmentCacheTestInfo) Sys() any          { return &syscall.Stat_t{Uid: i.uid} }

func TestAttachmentCacheDirectoryOwnershipAndModes(t *testing.T) {
	uid := uint32(os.Geteuid())
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		owner   uint32
		private bool
		want    bool
	}{
		{"private", os.ModeDir | 0700, uid, true, true},
		{"existing-cache", os.ModeDir | 0755, uid, false, true},
		{"wrong-owner-private", os.ModeDir | 0700, uid + 1, true, false},
		{"wrong-owner-cache", os.ModeDir | 0755, uid + 1, false, false},
		{"readable-private", os.ModeDir | 0750, uid, true, false},
		{"group-writable-cache", os.ModeDir | 0770, uid, false, false},
		{"world-writable-cache", os.ModeDir | 0702, uid, false, false},
		{"sticky-cache", os.ModeDir | os.ModeSticky | 0777, uid, false, false},
		{"symlink", os.ModeSymlink | 0700, uid, true, false},
		{"file", 0700, uid, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := attachmentCacheDirectorySafe(attachmentCacheTestInfo{mode: tc.mode, uid: tc.owner}, tc.private); got != tc.want {
				t.Fatalf("safe=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestAttachmentCacheParentRejectsWritableAncestors(t *testing.T) {
	for _, mode := range []os.FileMode{0775, 0770, 0702} {
		dir := attachmentTestTempDir(t)
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		base := filepath.Join(dir, "missing", "cache")
		if _, err := attachmentJournalInCache(base, "att_01ARZ3NDEKTSV4RRFFQ69G5FAV"); !errors.Is(err, privatefile.ErrUnsafe) {
			t.Fatal("writable ancestor accepted", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
			t.Fatal("created directory under unsafe ancestor", err)
		}
		info, err := os.Lstat(dir)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal("existing ancestor mode changed", err)
		}
	}
}

func TestAttachmentCacheSupportsSystemTemporaryDirectory(t *testing.T) {
	// On macOS TempDir is commonly below the trusted /var symlink. Do not
	// canonicalize this fixture before passing it through cache initialization.
	dir := attachmentTestTempDir(t)
	base := filepath.Join(dir, "new", "cache")
	journal, err := attachmentJournalInCache(base, "att_01ARZ3NDEKTSV4RRFFQ69G5FAV")
	if err != nil {
		t.Fatal(err)
	}
	physical, err := filepath.EvalSymlinks(filepath.Dir(journal))
	if err != nil || physical != filepath.Dir(journal) {
		t.Fatal("journal path is not canonical", err)
	}
	if runtime.GOOS == "darwin" {
		info, err := os.Lstat("/var")
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Skip("host does not use the standard /var system alias")
		}
		if _, err := attachmentCacheParent("/var", 0); err != nil {
			t.Fatal("trusted system alias rejected", err)
		}
	}
}

func TestAttachmentCacheSupportsStickyAncestor(t *testing.T) {
	dir := attachmentTestTempDir(t)
	if err := os.Chmod(dir, os.ModeSticky|0777); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "cache")
	if _, err := attachmentJournalInCache(base, "att_01ARZ3NDEKTSV4RRFFQ69G5FAV"); err != nil {
		t.Fatal("sticky ancestor rejected", err)
	}
	info, err := os.Lstat(base)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("cache below sticky ancestor not private", err)
	}
}

func TestAttachmentCacheParentRejectsSymlinkAndNonDirectoryAncestors(t *testing.T) {
	for _, kind := range []string{"symlink", "file"} {
		t.Run(kind, func(t *testing.T) {
			root := attachmentTestTempDir(t)
			ancestor := filepath.Join(root, "ancestor")
			if kind == "symlink" {
				if err := os.Symlink(root, ancestor); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(ancestor, []byte("unchanged"), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(ancestor)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := attachmentJournalInCache(filepath.Join(ancestor, "missing", "cache"), commandPolicyAttachment); !errors.Is(err, privatefile.ErrUnsafe) {
				t.Fatal("unsafe ancestor accepted", err)
			}
			if _, err := os.Lstat(filepath.Join(root, "missing")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published through unsafe ancestor", err)
			}
			after, err := os.Lstat(ancestor)
			if err != nil || before.Mode() != after.Mode() || !os.SameFile(before, after) {
				t.Fatal("unsafe ancestor changed", err)
			}
			if kind == "file" {
				data, err := os.ReadFile(ancestor)
				if err != nil || string(data) != "unchanged" {
					t.Fatal("ancestor file changed", err)
				}
			}
		})
	}
}

func TestAttachmentDefaultCacheUnsafeAncestorDoesNotApply(t *testing.T) {
	for _, command := range []string{"upload", "policy"} {
		t.Run(command, func(t *testing.T) {
			root := attachmentTestTempDir(t)
			home := filepath.Join(root, "unsafe")
			if err := os.Mkdir(home, 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", home)
			t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
			t.Setenv("LOCALAPPDATA", filepath.Join(home, "cache"))
			cache, err := os.UserCacheDir()
			if err != nil {
				t.Fatal(err)
			}
			// Only this invocation-owned synthetic ancestor becomes unsafe.
			if err := os.Chmod(home, 0775); err != nil {
				t.Fatal(err)
			}
			if _, err := attachmentJournalInCache(cache, commandPolicyAttachment); !errors.Is(err, privatefile.ErrUnsafe) {
				t.Fatal("unsafe cache did not fail closed", err)
			}
			profiles, tokens := policyCommandAccounts(t)
			var out, errout bytes.Buffer
			if command == "upload" {
				source := filepath.Join(root, "source")
				if err := os.WriteFile(source, []byte("synthetic attachment"), 0600); err != nil {
					t.Fatal(err)
				}
				service := &attachmentUploadFixture{}
				code := runAttachmentUpload([]string{commandUploadItem, "--file", source, "--json"}, &out, &errout, profiles, tokens, service)
				if code != 1 || service.planCalls != 1 || service.applyCalls != 0 {
					t.Fatal("unsafe upload cache reached apply", code, service.planCalls, service.applyCalls)
				}
			} else {
				service := &attachmentPolicyFixture{}
				code := runAttachmentPolicy([]string{commandUploadItem, commandPolicyAttachment, "--revision", "4", "--agent-policy", "approved_injection", "--json"}, &out, &errout, profiles, tokens, service)
				if code != 1 || service.plans != 1 || service.applies != 0 {
					t.Fatal("unsafe policy cache reached apply", code, service.plans, service.applies)
				}
			}
			if out.Len() != 0 || !strings.Contains(errout.String(), "attachment_journal_write_failed") {
				t.Fatal("unexpected unsafe cache result", out.String(), errout.String())
			}
			if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
				t.Fatal("published beneath unsafe ancestor", err)
			}
			if info, err := os.Lstat(home); err != nil || info.Mode().Perm() != 0775 {
				t.Fatal("unsafe ancestor permissions changed", err)
			}
		})
	}
}
