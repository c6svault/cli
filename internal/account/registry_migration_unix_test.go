//go:build !windows

package account

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRegistryMigrationRefusesUnsafeSource(t *testing.T) {
	for _, kind := range []string{"symlink", "public-mode", "oversize", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "accounts.json")
			source := registryVectors(t)[1].Input
			preserved := path
			switch kind {
			case "symlink":
				preserved = filepath.Join(dir, "source.json")
				if err := os.WriteFile(preserved, source, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(preserved, path); err != nil {
					t.Fatal(err)
				}
			case "public-mode":
				if err := os.WriteFile(path, source, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				source = bytes.Repeat([]byte(" "), (1<<20)+1)
				if err := os.WriteFile(path, source, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := NewFileStore(path).Load(); err == nil {
				t.Fatal("unsafe source was accepted")
			}
			if kind != "directory" {
				after, err := os.ReadFile(preserved)
				if err != nil || !bytes.Equal(after, source) {
					t.Fatal("unsafe source was changed")
				}
			}
		})
	}
}
