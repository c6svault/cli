//go:build !windows

package privatefile

import (
	"os"
	"path/filepath"
)

func privateInfo(info os.FileInfo) bool                    { return info.Mode().Perm()&0077 == 0 }
func validateOpened(*os.File, bool) error                  { return nil }
func HoldParents(string) (func(), error)                   { return func() {}, nil }
func MkdirAll(path string) error                           { return os.MkdirAll(path, 0700) }
func CreateTemp(dir, pattern string) (*os.File, error)     { return os.CreateTemp(dir, pattern) }
func TempDir(pattern string) (string, error)               { return os.MkdirTemp("", pattern) }
func OpenPrivate(path string, flags int) (*os.File, error) { return os.OpenFile(path, flags, 0600) }
func Replace(source, target string) error                  { return os.Rename(source, target) }
func DirectorySafe(path string, private bool) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && (!private || privateInfo(info))
}
func publishNew(source, target string) error {
	if err := os.Link(source, target); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
