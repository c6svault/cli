//go:build windows

package command

import (
	"github.com/c6svault/cli/internal/privatefile"
	"os"
	"path/filepath"
)

func prepareAttachmentCache(base string) (string, error) {
	if !filepath.IsAbs(base) {
		return "", privatefile.ErrUnsafe
	}
	if _, err := os.Lstat(base); os.IsNotExist(err) {
		if err = privatefile.MkdirAll(base); err != nil {
			return "", err
		}
	}
	if !privatefile.DirectorySafe(base, false) {
		return "", privatefile.ErrUnsafe
	}
	return filepath.Clean(base), nil
}

func prepareAttachmentSubdirectory(path string) error {
	return privatefile.MkdirAll(path)
}
