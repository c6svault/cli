//go:build !darwin && !linux && !windows

package command

import (
	"os"

	"github.com/c6svault/cli/internal/privatefile"
)

// Match the existing attachment private-file platform boundary.
func prepareAttachmentCache(string) (string, error) { return "", privatefile.ErrUnsafe }

func attachmentCacheDirectorySafe(os.FileInfo, bool) bool { return false }

func prepareAttachmentSubdirectory(string) error { return privatefile.ErrUnsafe }
