package command

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/c6svault/cli/internal/releasechannel"
)

func TestAttachmentCacheKeepsStableBetaAndDevIndependent(t *testing.T) {
	root := attachmentTestTempDir(t)
	resolvedRoot := filepath.Clean(root)
	// Unix cache paths resolve trusted aliases such as macOS /var. Windows
	// keeps the validated lexical path instead of expanding short names.
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		var err error
		resolvedRoot, err = filepath.EvalSymlinks(root)
		if err != nil {
			t.Fatal(err)
		}
	}
	id := "att_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	seen := make(map[string]bool)
	for _, channel := range []releasechannel.Channel{releasechannel.Stable, releasechannel.Beta, releasechannel.Dev} {
		journal, err := attachmentJournalInCache(root, id, channel)
		if err != nil || seen[journal] || journal != filepath.Join(resolvedRoot, channel.StateDirectory(), "attachment-uploads", id+".json") {
			t.Fatal("cache crossed release channel", err)
		}
		seen[journal] = true
	}
	if _, err := attachmentJournalInCache(root, id, releasechannel.Channel("../escape")); err == nil {
		t.Fatal("invalid channel became a cache path")
	}
}
