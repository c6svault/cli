package command

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/privatefile"
)

func TestBitwardenImportRejectsUnreadableEncryptedBatch(t *testing.T) {
	// This supported, synthetic export fits the 64 MiB input bound, but its
	// encrypted envelopes and JSON exceed the local vault's 16 MiB read bound.
	items := make([]map[string]any, 1600)
	for i := range items {
		items[i] = map[string]any{"type": 2, "name": "Synthetic note", "notes": strings.Repeat("s", 8192)}
	}
	input, err := json.Marshal(map[string]any{"items": items})
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "vault.json")
	keys := &importKeys{values: map[string][]byte{}}
	service := localvault.New(path, keys)
	if _, err := service.Init(); err != nil {
		t.Fatal(err)
	}
	before := importDirectory(t, directory)
	var out, diagnostic bytes.Buffer
	code := runImport(importArgs(true, true), bytes.NewReader(input), &out, &diagnostic, service)
	if code != 1 || out.Len() != 0 || diagnostic.String() != "local vault operation failed; no secret value was printed\n" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Errorf("oversized import reported success: code=%d inputBytes=%d vaultBytes=%d", code, len(input), info.Size())
	}
	if !reflect.DeepEqual(before, importDirectory(t, directory)) {
		t.Error("oversized import changed the vault or left transaction files")
	}
	status, err := service.Status()
	if err != nil || status.ItemCount != 0 {
		t.Errorf("original empty vault is no longer readable: items=%d err=%v", status.ItemCount, err)
	}
	if !privatefile.IsPrivate(path) {
		t.Fatal("oversized import changed the original vault permissions")
	}
}
