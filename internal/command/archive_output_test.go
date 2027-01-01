package command

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/vaultarchive"
)

type archiveResultWriter struct {
	writes  int
	failAt  int
	partial bool
	output  bytes.Buffer
}

func (w *archiveResultWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.failAt {
		n := 0
		if w.partial {
			n = len(p) / 2
			w.output.Write(p[:n])
		}
		return n, errors.New("SYNTHETIC_PRIVATE_WRITER_ERROR")
	}
	return w.output.Write(p)
}

func TestArchiveHumanResultRejectsOutputErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation string
		dryRun    bool
		failAt    int
		partial   bool
		message   string
	}{
		{name: "export", operation: "export", failAt: 1, message: "The encrypted archive was published and was not removed."},
		{name: "verify partial write", operation: "verify", failAt: 1, partial: true, message: "The archive was verified; no restore was applied."},
		{name: "import", operation: "import", failAt: 1, message: "Restore completed. Keep the encrypted journal and reuse it if retrying."},
		{name: "preview first line", operation: "import", dryRun: true, failAt: 1, message: "No restore was applied."},
		{name: "preview second line", operation: "import", dryRun: true, failAt: 2, message: "No restore was applied."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := &archiveResultWriter{failAt: tc.failAt, partial: tc.partial}
			var errout bytes.Buffer
			code := archiveSuccess(out, &errout, false, tc.operation, tc.dryRun, 2, 3, remote.RestoreProgress{Items: 2, Attachments: 3})
			if code != 1 {
				t.Errorf("output failure returned exit %d, want 1", code)
			}
			if out.writes != tc.failAt {
				t.Errorf("continued writing after failure: %d writes, want %d", out.writes, tc.failAt)
			}
			if !strings.Contains(errout.String(), "archive_output_failed") || !strings.Contains(errout.String(), "acknowledged: 2 items, 3 attachments") || strings.Contains(errout.String(), "SYNTHETIC_PRIVATE") {
				t.Errorf("missing or unsafe output diagnostic: %q", errout.String())
			}
			if !strings.Contains(errout.String(), tc.message) {
				t.Errorf("missing operation-specific guidance: %q", errout.String())
			}
			if (tc.dryRun || tc.operation == "verify") && strings.Contains(errout.String(), "journal") {
				t.Error("read-only operation received restore-journal guidance")
			}
		})
	}
}

func TestArchiveExportOutputFailurePreservesPublishedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.c6s")
	profiles, tokens := commandArchiveProfiles(t)
	fixture := &commandArchiveFixture{backup: commandBackup()}
	out := &archiveResultWriter{failAt: 1}
	var errout bytes.Buffer
	code := runArchive([]string{"export", "--remote", "--out", path, "--password-stdin"}, strings.NewReader(archiveTestPassword), out, &errout, profiles, tokens, fixture)
	if code != 1 || !strings.Contains(errout.String(), "archive_output_failed") {
		t.Errorf("output failure returned exit %d with diagnostic %q", code, errout.String())
	}
	ciphertext, err := vaultarchive.ReadFile(path)
	if err != nil {
		t.Fatal("completed export was lost:", err)
	}
	plain, err := vaultarchive.Open(ciphertext, []byte(archiveTestPassword))
	if err != nil {
		t.Fatal("completed export is invalid:", err)
	}
	defer clear(plain)
	var backup vaultarchive.Backup
	defer backup.Clear()
	if err := vaultarchive.Decode(plain, &backup); err != nil || backup.Validate() != nil || len(backup.Items) != 1 {
		t.Fatal("completed export is incomplete")
	}
	if strings.Contains(errout.String(), archiveTestPassword) || strings.Contains(errout.String(), "NEVER-PRINT") || strings.Contains(errout.String(), "Never print") {
		t.Fatal("output diagnostic disclosed archive contents")
	}
}

func TestArchiveVerifyRejectsClosedOutputFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "backup.c6s")
	if err := sealArchiveFile(path, commandBackup(), []byte(archiveTestPassword)); err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(filepath.Join(root, "closed-output"))
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	var errout bytes.Buffer
	code := runArchive([]string{"verify", "--file", path, "--password-stdin"}, strings.NewReader(archiveTestPassword), out, &errout, nil, nil, nil)
	if code != 1 || !strings.Contains(errout.String(), "archive_output_failed") {
		t.Fatalf("closed output returned exit %d with diagnostic %q", code, errout.String())
	}
	if strings.Contains(errout.String(), root) {
		t.Fatal("raw file error reached diagnostic")
	}
}

func TestArchiveResultSuccessfulOutputIsUnchanged(t *testing.T) {
	for _, tc := range []struct {
		operation string
		dryRun    bool
		want      string
	}{
		{"export", false, "Exported 2 items and 3 attachments; no secret values were printed.\n"},
		{"verify", false, "Verified 2 items and 3 attachments; no secret values were printed.\n"},
		{"import", false, "Restored 2 items and 3 attachments; no secret values were printed.\n"},
		{"import", true, "Would restore 2 items and 3 attachments; no secret values were printed.\nNo writes were made. Review the destination and counts, then re-run with --journal <new-file> --yes.\n"},
	} {
		var out, errout bytes.Buffer
		if code := archiveSuccess(&out, &errout, false, tc.operation, tc.dryRun, 2, 3, remote.RestoreProgress{}); code != 0 || out.String() != tc.want || errout.Len() != 0 {
			t.Errorf("%s dryRun=%v returned %d, stdout=%q, stderr=%q", tc.operation, tc.dryRun, code, out.String(), errout.String())
		}
	}
	var out, errout bytes.Buffer
	want := "{\"attachments\":3,\"dryRun\":false,\"items\":2,\"operation\":\"export\",\"progress\":{\"items\":0,\"attachments\":0,\"existingItems\":0,\"existingAttachments\":0}}\n"
	if code := archiveSuccess(&out, &errout, true, "export", false, 2, 3, remote.RestoreProgress{}); code != 0 || out.String() != want || errout.Len() != 0 {
		t.Fatal("JSON success changed")
	}
}

func TestArchiveJSONResultOutputFailureIsUnchanged(t *testing.T) {
	for _, partial := range []bool{false, true} {
		out := &archiveResultWriter{failAt: 1, partial: partial}
		var errout bytes.Buffer
		code := archiveSuccess(out, &errout, true, "export", false, 2, 3, remote.RestoreProgress{})
		if code != 1 || out.writes != 1 || errout.String() != "encode device result failed\n" {
			t.Errorf("JSON output failure changed: exit=%d, writes=%d, stderr=%q", code, out.writes, errout.String())
		}
	}
}
