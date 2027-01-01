package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
	"github.com/c6svault/cli/internal/vaultarchive"
)

const commandArchiveVault = "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"
const archiveTestPassword = "Synthetic independent archive password"

func commandBackup() vaultarchive.Backup {
	return vaultarchive.Backup{SchemaVersion: 1, Kind: "personal_backup", ArchiveID: strings.Repeat("ab", 16), CreatedAt: "2026-09-11T00:00:00Z", Items: []typedvault.Item{{ID: "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV", Title: "Never print this title", Kind: "login", Revision: 1, Sections: []typedvault.Section{{ID: "sec_main", Fields: []typedvault.Field{{ID: "fld_key", Label: "Password", Kind: "concealed", Sensitivity: "secret", AgentPolicy: "reference_only", Value: "NEVER-PRINT-ARCHIVE-SECRET\n"}}}}}}, Attachments: []vaultarchive.Attachment{}}
}

type commandArchiveFixture struct {
	backup         vaultarchive.Backup
	journal        string
	applied, plans int
	fail           bool
}

func (f *commandArchiveFixture) Status(string) (remote.VaultConnection, error) {
	return remote.VaultConnection{Connected: true, VaultID: commandArchiveVault}, nil
}
func (f *commandArchiveFixture) Archive(context.Context, account.Profile, string) (vaultarchive.Backup, error) {
	return f.backup, nil
}
func (f *commandArchiveFixture) PlanRestore(p account.Profile, b vaultarchive.Backup, digest string) (remote.RestorePlan, error) {
	f.plans++
	return remote.RestorePlan{SchemaVersion: 1, Kind: "personal_restore", ArchiveDigest: digest, ProfileID: p.ID, VaultID: commandArchiveVault}, nil
}
func (f *commandArchiveFixture) CheckRestore(_ context.Context, p account.Profile, _ string, _ vaultarchive.Backup, digest string, plan remote.RestorePlan) (remote.RestoreProgress, error) {
	if plan.ProfileID != p.ID || plan.ArchiveDigest != digest {
		return remote.RestoreProgress{}, remote.ErrRestoreJournal
	}
	return remote.RestoreProgress{ExistingItems: f.applied}, nil
}
func (f *commandArchiveFixture) ApplyRestore(context.Context, account.Profile, string, vaultarchive.Backup, string, remote.RestorePlan) (remote.RestoreProgress, error) {
	if _, err := os.Stat(f.journal); err != nil {
		return remote.RestoreProgress{}, errors.New("journal was not published before write")
	}
	f.applied = 1
	if f.fail {
		return remote.RestoreProgress{Items: 1}, remote.ErrRemoteRejected
	}
	return remote.RestoreProgress{Items: 1}, nil
}

func commandArchiveProfiles(t *testing.T) (*account.FileStore, *syncTokenFixture) {
	t.Helper()
	p := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := p.Upsert("https://c6s.example", "google", "personal", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return p, &syncTokenFixture{values: map[string][]byte{profile.ID: []byte("synthetic-token")}}
}

func TestArchiveVerifyIsOfflineAndRedacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.c6s")
	if err := sealArchiveFile(path, commandBackup(), []byte(archiveTestPassword)); err != nil {
		t.Fatal(err)
	}
	var out, errout bytes.Buffer
	code := RunWithInputForChannel([]string{"vault", "verify", "--file", path, "--password-stdin", "--json"}, strings.NewReader(archiveTestPassword+"\r\n"), &out, &errout, "test", releasechannel.Stable)
	if code != 0 || !json.Valid(out.Bytes()) || errout.Len() != 0 || strings.Contains(out.String(), "NEVER-PRINT") || strings.Contains(out.String(), "title") {
		t.Fatal("offline verification", code, out.String(), errout.String())
	}
	out.Reset()
	errout.Reset()
	code = runArchive([]string{"verify", "--file", path, "--password-stdin", "--json"}, strings.NewReader("Wrong synthetic archive password"), &out, &errout, nil, nil, nil)
	if code != 1 || out.Len() != 0 || !json.Valid(errout.Bytes()) {
		t.Fatal("invalid archive diagnostics")
	}
}

func TestArchiveCommandPreviewAndJournalBeforeWriteResume(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "backup.c6s")
	journal := filepath.Join(root, "restore.c6s")
	if err := sealArchiveFile(path, commandBackup(), []byte(archiveTestPassword)); err != nil {
		t.Fatal(err)
	}
	profiles, tokens := commandArchiveProfiles(t)
	fixture := &commandArchiveFixture{journal: journal}
	base := []string{"import", "--remote", "--file", path, "--into", commandArchiveVault, "--password-stdin", "--json"}
	var out, errout bytes.Buffer
	if code := runArchive(base, strings.NewReader(archiveTestPassword), &out, &errout, profiles, tokens, fixture); code != 0 || fixture.applied != 0 || !strings.Contains(out.String(), `"dryRun":true`) {
		t.Fatal("preview failed", errout.String())
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preview wrote journal")
	}
	out.Reset()
	errout.Reset()
	fixture.fail = true
	apply := append(append([]string(nil), base...), "--journal", journal, "--yes")
	if code := runArchive(apply, strings.NewReader(archiveTestPassword), &out, &errout, profiles, tokens, fixture); code != 1 || fixture.applied != 1 || out.Len() != 0 || !json.Valid(errout.Bytes()) {
		t.Fatal("partial error lost", errout.String())
	}
	before, _ := os.ReadFile(journal)
	plans := fixture.plans
	fixture.fail = false
	out.Reset()
	errout.Reset()
	if code := runArchive(apply, strings.NewReader(archiveTestPassword), &out, &errout, profiles, tokens, fixture); code != 0 || errout.Len() != 0 || !json.Valid(out.Bytes()) {
		t.Fatal("resume failed", errout.String())
	}
	after, _ := os.ReadFile(journal)
	if fixture.plans != plans || !bytes.Equal(before, after) {
		t.Fatal("regenerated journal")
	}
	if strings.Contains(string(after), "NEVER-PRINT") || strings.Contains(out.String(), archiveTestPassword) {
		t.Fatal("plaintext leakage")
	}
}

func TestArchiveRejectsWrongTargetAndMissingJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.c6s")
	_ = sealArchiveFile(path, commandBackup(), []byte(archiveTestPassword))
	profiles, tokens := commandArchiveProfiles(t)
	for _, extra := range [][]string{{"--into", commandArchiveVault, "--yes"}, {"--into", "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAW"}} {
		fixture := &commandArchiveFixture{}
		var out, errout bytes.Buffer
		args := append([]string{"import", "--remote", "--file", path, "--password-stdin"}, extra...)
		if code := runArchive(args, strings.NewReader(archiveTestPassword), &out, &errout, profiles, tokens, fixture); code == 0 || fixture.applied != 0 || fixture.plans != 0 {
			t.Fatal("unsafe destination accepted")
		}
	}
}

func TestArchiveExportNoClobberAndNoPlaintext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.c6s")
	profiles, tokens := commandArchiveProfiles(t)
	f := &commandArchiveFixture{backup: commandBackup()}
	var out, errout bytes.Buffer
	args := []string{"export", "--remote", "--out", path, "--password-stdin", "--json"}
	if code := runArchive(args, strings.NewReader(archiveTestPassword), &out, &errout, profiles, tokens, f); code != 0 || errout.Len() != 0 {
		t.Fatal("export failed", errout.String())
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte("NEVER-PRINT")) || strings.Contains(out.String(), "Never print") {
		t.Fatal("plaintext leak")
	}
	out.Reset()
	errout.Reset()
	if code := runArchive(args, strings.NewReader(archiveTestPassword), &out, &errout, profiles, tokens, f); code != 1 || !strings.Contains(errout.String(), "archive_output_exists") {
		t.Fatal("clobbered output")
	}
}

func TestArchiveHelpNeedsNoCredentials(t *testing.T) {
	var bare, explicit, errout bytes.Buffer
	if Run([]string{"vault"}, &bare, &errout, "test") != 0 ||
		Run([]string{"vault", "-h"}, &explicit, &errout, "test") != 0 || bare.String() != explicit.String() || errout.Len() != 0 {
		t.Fatal("bare vault and explicit help differ")
	}
	for _, command := range []string{"export", "import", "verify"} {
		if !strings.Contains(bare.String(), command) {
			t.Fatal("archive command missing from group help", command)
		}
		var out, errout bytes.Buffer
		if code := Run([]string{"vault", command, "-h"}, &out, &errout, "test"); code != 0 || !strings.Contains(out.String(), "--password-stdin") || errout.Len() != 0 {
			t.Fatal("help requires credentials", command)
		}
	}
}
