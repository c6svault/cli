package command

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
)

// organizationFiles is the part of a service that reaches the files of teamVault.
type organizationFiles struct {
	files   []remote.AttachmentMetadata
	dropped string
}

func (f organizationFiles) OrganizationAttachments(_ context.Context, _ account.Profile, _ string, vault actionintent.VaultReference, item string) ([]remote.AttachmentMetadata, error) {
	if vault.String() != teamVault || item != teamItem {
		return nil, remote.ErrOrganizationVaultMissing
	}
	return f.files, nil
}

func (f *organizationFiles) DeleteOrganizationAttachment(_ context.Context, _ account.Profile, _ string, vault actionintent.VaultReference, item, file string) error {
	f.dropped = actionintent.ItemPath(&vault, item) + "/" + file
	return nil
}

func TestOrganizationFileCommands(t *testing.T) {
	_, profiles, tokens := otpSessionFixture(t)
	path, dir := teamVault+"/"+teamItem, t.TempDir()
	source, journal := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "journal.json")
	if err := os.WriteFile(source, []byte("SYNTHETIC"), 0o600); err != nil {
		t.Fatal(err)
	}
	uploads := &attachmentUploadFixture{journal: journal}
	metadata := &deletingRemoteService{organizationFiles: organizationFiles{files: []remote.AttachmentMetadata{{ID: lifecycleAttachment, ItemID: teamItem, Revision: 1, State: "ready"}}}}
	var out, message bytes.Buffer
	if code := runAttachmentUpload([]string{path, "--file", source, "--journal", journal}, &out, &message, profiles, tokens, uploads); code != 0 ||
		uploads.plan.OrganizationID+"/"+uploads.plan.VaultID+"/"+uploads.plan.Attachment.ItemID != path || uploads.plan.Epoch != 3 {
		t.Fatal(code, message.String(), uploads.plan)
	}
	// A file that was sealed under an older key can't be resumed.
	uploads.err = remote.ErrOrganizationKeyChanged
	message.Reset()
	if code := runAttachmentUpload([]string{"--resume", journal}, &out, &message, profiles, tokens, uploads); code != 1 || !strings.Contains(message.String(), "new key") || strings.Contains(message.String(), "--resume") {
		t.Fatal(code, message.String())
	}
	out.Reset()
	if code := runRemoteAttachments([]string{"list", path}, &out, &message, profiles, tokens, metadata); code != 0 || !strings.Contains(out.String(), lifecycleAttachment+"  revision 1  ready") {
		t.Fatal(code, out.String(), message.String())
	}
	if code := runRemoteAttachments([]string{"delete", path, lifecycleAttachment, "--revision", "1", "--yes"}, &out, &message, profiles, tokens, metadata); code != 0 || metadata.dropped != path+"/"+lifecycleAttachment {
		t.Fatal(code, message.String(), metadata.dropped)
	}
	for _, args := range [][]string{{"delete", path, lifecycleAttachment, "--revision", "2", "--yes"}, {"list", teamOrganization + "/" + teamItem}} {
		if code := runRemoteAttachments(args, &out, &message, profiles, tokens, metadata); code != 2 {
			t.Error(args, code)
		}
	}
}

func TestOrganizationFileInARequest(t *testing.T) {
	executable := "/usr/bin/true"
	if runtime.GOOS == "windows" {
		executable = os.Args[0]
	}
	binding := teamVault + "/" + teamItem + ":" + lifecycleAttachment
	run := func(binding string, refuse error) (int, *attachmentPreflightVault, *lifecycleActions, string) {
		vault, actions := &attachmentPreflightVault{err: refuse}, &lifecycleActions{intents: map[string]actionintent.Intent{}}
		var out, message bytes.Buffer
		code := createActionRequest(context.Background(), []string{"--summary", "Synthetic", "--inject-file", binding, "--", executable}, &out, &message, account.Profile{OrganizationID: personalOrg}, "synthetic", vault, actions)
		return code, vault, actions, message.String()
	}
	if code, vault, actions, message := run(binding+":1:CERT", nil); code != 0 || len(actions.requests) != 1 || len(vault.checked) != 1 ||
		actionintent.ItemPath(vault.checked[0].Vault, vault.checked[0].ItemID) != teamVault+"/"+teamItem {
		t.Fatal(code, message)
	}
	if code, _, actions, message := run(binding+":1:CERT", remote.ErrOrganizationFileMissing); code != 1 || len(actions.requests) != 0 || !strings.Contains(message, "no such file") {
		t.Fatal(code, message)
	}
	for _, wrong := range []string{binding + ":2:CERT", personalOrg + "/" + personalVaultID + "/" + teamItem + ":" + lifecycleAttachment + ":1:CERT"} {
		if code, _, actions, _ := run(wrong, errors.New("unused")); code != 2 || len(actions.requests) != 0 {
			t.Error(wrong, code)
		}
	}
}
