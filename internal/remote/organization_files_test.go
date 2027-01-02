package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/actionintent"
)

func (h *organizationHTTP) file(r *http.Request, name string, answer func(int, any) (*http.Response, error), refuse func(int, string) (*http.Response, error)) (*http.Response, error) {
	id, isContent := strings.CutSuffix(name, "/content")
	stored, found := h.files[id]
	switch {
	case name == "":
		files := []organizationFileWire{}
		for _, file := range h.files {
			files = append(files, file)
		}
		return answer(200, map[string]any{"items": files})
	case r.Method == http.MethodDelete:
		delete(h.files, id)
		return answer(204, nil)
	case r.Method == http.MethodGet:
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(h.bodies[id])), Header: http.Header{}}, nil
	case isContent:
		body, _ := io.ReadAll(r.Body)
		digest := sha256.Sum256(body)
		if !found || r.Header.Get("Content-Type") != "application/octet-stream" || hex.EncodeToString(digest[:]) != stored.CiphertextSHA256 {
			return refuse(422, "attachment_integrity_mismatch")
		}
		h.bodies[id], stored.State = body, "ready"
	case !found:
		var input struct {
			organizationFileWire
			Epoch uint64 `json:"epoch"`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil || input.Epoch != h.state.Epoch {
			return refuse(409, "organization_vault_epoch")
		}
		stored = input.organizationFileWire
		stored.ID, stored.State, stored.Writer = id, "awaiting_upload", json.RawMessage(`{"cli":true}`)
	}
	h.files[id] = stored
	return answer(200, stored)
}

func TestOrganizationFiles(t *testing.T) {
	service, h, profile, token, root := organizationVaultFixture(t)
	ctx := context.Background()
	if _, err := service.ApplyOrganizationChanges(ctx, profile, token, sharedVault, []actionintent.ItemChange{createChange(sharedItem)}); err != nil {
		t.Fatal(err)
	}
	plan := func(content string) AttachmentUploadPlan {
		t.Helper()
		plan, err := service.PlanOrganizationAttachmentUpload(ctx, profile, token, sharedVault, sharedItem, "synthetic.pem", "application/octet-stream", "approved_injection", []byte(content))
		if err != nil {
			t.Fatal(err)
		}
		journal, _ := json.Marshal(plan)
		if bytes.Contains(journal, []byte("synthetic.pem")) || bytes.Contains(journal, []byte(content)) {
			t.Fatal("the journal shows the file")
		}
		return plan
	}
	first, late := plan("SYNTHETIC_ONE"), plan("SYNTHETIC_TWO")
	// The answer to the content is lost once; the same journal finishes the upload.
	service.http = &loseUploadResponse{next: h}
	if _, err := service.ApplyAttachmentUpload(ctx, profile, token, first); err == nil {
		t.Fatal("reported an upload without its answer")
	}
	result, err := service.ApplyAttachmentUpload(ctx, profile, token, first)
	if err != nil || result.State != "ready" || result.PlaintextLength != len("SYNTHETIC_ONE") || result.VaultID != sharedVault.VaultID || len(h.files) != 1 {
		t.Fatal(result, err)
	}
	for name, change := range map[string]func(*AttachmentUploadPlan){
		"item":    func(p *AttachmentUploadPlan) { p.Attachment.ItemID = newItem },
		"epoch":   func(p *AttachmentUploadPlan) { p.Epoch = 9 },
		"content": func(p *AttachmentUploadPlan) { p.Attachment.Ciphertext = slices.Clone(first.Attachment.Ciphertext) },
	} {
		changed := late
		change(&changed)
		if _, err := service.ApplyAttachmentUpload(ctx, profile, token, changed); !errors.Is(err, ErrAttachmentJournal) {
			t.Errorf("a journal with another %s: %v", name, err)
		}
	}
	// After a key change the old file stays and the unfinished journal is refused.
	h.state.Epoch = 2
	h.publish(root, 2)
	if _, err := service.ApplyAttachmentUpload(ctx, profile, token, late); !errors.Is(err, ErrOrganizationKeyChanged) {
		t.Fatal(err)
	}
	if second, err := service.ApplyAttachmentUpload(ctx, profile, token, plan("SYNTHETIC_TWO")); err != nil || second.ID == result.ID {
		t.Fatal(second, err)
	}
	reference := actionintent.AttachmentReference{Vault: &sharedVault, ItemID: sharedItem, AttachmentID: result.ID, Revision: 1}
	download, err := service.DownloadAttachment(ctx, profile, token, reference)
	if err != nil || !bytes.Equal(download.Ciphertext, first.Attachment.Ciphertext) || download.Context.OrganizationID != sharedVault.OrganizationID || download.Context.VaultID != sharedVault.VaultID {
		t.Fatal(err)
	}
	h.bodies[result.ID] = []byte("another content that is long enough")
	if _, err := service.DownloadAttachment(ctx, profile, token, reference); err == nil {
		t.Fatal("took another content")
	}
	if files, err := service.OrganizationAttachments(ctx, profile, token, sharedVault, sharedItem); err != nil || len(files) != 2 || files[0].Filename != "" || files[0].PlaintextLength != nil {
		t.Fatal(files, err)
	}
	if err := service.DeleteOrganizationAttachment(ctx, profile, token, sharedVault, sharedItem, late.Attachment.ID); !errors.Is(err, ErrOrganizationFileMissing) {
		t.Fatal(err)
	}
	if err := service.DeleteOrganizationAttachment(ctx, profile, token, sharedVault, sharedItem, result.ID); err != nil || len(h.files) != 1 {
		t.Fatal(err)
	}
	if err := service.DeleteOrganizationItem(ctx, profile, token, sharedVault, sharedItem, 1); err != nil || !h.shared[sharedItem].Deleted {
		t.Fatal("an item with its files", err)
	}
	h.state.Role = "view"
	if _, err := service.PlanOrganizationAttachmentUpload(ctx, profile, token, sharedVault, sharedItem, "a", "text/plain", "reference_only", nil); !errors.Is(err, ErrOrganizationVaultRole) {
		t.Fatal(err)
	}
}
