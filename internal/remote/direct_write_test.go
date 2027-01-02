package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/directwrite"
	"github.com/c6svault/cli/internal/sealedresult"
	"github.com/c6svault/cli/internal/typedvault"
)

const directDevice = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"

// directFixture is a CLI without the vault root. publish does what the owner's app does.
func directFixture(t *testing.T, h *archiveHTTP) (service *VaultService, profile account.Profile, token string, root []byte, publish func()) {
	t.Helper()
	service, profile, token = archiveServiceFixture(t, h)
	root = bytes.Repeat([]byte{8}, 32)
	bundle, err := sealedresult.BundleFromRoot(root, profile.OrganizationID, archiveVault, directDevice)
	if err != nil {
		t.Fatal(err)
	}
	keys := service.rootKeys.(*memoryState)
	delete(keys.values, rootAccount(profile.ID))
	keys.values[bundleAccount(profile.ID)] = bundle.Bytes()
	return service, profile, token, root, func() {
		envelope, err := directwrite.Sender{OrganizationID: profile.OrganizationID, VaultID: archiveVault, DeviceID: directDevice, ChannelKey: bundle.ChannelKey}.SealWriteKey(root, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		h.writeKeys = `{"items":[{"deviceId":"dev_other"},{"deviceId":"` + directDevice + `","kem":16,"envelope":"` + base64.RawURLEncoding.EncodeToString(envelope) + `"}]}`
	}
}

func TestDirectItemOpensOnlyWithTheRoot(t *testing.T) {
	h := newArchiveHTTP()
	service, profile, token, root, publish := directFixture(t, h)
	item := archiveBackupFixture().Items[0]
	item.Revision = 1
	for _, keys := range []string{"", `{"items":[]}`, `{"items":[{"deviceId":"` + directDevice + `"}]}`, `{"items":[{"deviceId":"` + directDevice + `","kem":100,"envelope":"AAAA"}]}`} {
		h.writeKeys = keys
		if saved, err := service.PutDirect(context.Background(), profile, token, []typedvault.Item{item}); saved != 0 || !errors.Is(err, ErrNoWriteKey) || h.writes != 0 {
			t.Fatal("wrote without a write key", keys, err)
		}
	}
	publish()
	if saved, err := service.PutDirect(context.Background(), profile, token, []typedvault.Item{item}); saved != 1 || err != nil {
		t.Fatal(saved, err)
	}
	stored := h.items[item.ID]
	metadata, _ := base64.RawURLEncoding.DecodeString(*stored.MetadataEnvelope)
	secret, _ := base64.RawURLEncoding.DecodeString(*stored.SecretEnvelope)
	opened, err := typedvault.Open(root, profile.OrganizationID, archiveVault, item.ID, 1, metadata, secret)
	if err != nil || opened.Fields()[0] != item.Fields()[0] {
		t.Fatal("the owner cannot read the item", err)
	}
	if list, err := service.MetadataItems(context.Background(), profile, token); err != nil || len(list) != 1 || list[0].Title != item.Title {
		t.Fatal("the CLI cannot list its own item", err)
	}
	if saved, err := service.PutDirect(context.Background(), profile, token, []typedvault.Item{item}); saved != 0 || err == nil || errors.Is(err, ErrNoWriteKey) {
		t.Fatal("overwrote an existing item", err)
	}
}

func TestDirectUploadResumesWithoutTheRoot(t *testing.T) {
	h := newArchiveHTTP()
	h.items[uploadItemID] = encryptedItem{ID: uploadItemID, VaultID: archiveVault, Revision: 8}
	service, profile, token, root, publish := directFixture(t, h)
	data := []byte("SYNTHETIC_PRIVATE_FILE\r\n")
	plan := func() (AttachmentUploadPlan, error) {
		return service.PlanDirectAttachmentUpload(context.Background(), profile, token, uploadItemID, "synthetic.pem", "application/octet-stream", "never_agent", data)
	}
	if _, err := plan(); !errors.Is(err, ErrNoWriteKey) {
		t.Fatal(err)
	}
	publish()
	upload, err := plan()
	if err != nil || h.writes != 0 {
		t.Fatal(err)
	}
	journal, _ := json.Marshal(upload)
	if bytes.Contains(journal, []byte("synthetic.pem")) || bytes.Contains(journal, []byte("SYNTHETIC_PRIVATE_FILE")) {
		t.Fatal("journal leaked protected data")
	}
	for name, tamper := range map[string]func(*RestoreAttachment){
		"item": func(a *RestoreAttachment) { a.ItemID = "itm_01ARZ3NDEKTSV4RRFFQ69G5FB0" },
		"file": func(a *RestoreAttachment) { a.ID = "att_01ARZ3NDEKTSV4RRFFQ69G5FAV" },
		"details": func(a *RestoreAttachment) {
			a.Metadata = append(bytes.Clone(a.Metadata[:len(a.Metadata)-1]), a.Metadata[len(a.Metadata)-1]^1)
		},
		"ciphertext": func(a *RestoreAttachment) { a.Ciphertext = append(bytes.Clone(a.Ciphertext), 0) },
	} {
		changed := upload
		tamper(&changed.Attachment)
		if _, err := service.ApplyAttachmentUpload(context.Background(), profile, token, changed); !errors.Is(err, ErrAttachmentJournal) || h.writes != 0 {
			t.Fatal("accepted a changed journal", name, err)
		}
	}
	h.failAfterReserve = true
	if _, err := service.ApplyAttachmentUpload(context.Background(), profile, token, upload); err == nil {
		t.Fatal("lost response not reported")
	}
	result, err := service.ApplyAttachmentUpload(context.Background(), profile, token, upload)
	if err != nil || result.State != "ready" || result.PlaintextLength != len(data) || h.newFiles != 1 {
		t.Fatal(result, err)
	}
	details, plain, err := attachmentcrypto.Open(root, upload.Attachment.Metadata, h.bodies[upload.Attachment.ID], upload.Attachment.SHA256,
		attachmentcrypto.Context{OrganizationID: profile.OrganizationID, VaultID: archiveVault, ItemID: uploadItemID, AttachmentID: upload.Attachment.ID, Revision: 1})
	if err != nil || !bytes.Equal(plain, data) || details.Filename != "synthetic.pem" || details.AgentPolicy != "never_agent" {
		t.Fatal("the owner cannot read the file", err)
	}
	files, err := service.Attachments(context.Background(), profile, token, uploadItemID)
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if printed, err := json.Marshal(files); err != nil || bytes.Contains(printed, []byte("plaintextLength")) {
		t.Fatal("printed a size that this CLI cannot know", string(printed), err)
	}
	if _, err := service.PlanAttachmentPolicy(context.Background(), profile, token, uploadItemID, files[0].ID, files[0].Revision, "approved_injection"); !errors.Is(err, ErrRootless) {
		t.Fatal(err)
	}
}
