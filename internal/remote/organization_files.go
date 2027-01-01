package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/attachmentcrypto"
)

const maximumItemFiles = 100

// organizationFileWire is a file of an item in an organization's vault (RFC 0033). It never
// changes, so its revision is always 1.
type organizationFileWire struct {
	ID               string          `json:"id"`
	MetadataEnvelope string          `json:"metadataEnvelope"`
	CiphertextLength int64           `json:"ciphertextLength"`
	CiphertextSHA256 string          `json:"ciphertextSha256"`
	State            string          `json:"state"`
	Writer           json.RawMessage `json:"writer"`
	CreatedAt        time.Time       `json:"createdAt"`
}

func (s *VaultService) organizationFiles(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference, itemID string) ([]organizationFileWire, error) {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return nil, err
	}
	if vault.OrganizationID == profile.OrganizationID {
		return nil, ErrPersonalOrganization
	}
	if !vault.Valid() || !validIdentifier(itemID, "itm_") || itemID == vault.NameItemID() {
		return nil, ErrRemoteRejected
	}
	var list struct {
		Items []organizationFileWire `json:"items"`
	}
	if err := s.organizationCall(ctx, profile, token, http.MethodGet, organizationVaultPath(vault)+"/items/"+itemID+"/attachments", nil, nil, &list); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, file := range list.Items {
		if !validIdentifier(file.ID, "att_") || seen[file.ID] || (file.State != "ready" && file.State != "awaiting_upload") {
			return nil, ErrInvalidResponse
		}
		seen[file.ID] = true
	}
	if len(list.Items) > maximumItemFiles {
		return nil, ErrInvalidResponse
	}
	return list.Items, nil
}

// OrganizationAttachments lists the files of one item. No CLI can read their names.
func (s *VaultService) OrganizationAttachments(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference, itemID string) ([]AttachmentMetadata, error) {
	files, err := s.organizationFiles(ctx, profile, token, vault, itemID)
	if err != nil {
		return nil, err
	}
	out := make([]AttachmentMetadata, len(files))
	for index, file := range files {
		out[index] = AttachmentMetadata{ID: file.ID, ItemID: itemID, Revision: 1, State: file.State}
	}
	return out, nil
}

// DeleteOrganizationAttachment needs no key of the vault.
func (s *VaultService) DeleteOrganizationAttachment(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference, itemID, attachmentID string) error {
	files, err := s.organizationFiles(ctx, profile, token, vault, itemID)
	if err != nil {
		return err
	}
	// The server answers a second deletion like the first one, so a wrong ID is found here.
	for _, file := range files {
		if file.ID == attachmentID {
			return s.organizationCall(ctx, profile, token, http.MethodDelete, organizationVaultPath(vault)+"/items/"+itemID+"/attachments/"+attachmentID, nil, nil, nil)
		}
	}
	return ErrOrganizationFileMissing
}

func (s *VaultService) findOrganizationAttachment(ctx context.Context, profile account.Profile, token string, reference actionintent.AttachmentReference) (resolvedAttachment, error) {
	files, err := s.organizationFiles(ctx, profile, token, *reference.Vault, reference.ItemID)
	if err != nil {
		return resolvedAttachment{}, err
	}
	for _, file := range files {
		if file.ID != reference.AttachmentID || reference.Revision != 1 || file.State != "ready" {
			continue
		}
		if file.CiphertextLength < 28 || file.CiphertextLength > attachmentcrypto.MaximumCiphertextBytes || len(file.CiphertextSHA256) != 64 {
			return resolvedAttachment{}, ErrInvalidResponse
		}
		return resolvedAttachment{context: attachmentcrypto.Context{OrganizationID: reference.Vault.OrganizationID, VaultID: reference.Vault.VaultID,
			ItemID: reference.ItemID, AttachmentID: file.ID, Revision: 1}, ciphertextLength: file.CiphertextLength, ciphertextSHA256: file.CiphertextSHA256}, nil
	}
	return resolvedAttachment{}, ErrOrganizationFileMissing
}

// PlanOrganizationAttachmentUpload seals a file for the vault without sending anything.
func (s *VaultService) PlanOrganizationAttachmentUpload(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference, itemID, name, mediaType, policy string, data []byte) (AttachmentUploadPlan, error) {
	if !ValidateAttachmentUploadInput(itemID, name, mediaType, policy) || itemID == vault.NameItemID() || len(data) > attachmentcrypto.MaximumCiphertextBytes-28 {
		return AttachmentUploadPlan{}, ErrAttachmentJournal
	}
	access, err := s.openOrganizationVault(ctx, profile, token, vault)
	if err != nil {
		return AttachmentUploadPlan{}, err
	}
	if access.state.Role == "view" {
		return AttachmentUploadPlan{}, ErrOrganizationVaultRole
	}
	if err := s.useOrganizationEpoch(access); err != nil {
		return AttachmentUploadPlan{}, err
	}
	writer := access.keys[access.state.Epoch].Writer
	plan, err := s.planUpload(profile, vault.OrganizationID, vault.VaultID, itemID, func(context attachmentcrypto.Context) ([]byte, []byte, string, error) {
		return attachmentcrypto.SealWith(data, name, mediaType, policy, context, s.random, func(payload []byte) ([]byte, error) {
			return writer.SealFile(itemID, context.AttachmentID, payload, s.random)
		})
	})
	plan.Epoch = access.state.Epoch
	return plan, err
}

func (s *VaultService) applyOrganizationUpload(ctx context.Context, profile account.Profile, token string, plan AttachmentUploadPlan) (AttachmentUploadResult, error) {
	fail := func(err error) (AttachmentUploadResult, error) { return AttachmentUploadResult{}, err }
	a, vault := plan.Attachment, actionintent.VaultReference{OrganizationID: plan.OrganizationID, VaultID: plan.VaultID}
	if !validUploadPlan(profile, plan) || !vault.Valid() || plan.Epoch == 0 || plan.Epoch > math.MaxInt64 {
		return fail(ErrAttachmentJournal)
	}
	access, err := s.openOrganizationVault(ctx, profile, token, vault)
	if err != nil {
		return fail(err)
	}
	if err := s.useOrganizationEpoch(access); err != nil {
		return fail(err)
	}
	key, found := access.keys[plan.Epoch]
	digest := sha256.Sum256(a.Ciphertext)
	if !found || len(a.Ciphertext) < 28 || hex.EncodeToString(digest[:]) != a.SHA256 || !key.Writer.WroteFile(a.ItemID, a.ID, a.Metadata) {
		return fail(ErrAttachmentJournal)
	}
	path := organizationVaultPath(vault) + "/items/" + a.ItemID + "/attachments/" + a.ID
	body := map[string]any{"epoch": plan.Epoch, "metadataEnvelope": encode(a.Metadata), "ciphertextLength": len(a.Ciphertext), "ciphertextSha256": a.SHA256}
	var stored organizationFileWire
	matches := func() bool {
		return stored.ID == a.ID && stored.MetadataEnvelope == encode(a.Metadata) && stored.CiphertextLength == int64(len(a.Ciphertext)) && stored.CiphertextSHA256 == a.SHA256
	}
	if err := s.organizationCall(ctx, profile, token, http.MethodPut, path, nil, body, &stored); err != nil {
		return fail(err)
	}
	if matches() && stored.State == "awaiting_upload" {
		if err := s.organizationCall(ctx, profile, token, http.MethodPut, path+"/content", nil, a.Ciphertext, &stored); err != nil {
			return fail(err)
		}
	}
	if !matches() || stored.State != "ready" {
		return fail(ErrInvalidResponse)
	}
	return AttachmentUploadResult{ID: a.ID, ItemID: a.ItemID, VaultID: plan.VaultID, Revision: 1, State: "ready", PlaintextLength: len(a.Ciphertext) - 28}, nil
}

// DeleteOrganizationItem deletes an item with its files. It needs no key of the vault.
func (s *VaultService) DeleteOrganizationItem(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference, itemID string, revision uint64) error {
	if revision == 0 {
		return ErrRemoteRejected
	}
	files, err := s.organizationFiles(ctx, profile, token, vault, itemID)
	if err != nil {
		return err
	}
	query := url.Values{"revision": {strconv.FormatUint(revision, 10)}}
	for _, file := range files {
		query.Add("file", file.ID)
	}
	return s.organizationCall(ctx, profile, token, http.MethodDelete, organizationVaultPath(vault)+"/items/"+itemID, query, nil, nil)
}

// organizationBody encodes what organizationCall sends: bytes as they are, the rest as JSON.
func organizationBody(body any) (io.Reader, string, error) {
	if body == nil {
		return http.NoBody, "", nil
	}
	if content, ok := body.([]byte); ok {
		return bytes.NewReader(content), "application/octet-stream", nil
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, "", err
	}
	return bytes.NewReader(encoded), "application/json", nil
}
