package remote

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/endpointpolicy"
)

var ErrAttachmentJournal = errors.New("attachment journal is invalid or belongs to another destination")

// AttachmentUploadPlan contains ciphertext and routing metadata only. Never add
// filenames, source paths, plaintext digests, tokens or unwrapped keys here.
type AttachmentUploadPlan struct {
	SchemaVersion  int    `json:"schemaVersion"`
	Kind           string `json:"kind"`
	Server         string `json:"server"`
	ProfileID      string `json:"profileId"`
	OrganizationID string `json:"organizationId"`
	VaultID        string `json:"vaultId"`
	// Epoch is the key of an organization's vault that sealed the file, and 0 in the Personal one.
	Epoch      uint64            `json:"epoch,omitempty"`
	Attachment RestoreAttachment `json:"attachment"`
}

type AttachmentUploadResult struct {
	ID              string `json:"id"`
	ItemID          string `json:"itemId"`
	VaultID         string `json:"vaultId"`
	Revision        uint64 `json:"revision"`
	State           string `json:"state"`
	PlaintextLength int    `json:"plaintextLength"`
	// AgentPolicy is empty when a CLI without the vault root resumes a journal: it cannot
	// read the policy back.
	AgentPolicy string `json:"agentPolicy,omitempty"`
}

// ValidateAttachmentUploadInput is also used before opening credentials/files.
func ValidateAttachmentUploadInput(itemID, name, mediaType, policy string) bool {
	if !validIdentifier(itemID, "itm_") || name == "" || name == "." || name == ".." || len(name) > 255 ||
		!utf8.ValidString(name) || strings.ContainsAny(name, "/\\:") || strings.IndexFunc(name, unicode.IsControl) >= 0 ||
		len(mediaType) > 255 || strings.IndexFunc(mediaType, unicode.IsControl) >= 0 ||
		(policy != "reference_only" && policy != "approved_injection" && policy != "never_agent") {
		return false
	}
	t, _, err := mime.ParseMediaType(mediaType)
	return err == nil && strings.Contains(t, "/")
}

func (s *VaultService) PlanAttachmentUpload(profile account.Profile, itemID, name, mediaType, policy string, data []byte) (AttachmentUploadPlan, error) {
	if !ValidateAttachmentUploadInput(itemID, name, mediaType, policy) || len(data) > attachmentcrypto.MaximumCiphertextBytes-28 {
		return AttachmentUploadPlan{}, ErrAttachmentJournal
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return AttachmentUploadPlan{}, err
	}
	if !connection.Connected {
		return AttachmentUploadPlan{}, ErrNotRegistered
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return AttachmentUploadPlan{}, err
	}
	// Do not clear store-owned key slices: injected stores may return shared data.
	return s.planUpload(profile, profile.OrganizationID, connection.VaultID, itemID, func(ctx attachmentcrypto.Context) ([]byte, []byte, string, error) {
		return attachmentcrypto.Seal(root, data, name, mediaType, policy, ctx, s.random)
	})
}

// PlanDirectAttachmentUpload is for a CLI without the vault root. It fails with
// ErrNoWriteKey until the owner's app has published the vault's write key.
func (s *VaultService) PlanDirectAttachmentUpload(ctx context.Context, profile account.Profile, token, itemID, name, mediaType, policy string, data []byte) (AttachmentUploadPlan, error) {
	if !ValidateAttachmentUploadInput(itemID, name, mediaType, policy) || len(data) > attachmentcrypto.MaximumCiphertextBytes-28 {
		return AttachmentUploadPlan{}, ErrAttachmentJournal
	}
	writer, err := s.directWriter(ctx, profile, token)
	if err != nil {
		return AttachmentUploadPlan{}, err
	}
	return s.planUpload(profile, profile.OrganizationID, writer.sender.VaultID, itemID, func(ctx attachmentcrypto.Context) ([]byte, []byte, string, error) {
		return attachmentcrypto.SealWith(data, name, mediaType, policy, ctx, s.random, func(payload []byte) ([]byte, error) {
			return writer.sealFile(ctx, payload, s.random)
		})
	})
}

func (s *VaultService) planUpload(profile account.Profile, organizationID, vaultID, itemID string, seal func(attachmentcrypto.Context) ([]byte, []byte, string, error)) (AttachmentUploadPlan, error) {
	entropy := make([]byte, 16)
	if _, err := io.ReadFull(s.random, entropy); err != nil {
		return AttachmentUploadPlan{}, ErrAttachmentJournal
	}
	id := "att_" + base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding).EncodeToString(entropy)
	ctx := attachmentcrypto.Context{OrganizationID: organizationID, VaultID: vaultID, ItemID: itemID, AttachmentID: id, Revision: 1}
	metadata, ciphertext, digest, err := seal(ctx)
	if err != nil {
		return AttachmentUploadPlan{}, ErrAttachmentJournal
	}
	reserve, err := randomToken(s.random)
	if err != nil {
		return AttachmentUploadPlan{}, ErrAttachmentJournal
	}
	upload, err := randomToken(s.random)
	if err != nil {
		return AttachmentUploadPlan{}, ErrAttachmentJournal
	}
	return AttachmentUploadPlan{SchemaVersion: 1, Kind: "attachment_upload", Server: profile.Server, ProfileID: profile.ID,
		OrganizationID: organizationID, VaultID: vaultID,
		Attachment: RestoreAttachment{ID: id, ItemID: itemID, Metadata: metadata, Ciphertext: ciphertext, SHA256: digest, ReserveKey: reserve, UploadKey: upload}}, nil
}

// validUploadPlan checks what a journal says by itself.
func validUploadPlan(profile account.Profile, plan AttachmentUploadPlan) bool {
	a := plan.Attachment
	if plan.SchemaVersion != 1 || plan.Kind != "attachment_upload" || !endpointpolicy.SameService(plan.Server, profile.Server) || plan.ProfileID != profile.ID ||
		!validIdentifier(plan.VaultID, "vlt_") || !validIdentifier(a.ID, "att_") || !validIdentifier(a.ItemID, "itm_") ||
		len(a.Metadata) > 64<<10 || len(a.Ciphertext) > attachmentcrypto.MaximumCiphertextBytes || a.ReserveKey == a.UploadKey {
		return false
	}
	for _, key := range []string{a.ReserveKey, a.UploadKey} {
		decoded, err := base64.RawURLEncoding.DecodeString(key)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != key {
			return false
		}
	}
	return true
}

func (s *VaultService) validateAttachmentUpload(profile account.Profile, plan AttachmentUploadPlan) (attachmentcrypto.Metadata, error) {
	invalid := func() (attachmentcrypto.Metadata, error) { return attachmentcrypto.Metadata{}, ErrAttachmentJournal }
	a := plan.Attachment
	if !validUploadPlan(profile, plan) || plan.Epoch != 0 {
		return invalid()
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return attachmentcrypto.Metadata{}, err
	}
	if !connection.Connected || connection.VaultID != plan.VaultID {
		return invalid()
	}
	root, err := s.ownerRoot(profile.ID)
	if errors.Is(err, ErrRootless) {
		return s.validateDirectUpload(profile, connection, a)
	}
	if err != nil {
		return attachmentcrypto.Metadata{}, err
	}
	metadata, plain, err := attachmentcrypto.Open(root, a.Metadata, a.Ciphertext, a.SHA256,
		attachmentcrypto.Context{OrganizationID: plan.OrganizationID, VaultID: plan.VaultID, ItemID: a.ItemID, AttachmentID: a.ID, Revision: 1})
	defer clear(plain)
	if err != nil || !ValidateAttachmentUploadInput(a.ItemID, metadata.Filename, metadata.MediaType, metadata.AgentPolicy) {
		return invalid()
	}
	return metadata, nil
}

func (s *VaultService) ApplyAttachmentUpload(ctx context.Context, profile account.Profile, token string, plan AttachmentUploadPlan) (AttachmentUploadResult, error) {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return AttachmentUploadResult{}, err
	}
	if plan.OrganizationID != profile.OrganizationID {
		return s.applyOrganizationUpload(ctx, profile, token, plan)
	}
	// The check of the journal needs the keys that sealed it, so a change after this line can't mix them.
	connection, err := s.Status(profile.ID)
	if err != nil {
		return AttachmentUploadResult{}, err
	}
	metadata, err := s.validateAttachmentUpload(profile, plan)
	if err != nil {
		return AttachmentUploadResult{}, err
	}
	if err := s.applyPreparedAttachment(ctx, profile, token, connection.Generation, plan.VaultID, plan.Attachment); err != nil {
		return AttachmentUploadResult{}, err
	}
	return AttachmentUploadResult{ID: plan.Attachment.ID, ItemID: plan.Attachment.ItemID, VaultID: plan.VaultID,
		Revision: 1, State: "ready", PlaintextLength: metadata.PlaintextLength, AgentPolicy: metadata.AgentPolicy}, nil
}
