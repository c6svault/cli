package remote

import (
	"context"
	"encoding/base64"
	"math"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/endpointpolicy"
)

// AttachmentPolicyPlan contains only encrypted data and opaque routing state.
// The authenticated base metadata pins the original file without a plaintext copy.
type AttachmentPolicyPlan struct {
	SchemaVersion  int               `json:"schemaVersion"`
	Kind           string            `json:"kind"`
	Server         string            `json:"server"`
	ProfileID      string            `json:"profileId"`
	OrganizationID string            `json:"organizationId"`
	VaultID        string            `json:"vaultId"`
	BaseRevision   uint64            `json:"baseRevision"`
	BaseMetadata   []byte            `json:"baseMetadata"`
	Attachment     RestoreAttachment `json:"attachment"`
}

type AttachmentPolicyResult struct {
	AttachmentUploadResult
	Changed bool `json:"changed"`
}

// A nil plan is a verified no-op. No journal or remote mutation is necessary.
type AttachmentPolicyPreparation struct {
	Plan   *AttachmentPolicyPlan
	Result AttachmentPolicyResult
}

func ValidateAttachmentPolicyInput(item, attachment, policy string, revision uint64) bool {
	return validIdentifier(item, "itm_") && validIdentifier(attachment, "att_") &&
		revision > 0 && revision < math.MaxInt64 &&
		(policy == "reference_only" || policy == "approved_injection" || policy == "never_agent")
}

func (s *VaultService) PlanAttachmentPolicy(ctx context.Context, profile account.Profile, token, item, attachment string, revision uint64, policy string) (AttachmentPolicyPreparation, error) {
	if !ValidateAttachmentPolicyInput(item, attachment, policy, revision) {
		return AttachmentPolicyPreparation{}, ErrAttachmentJournal
	}
	heads, err := s.Attachments(ctx, profile, token, item)
	if err != nil {
		return AttachmentPolicyPreparation{}, err
	}
	var head *AttachmentMetadata
	for i := range heads {
		if heads[i].ID == attachment {
			head = &heads[i]
			break
		}
	}
	if head == nil || head.Revision != revision || head.State != "ready" {
		return AttachmentPolicyPreparation{}, ErrRestoreConflict
	}
	if head.PlaintextLength == nil {
		return AttachmentPolicyPreparation{}, ErrRootless
	}
	connection, err := s.Status(profile.ID)
	if err != nil || !connection.Connected {
		return AttachmentPolicyPreparation{}, ErrNotRegistered
	}
	result := AttachmentPolicyResult{AttachmentUploadResult: AttachmentUploadResult{
		ID: attachment, ItemID: item, VaultID: connection.VaultID, Revision: revision,
		State: "ready", PlaintextLength: *head.PlaintextLength, AgentPolicy: policy}}
	if head.AgentPolicy == policy {
		return AttachmentPolicyPreparation{Result: result}, nil
	}
	// Explicit owner mutation, not the approved process-injection path. Plaintext
	// remains in this process solely to re-encrypt unchanged bytes.
	old, err := s.prepareAttachment(ctx, profile, token, item, attachment, revision)
	if err != nil {
		return AttachmentPolicyPreparation{}, err
	}
	if old.Context.VaultID != connection.VaultID || base64.RawURLEncoding.EncodeToString(old.MetadataEnvelope) != head.MetadataEnvelope {
		return AttachmentPolicyPreparation{}, ErrRestoreConflict
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return AttachmentPolicyPreparation{}, err
	}
	metadata, plaintext, err := attachmentcrypto.Open(root, old.MetadataEnvelope, old.Ciphertext, old.CiphertextSHA256, old.Context)
	defer clear(plaintext)
	if err != nil {
		return AttachmentPolicyPreparation{}, ErrAttachmentJournal
	}
	if !ValidateAttachmentUploadInput(item, metadata.Filename, metadata.MediaType, policy) {
		return AttachmentPolicyPreparation{}, ErrAttachmentJournal
	}
	newContext := old.Context
	newContext.Revision++
	envelope, ciphertext, digest, err := attachmentcrypto.Seal(root, plaintext, metadata.Filename, metadata.MediaType, policy, newContext, s.random)
	if err != nil {
		return AttachmentPolicyPreparation{}, ErrAttachmentJournal
	}
	reserve, err := randomToken(s.random)
	if err != nil {
		return AttachmentPolicyPreparation{}, ErrAttachmentJournal
	}
	upload, err := randomToken(s.random)
	if err != nil {
		return AttachmentPolicyPreparation{}, ErrAttachmentJournal
	}
	plan := &AttachmentPolicyPlan{SchemaVersion: 1, Kind: "attachment_policy", Server: profile.Server,
		ProfileID: profile.ID, OrganizationID: profile.OrganizationID, VaultID: connection.VaultID,
		BaseRevision: revision, BaseMetadata: old.MetadataEnvelope,
		Attachment: RestoreAttachment{ID: attachment, ItemID: item, Metadata: envelope,
			Ciphertext: ciphertext, SHA256: digest, ReserveKey: reserve, UploadKey: upload}}
	result.Revision++
	result.Changed = true
	return AttachmentPolicyPreparation{Plan: plan, Result: result}, nil
}

func (s *VaultService) validateAttachmentPolicy(profile account.Profile, plan AttachmentPolicyPlan) (attachmentcrypto.Metadata, error) {
	invalid := func() (attachmentcrypto.Metadata, error) { return attachmentcrypto.Metadata{}, ErrAttachmentJournal }
	a := plan.Attachment
	if plan.SchemaVersion != 1 || plan.Kind != "attachment_policy" || !endpointpolicy.SameService(plan.Server, profile.Server) ||
		plan.ProfileID != profile.ID || plan.OrganizationID != profile.OrganizationID ||
		!validIdentifier(plan.VaultID, "vlt_") || !ValidateAttachmentPolicyInput(a.ItemID, a.ID, "reference_only", plan.BaseRevision) ||
		len(plan.BaseMetadata) > 64<<10 || len(a.Metadata) > 64<<10 || len(a.Ciphertext) > attachmentcrypto.MaximumCiphertextBytes || a.ReserveKey == a.UploadKey {
		return invalid()
	}
	for _, key := range []string{a.ReserveKey, a.UploadKey} {
		decoded, err := base64.RawURLEncoding.DecodeString(key)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != key {
			return invalid()
		}
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return attachmentcrypto.Metadata{}, err
	}
	if !connection.Connected || connection.VaultID != plan.VaultID {
		return invalid()
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return attachmentcrypto.Metadata{}, err
	}
	context := attachmentcrypto.Context{OrganizationID: plan.OrganizationID, VaultID: plan.VaultID,
		ItemID: a.ItemID, AttachmentID: a.ID, Revision: plan.BaseRevision}
	base, err := attachmentcrypto.MetadataOnly(root, plan.BaseMetadata, context)
	if err != nil {
		return invalid()
	}
	context.Revision++
	metadata, plain, err := attachmentcrypto.Open(root, a.Metadata, a.Ciphertext, a.SHA256, context)
	defer clear(plain)
	if err != nil || !ValidateAttachmentUploadInput(a.ItemID, metadata.Filename, metadata.MediaType, metadata.AgentPolicy) ||
		base.Filename != metadata.Filename || base.MediaType != metadata.MediaType ||
		base.PlaintextLength != metadata.PlaintextLength || base.PlaintextSHA256 != metadata.PlaintextSHA256 ||
		base.AgentPolicy == metadata.AgentPolicy {
		return invalid()
	}
	return metadata, nil
}

func (s *VaultService) ApplyAttachmentPolicy(ctx context.Context, profile account.Profile, token string, plan AttachmentPolicyPlan) (AttachmentPolicyResult, error) {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return AttachmentPolicyResult{}, err
	}
	metadata, err := s.validateAttachmentPolicy(profile, plan)
	if err != nil {
		return AttachmentPolicyResult{}, err
	}
	// A missing file must not be re-created; only the exact base or this exact
	// replacement may be written. CAS on reservation covers a subsequent race.
	heads, err := s.Attachments(ctx, profile, token, plan.Attachment.ItemID)
	if err != nil {
		return AttachmentPolicyResult{}, err
	}
	a := plan.Attachment
	var current *AttachmentMetadata
	for i := range heads {
		if heads[i].ID == a.ID {
			current = &heads[i]
			break
		}
	}
	if current == nil {
		return AttachmentPolicyResult{}, ErrRestoreConflict
	}
	revision := plan.BaseRevision + 1
	base := current.Revision == plan.BaseRevision && current.State == "ready" &&
		current.MetadataEnvelope == base64.RawURLEncoding.EncodeToString(plan.BaseMetadata)
	replacement := current.Revision == revision && (current.State == "awaiting_upload" || current.State == "ready") &&
		current.MetadataEnvelope == base64.RawURLEncoding.EncodeToString(a.Metadata) && current.CiphertextSHA256 == a.SHA256
	if !base && !replacement {
		return AttachmentPolicyResult{}, ErrRestoreConflict
	}
	if err := s.applyPreparedAttachmentRevision(ctx, profile, token, 1, plan.VaultID, a, revision); err != nil {
		return AttachmentPolicyResult{}, err
	}
	return AttachmentPolicyResult{AttachmentUploadResult: AttachmentUploadResult{ID: a.ID, ItemID: a.ItemID,
		VaultID: plan.VaultID, Revision: revision, State: "ready", PlaintextLength: metadata.PlaintextLength,
		AgentPolicy: metadata.AgentPolicy}, Changed: true}, nil
}
