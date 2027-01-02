package remote

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"sort"
	"strings"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/cryptobox"
	"github.com/c6svault/cli/internal/secretfields"
	"github.com/c6svault/cli/internal/typedvault"
)

// MetadataItems is a metadata-only view of the current hosted Personal
// vault. Existing encrypted list pages are used, but no secret envelope is
// authenticated/decrypted and no field values are returned.
//
// It also notices a conversion of the vault (RFC 0025) and a change of its keys (RFC 0039):
// the metadata key changes with them.
func (s *VaultService) MetadataItems(ctx context.Context, profile account.Profile, accessToken string) ([]typedvault.ItemMetadata, error) {
	items, err := s.metadataItems(ctx, profile, accessToken)
	connection, statusErr := s.Status(profile.ID)
	if statusErr != nil || !connection.Connected {
		return items, err
	}
	var unreadable *ItemDocumentError
	// An empty list says nothing about the vault's keys, and this CLI may write next.
	if errors.As(err, &unreadable) || keysChanged(err) || (err == nil && len(items) == 0) {
		if followed, followErr := s.followKeys(ctx, profile, accessToken, connection); followErr != nil {
			return nil, followErr
		} else if followed {
			return s.metadataItems(ctx, profile, accessToken)
		}
	}
	if err == nil {
		s.enrolInBackground(ctx, profile, accessToken, connection)
	}
	return items, err
}

func (s *VaultService) metadataItems(ctx context.Context, profile account.Profile, accessToken string) ([]typedvault.ItemMetadata, error) {
	if e := validateInputs(profile, accessToken, s.now()); e != nil {
		return nil, e
	}
	conn, e := s.Status(profile.ID)
	if e != nil {
		return nil, e
	}
	if !conn.Connected {
		return nil, ErrNotRegistered
	}
	ep, e := endpoint(profile.Server, "/v1/vaults/"+conn.VaultID+"/items")
	if e != nil {
		return nil, e
	}
	values, e := s.allEncryptedItems(ctx, ep, accessToken, conn.Generation)
	if e != nil {
		return nil, e
	}
	bundle, e := loadBundle(s.rootKeys, profile.ID, profile.OrganizationID, conn.VaultID, conn.DeviceID)
	if e != nil {
		return nil, e
	}
	out := make([]typedvault.ItemMetadata, 0, len(values))
	const maxEnvelopeBytes = 64 << 10
	const maxEnvelopeTextBytes = (maxEnvelopeBytes*4 + 2) / 3
	const maxValuesTextBytes = (secretfields.MaxValuesBytes*4 + 2) / 3
	for _, head := range values {
		if head.VaultID != conn.VaultID || head.Revision == 0 || head.Revision > math.MaxInt64 {
			return nil, ErrInvalidResponse
		}
		if head.Deleted {
			if head.Revision < 2 || head.MetadataEnvelope != nil || head.SecretEnvelope != nil {
				return nil, ErrInvalidResponse
			}
			continue
		}
		if head.MetadataEnvelope == nil || head.SecretEnvelope == nil || len(*head.MetadataEnvelope) > maxEnvelopeTextBytes || len(*head.SecretEnvelope) > maxValuesTextBytes || strings.ContainsAny(*head.MetadataEnvelope, "\r\n") || strings.ContainsAny(*head.SecretEnvelope, "\r\n") {
			return nil, ErrInvalidResponse
		}
		metadata, e1 := base64.RawURLEncoding.Strict().DecodeString(*head.MetadataEnvelope)
		secret, e2 := base64.RawURLEncoding.Strict().DecodeString(*head.SecretEnvelope)
		if errors.Join(e1, e2) != nil || len(metadata) > maxEnvelopeBytes || cryptobox.ValidateEnvelopeShape(metadata, cryptobox.ClassificationMetadata) != nil || !validSecretShape(secret) {
			return nil, ErrInvalidResponse
		}
		summary, e := typedvault.OpenItemMetadataWithKey(bundle.MetadataKey, profile.OrganizationID, conn.VaultID, head.ID, head.Revision, metadata)
		if e != nil {
			return nil, &ItemDocumentError{ItemID: head.ID, Revision: head.Revision}
		}
		out = append(out, summary)
	}
	sortItems(out)
	return out, nil
}

func sortItems(items []typedvault.ItemMetadata) {
	sort.Slice(items, func(i, j int) bool {
		a, b := strings.ToLower(items[i].Title), strings.ToLower(items[j].Title)
		if a == b {
			return items[i].ID < items[j].ID
		}
		return a < b
	})
}

// GroupingSummaries preserves the dedicated metadata-only grouping projection.
func (s *VaultService) GroupingSummaries(ctx context.Context, profile account.Profile, accessToken string) ([]typedvault.GroupSummary, error) {
	items, err := s.MetadataItems(ctx, profile, accessToken)
	if err != nil {
		return nil, err
	}
	return typedvault.GroupSummaries(items), nil
}
