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
	"github.com/c6svault/cli/internal/typedvault"
)

// MetadataItems is a metadata-only view of the current hosted Personal
// vault. No secret envelope is authenticated/decrypted and no field values are
// returned. A server that knows itemViewHeader does not even send them. Commands that
// name their items use ItemMetadata, which does not read the whole vault.
//
// It also notices a conversion of the vault (RFC 0025) and a change of its keys (RFC 0039):
// the metadata key changes with them.
func (s *VaultService) MetadataItems(ctx context.Context, profile account.Profile, accessToken string) ([]typedvault.ItemMetadata, error) {
	return s.followingKeys(ctx, profile, accessToken, 1, func() ([]typedvault.ItemMetadata, error) {
		return s.metadataItems(ctx, profile, accessToken, nil)
	})
}

// ItemMetadata is MetadataItems for the named items only. An item that the vault does not
// have is missing in the result. Without any item it only checks the vault's keys.
func (s *VaultService) ItemMetadata(ctx context.Context, profile account.Profile, accessToken string, itemIDs []string) ([]typedvault.ItemMetadata, error) {
	itemIDs = distinctItemIDs(itemIDs)
	return s.followingKeys(ctx, profile, accessToken, max(1, len(itemIDs)), func() ([]typedvault.ItemMetadata, error) {
		return s.metadataItems(ctx, profile, accessToken, itemIDs)
	})
}

// followingKeys repeats a read once after the vault's keys changed. Fewer items than expected
// say too little about the keys, so they are checked then.
func (s *VaultService) followingKeys(ctx context.Context, profile account.Profile, accessToken string, expected int, read func() ([]typedvault.ItemMetadata, error)) ([]typedvault.ItemMetadata, error) {
	items, err := read()
	connection, statusErr := s.Status(profile.ID)
	if statusErr != nil || !connection.Connected {
		return items, err
	}
	var unreadable *ItemDocumentError
	// This CLI may write next.
	if errors.As(err, &unreadable) || keysChanged(err) || (err == nil && len(items) < expected) {
		if followed, followErr := s.followKeys(ctx, profile, accessToken, connection); followErr != nil {
			return nil, followErr
		} else if followed {
			return read()
		}
	}
	if err == nil {
		s.enrolInBackground(ctx, profile, accessToken, connection)
	}
	return items, err
}

// metadataItems reads the whole vault when itemIDs is nil.
func (s *VaultService) metadataItems(ctx context.Context, profile account.Profile, accessToken string, itemIDs []string) ([]typedvault.ItemMetadata, error) {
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
	var values []encryptedItem
	if itemIDs == nil {
		values, e = s.allEncryptedItems(ctx, ep, accessToken, conn.Generation, true)
	} else {
		values, e = s.encryptedItems(ctx, profile, accessToken, conn, itemIDs, true)
	}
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
		if head.MetadataEnvelope == nil || len(*head.MetadataEnvelope) > maxEnvelopeTextBytes || strings.ContainsAny(*head.MetadataEnvelope, "\r\n") {
			return nil, ErrInvalidResponse
		}
		metadata, e := base64.RawURLEncoding.Strict().DecodeString(*head.MetadataEnvelope)
		if e != nil || len(metadata) > maxEnvelopeBytes || cryptobox.ValidateEnvelopeShape(metadata, cryptobox.ClassificationMetadata) != nil {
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
