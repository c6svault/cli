package remote

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/cryptobox"
	"github.com/c6svault/cli/internal/directwrite"
	"github.com/c6svault/cli/internal/secretfields"
	"github.com/c6svault/cli/internal/typedvault"
)

// ErrNoWriteKey means this CLI cannot write without approval yet (RFC 0024): the server does
// not support it, or no app of the owner has published the vault's write key for this CLI.
var ErrNoWriteKey = errors.New("this CLI has no write key yet; open c6s on your iPhone or Mac once and try again")

type directWriter struct {
	sender      directwrite.Sender
	key         directwrite.WriteKey
	metadataKey []byte
	// fields replaces sender and key in a converted vault (RFC 0025).
	fields *secretfields.Writer
	// connection names the vault and the generation of its keys.
	connection VaultConnection
}

func (w directWriter) sealFile(attachment attachmentcrypto.Context, payload []byte, random io.Reader) ([]byte, error) {
	if w.fields != nil {
		return w.fields.SealFile(attachment.ItemID, attachment.AttachmentID, payload, random)
	}
	return w.sender.SealFile(w.key, attachment.ItemID, attachment.AttachmentID, attachment.Revision, payload, random)
}

func (s *VaultService) directWriter(ctx context.Context, profile account.Profile, token string) (directWriter, error) {
	return withCurrentKeys(ctx, s, profile, token, func() (directWriter, error) { return s.openWriter(ctx, profile, token) })
}

func (s *VaultService) openWriter(ctx context.Context, profile account.Profile, token string) (directWriter, error) {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return directWriter{}, err
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return directWriter{}, err
	}
	if !connection.Connected {
		return directWriter{}, ErrNotRegistered
	}
	if !connection.Rootless {
		return directWriter{}, ErrNoWriteKey
	}
	url, err := endpoint(profile.Server, "/v1/vaults/"+connection.VaultID+"/write-keys")
	if err != nil {
		return directWriter{}, err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	nameKeys(request, connection.Generation)
	var page struct {
		Items []struct {
			DeviceID string `json:"deviceId"`
			KEM      int    `json:"kem"`
			Envelope string `json:"envelope"`
		} `json:"items"`
	}
	if err := s.sendJSON(request, &page); err != nil {
		var rejected *Rejection
		if errors.As(err, &rejected) && (rejected.StatusCode == http.StatusNotFound || rejected.StatusCode == http.StatusForbidden) {
			return directWriter{}, ErrNoWriteKey
		}
		return directWriter{}, err
	}
	published := []byte(nil)
	for _, item := range page.Items {
		if item.DeviceID != connection.DeviceID || item.Envelope == "" {
			continue
		}
		if published, err = base64.RawURLEncoding.Strict().DecodeString(item.Envelope); err != nil {
			return directWriter{}, ErrInvalidResponse
		}
	}
	if published == nil {
		return directWriter{}, ErrNoWriteKey
	}
	converted := secretfields.IsPublishedKey(published)
	state, err := s.loadHybridState(profile.ID, connection.DeviceID)
	if err != nil {
		return directWriter{}, err
	}
	if converted && state.Format == formatOriginal {
		// The key of a converted vault is sealed under this CLI's new channel key.
		if _, err := s.followKeys(ctx, profile, token, connection); err != nil {
			return directWriter{}, err
		}
		if state, err = s.loadHybridState(profile.ID, connection.DeviceID); err != nil {
			return directWriter{}, err
		}
	}
	if converted != (state.Format == formatSealedFields) {
		return directWriter{}, ErrNoWriteKey
	}
	bundle, err := loadBundle(s.rootKeys, profile.ID, profile.OrganizationID, connection.VaultID, connection.DeviceID)
	if err != nil {
		return directWriter{}, err
	}
	writer := directWriter{sender: directwrite.Sender{OrganizationID: profile.OrganizationID, VaultID: connection.VaultID,
		DeviceID: connection.DeviceID, ChannelKey: bundle.ChannelKey}, metadataKey: bundle.MetadataKey, connection: connection}
	if converted {
		writer.fields, err = secretfields.NewWriter(bundle.ChannelKey, published, profile.OrganizationID, connection.VaultID, connection.DeviceID)
	} else {
		writer.key, err = writer.sender.OpenWriteKey(published)
	}
	// A key in a newer format is not an error: the owner approves the change instead.
	if err != nil {
		return directWriter{}, ErrNoWriteKey
	}
	return writer, nil
}

// UnsealedChangeError means that one change could not be prepared, so none was written.
type UnsealedChangeError struct {
	ItemID string
	Err    error
}

func (e *UnsealedChangeError) Error() string { return e.Err.Error() }
func (e *UnsealedChangeError) Unwrap() error { return e.Err }

var errItemChanged = errors.New("the item changed meanwhile; inspect it again")

// ApplyChanges writes item changes to a converted vault without approval, one after another,
// and returns how many the server stored. It copies the values that a change does not touch,
// so it never needs to read one. ErrNoWriteKey means that none was written.
func (s *VaultService) ApplyChanges(ctx context.Context, profile account.Profile, token string, changes []actionintent.ItemChange) (int, error) {
	writer, err := s.directWriter(ctx, profile, token)
	if err != nil {
		return 0, err
	}
	if writer.fields == nil {
		return 0, ErrNoWriteKey
	}
	sealer := typedvault.ItemSealer{OrganizationID: profile.OrganizationID, VaultID: writer.sender.VaultID, MetadataKey: writer.metadataKey, Writer: writer.fields, Random: s.random}
	url, err := endpoint(profile.Server, "/v1/vaults/"+writer.sender.VaultID+"/items")
	if err != nil {
		return 0, err
	}
	current := map[string]*typedvault.SealedItem{}
	for _, change := range changes {
		if change.Op == "create" {
			continue
		}
		heads, err := s.allEncryptedItems(ctx, url, token, writer.connection.Generation)
		if err != nil {
			return 0, err
		}
		for _, head := range heads {
			if head.Deleted || head.VaultID != writer.sender.VaultID || head.MetadataEnvelope == nil || head.SecretEnvelope == nil {
				continue
			}
			metadata, e1 := base64.RawURLEncoding.Strict().DecodeString(*head.MetadataEnvelope)
			values, e2 := base64.RawURLEncoding.Strict().DecodeString(*head.SecretEnvelope)
			if errors.Join(e1, e2) != nil {
				return 0, ErrInvalidResponse
			}
			current[head.ID] = &typedvault.SealedItem{Revision: head.Revision, MetadataEnvelope: metadata, Values: values}
		}
		break
	}
	// Seal everything first, so that a change that cannot be sealed leaves nothing half done.
	sealed := make([]typedvault.SealedItem, len(changes))
	for index, change := range changes {
		item := current[change.ItemID]
		if change.Op != "create" && (item == nil || change.Revision == nil || item.Revision != *change.Revision) {
			return 0, &UnsealedChangeError{change.ItemID, errItemChanged}
		}
		if sealed[index], err = sealer.Apply(item, change); err != nil {
			return 0, &UnsealedChangeError{change.ItemID, err}
		}
	}
	for index, item := range sealed {
		if err := s.putEnvelopes(ctx, profile, token, writer.connection, typedvault.Item{ID: changes[index].ItemID, Revision: item.Revision}, item.MetadataEnvelope, item.Values); err != nil {
			var rejected *Rejection
			if index == 0 && errors.As(err, &rejected) && rejected.StatusCode == http.StatusForbidden {
				return 0, ErrNoWriteKey
			}
			return index, err
		}
	}
	return len(sealed), nil
}

// PutDirect writes whole items without approval, one after another, and returns how many the
// server stored. ErrNoWriteKey means that none was written.
func (s *VaultService) PutDirect(ctx context.Context, profile account.Profile, token string, items []typedvault.Item) (int, error) {
	writer, err := s.directWriter(ctx, profile, token)
	if err != nil {
		return 0, err
	}
	if writer.fields != nil {
		return 0, ErrNoWriteKey
	}
	for index, item := range items {
		metadata, payload, err := typedvault.SealMetadataWithKey(writer.metadataKey, profile.OrganizationID, writer.sender.VaultID, item, s.random)
		if err != nil {
			return index, errors.New("seal remote typed item")
		}
		secret, err := writer.sender.SealItem(writer.key, item.ID, item.Revision, metadata, payload, s.random)
		clear(payload)
		if err != nil {
			return index, errors.New("seal remote typed item")
		}
		if err := s.putEnvelopes(ctx, profile, token, writer.connection, item, metadata, secret); err != nil {
			var rejected *Rejection
			if index == 0 && errors.As(err, &rejected) && rejected.StatusCode == http.StatusForbidden {
				return 0, ErrNoWriteKey
			}
			return index, err
		}
	}
	return len(items), nil
}

// validateDirectUpload authenticates a journal as far as a CLI without the root can: it
// sealed these details for this file, and the ciphertext is the one that the journal names.
func (s *VaultService) validateDirectUpload(profile account.Profile, connection VaultConnection, a RestoreAttachment) (attachmentcrypto.Metadata, error) {
	bundle, err := loadBundle(s.rootKeys, profile.ID, profile.OrganizationID, connection.VaultID, connection.DeviceID)
	if err != nil {
		return attachmentcrypto.Metadata{}, err
	}
	sender := directwrite.Sender{OrganizationID: profile.OrganizationID, VaultID: connection.VaultID, DeviceID: connection.DeviceID, ChannelKey: bundle.ChannelKey}
	digest := sha256.Sum256(a.Ciphertext)
	wrote := sender.WroteFile(a.ItemID, a.ID, 1, a.Metadata) ||
		secretfields.WroteFile(bundle.ChannelKey, profile.OrganizationID, connection.VaultID, connection.DeviceID, a.ItemID, a.ID, a.Metadata)
	if len(a.Ciphertext) < 28 || hex.EncodeToString(digest[:]) != a.SHA256 || !wrote {
		return attachmentcrypto.Metadata{}, ErrAttachmentJournal
	}
	return attachmentcrypto.Metadata{PlaintextLength: len(a.Ciphertext) - 28}, nil
}

func validSecretShape(envelope []byte) bool {
	if secretfields.IsValues(envelope) {
		_, err := secretfields.DecodeValues(envelope)
		return err == nil
	}
	return len(envelope) <= 64<<10 && directwrite.IsDirect(envelope) || cryptobox.ValidateEnvelopeShape(envelope, cryptobox.ClassificationSecret) == nil
}
