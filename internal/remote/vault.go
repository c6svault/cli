package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/cryptobox"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/endpointpolicy"
	"github.com/c6svault/cli/internal/sealedresult"
	"github.com/c6svault/cli/internal/typedvault"
)

var ErrApprovalRequired = errors.New("trusted device approval is required")
var ErrVaultKeyMismatch = errors.New("server-provided vault key differs from the stored profile key")

// A vault page may contain up to 100 items and each item may carry two
// base64url-encoded 64 KiB envelopes. Keep this bound aligned with the server
// contract while leaving the smaller control-plane response limit unchanged.
// Items of a converted vault (RFC 0025) carry up to 512 KiB of values.
const maximumVaultResponse = 80 << 20

type VaultConnection struct {
	Connected bool      `json:"connected"`
	VaultID   string    `json:"vaultId,omitempty"`
	DeviceID  string    `json:"deviceId,omitempty"`
	UpdatedAt time.Time `json:"updatedAt,omitempty"`
	// Rootless means this CLI holds no key that opens or writes item values.
	Rootless bool `json:"rootless"`
	// Generation is that of the vault's keys (RFC 0039) which this CLI holds.
	Generation int `json:"-"`
}

type vaultState struct {
	Version        int       `json:"version"`
	ProfileID      string    `json:"profileId"`
	Initialization string    `json:"initializationKey"`
	VaultID        string    `json:"vaultId,omitempty"`
	DeviceID       string    `json:"deviceId,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt,omitempty"`
}

type personalVault struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organizationId"`
	Kind           string    `json:"kind"`
	CreatedAt      time.Time `json:"createdAt"`
}

type wrappedVaultKey struct {
	VaultID            string    `json:"vaultId"`
	DeviceID           string    `json:"deviceId"`
	Algorithm          string    `json:"algorithm"`
	EphemeralPublicKey string    `json:"ephemeralPublicKey"`
	Nonce              string    `json:"nonce"`
	WrappedVaultKey    string    `json:"wrappedVaultKey"`
	CreatedAt          time.Time `json:"createdAt"`
}

type encryptedItem struct {
	ID               string    `json:"id"`
	VaultID          string    `json:"vaultId"`
	Revision         uint64    `json:"revision"`
	MetadataEnvelope *string   `json:"metadataEnvelope"`
	SecretEnvelope   *string   `json:"secretEnvelope"`
	Deleted          bool      `json:"deleted"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type encryptedItemPage struct {
	Items      []encryptedItem `json:"items"`
	NextCursor *string         `json:"nextCursor"`
}

type VaultTombstone struct {
	ID       string `json:"id"`
	Revision uint64 `json:"revision"`
}

// ItemDecryptionError identifies the exact value-free hosted revision that
// could not be authenticated and opened with the selected profile's vault key.
// It intentionally carries no title, field metadata, or ciphertext.
type ItemDecryptionError struct {
	ItemID   string
	Revision uint64
}

func (e *ItemDecryptionError) Error() string { return "decrypt hosted vault item" }

type ItemDocumentError struct {
	ItemID   string
	Revision uint64
}

func (e *ItemDocumentError) Error() string { return "validate hosted vault item document" }

type VaultSnapshot struct {
	Connection VaultConnection   `json:"-"`
	Items      []typedvault.Item `json:"items"`
	Tombstones []VaultTombstone  `json:"tombstones"`
}

type encryptedAttachment struct {
	ID               string    `json:"id"`
	VaultID          string    `json:"vaultId"`
	ItemID           string    `json:"itemId"`
	Revision         uint64    `json:"revision"`
	MetadataEnvelope string    `json:"metadataEnvelope"`
	CiphertextLength int64     `json:"ciphertextLength"`
	CiphertextSHA256 string    `json:"ciphertextSha256"`
	State            string    `json:"state"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type encryptedAttachmentPage struct {
	Items      []encryptedAttachment `json:"items"`
	NextCursor *string               `json:"nextCursor"`
}

type PreparedAttachment struct {
	Context          attachmentcrypto.Context
	Metadata         attachmentcrypto.Metadata
	MetadataEnvelope []byte
	Ciphertext       []byte
	CiphertextSHA256 string
}

type AttachmentMetadata struct {
	ID               string `json:"id"`
	ItemID           string `json:"itemId"`
	Revision         uint64 `json:"revision"`
	Filename         string `json:"filename"`
	MediaType        string `json:"mediaType"`
	PlaintextLength  int    `json:"plaintextLength"`
	AgentPolicy      string `json:"agentPolicy"`
	State            string `json:"state"`
	MetadataEnvelope string `json:"-"`
	CiphertextSHA256 string `json:"-"`
}

func (s *VaultService) Attachments(ctx context.Context, profile account.Profile, accessToken, itemID string) ([]AttachmentMetadata, error) {
	return withCurrentKeys(ctx, s, profile, accessToken, func() ([]AttachmentMetadata, error) {
		return s.attachments(ctx, profile, accessToken, itemID)
	})
}

func (s *VaultService) attachments(ctx context.Context, profile account.Profile, accessToken, itemID string) ([]AttachmentMetadata, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return nil, err
	}
	if !validIdentifier(itemID, "itm_") {
		return nil, ErrInvalidResponse
	}
	connection, err := s.Status(profile.ID)
	if err != nil || !connection.Connected {
		return nil, ErrNotRegistered
	}
	// A rootless CLI can name an attachment in a request but not read its label.
	root, err := s.ownerRoot(profile.ID)
	if err != nil && !errors.Is(err, ErrRootless) {
		return nil, err
	}
	listEndpoint, err := endpoint(profile.Server, "/v1/vaults/"+connection.VaultID+"/items/"+itemID+"/attachments")
	if err != nil {
		return nil, err
	}
	var results []AttachmentMetadata
	var cursor string
	seenCursors := map[string]struct{}{}
	seenIDs := map[string]bool{}
	totalEnvelopeBytes := 0
	for pageNumber := 0; pageNumber < 100; pageNumber++ {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, listEndpoint, nil)
		query := request.URL.Query()
		query.Set("page_size", "100")
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request.URL.RawQuery = query.Encode()
		request.Header.Set("Authorization", "Bearer "+accessToken)
		request.Header.Set("Accept", "application/json")
		nameKeys(request, connection.Generation)
		var page encryptedAttachmentPage
		if err := s.sendJSON(request, &page); err != nil {
			return nil, err
		}
		if len(page.Items) > 100 {
			return nil, ErrInvalidResponse
		}
		for _, value := range page.Items {
			totalEnvelopeBytes += len(value.MetadataEnvelope)
			if totalEnvelopeBytes > 64<<20 || seenIDs[value.ID] || value.VaultID != connection.VaultID || value.ItemID != itemID || !validIdentifier(value.ID, "att_") || value.Revision == 0 {
				return nil, ErrInvalidResponse
			}
			seenIDs[value.ID] = true
			envelope, err := base64.RawURLEncoding.DecodeString(value.MetadataEnvelope)
			if err != nil {
				return nil, ErrInvalidResponse
			}
			if root == nil {
				results = append(results, AttachmentMetadata{ID: value.ID, ItemID: itemID, Revision: value.Revision, State: value.State})
				continue
			}
			metadata, err := attachmentcrypto.MetadataOnly(root, envelope, attachmentcrypto.Context{
				OrganizationID: profile.OrganizationID, VaultID: connection.VaultID, ItemID: itemID,
				AttachmentID: value.ID, Revision: value.Revision,
			})
			if err != nil {
				return nil, errors.New("open encrypted attachment metadata")
			}
			results = append(results, AttachmentMetadata{ID: value.ID, ItemID: itemID, Revision: value.Revision,
				Filename: metadata.Filename, MediaType: metadata.MediaType, PlaintextLength: metadata.PlaintextLength,
				AgentPolicy: metadata.AgentPolicy, State: value.State, MetadataEnvelope: value.MetadataEnvelope, CiphertextSHA256: value.CiphertextSHA256})
		}
		if page.NextCursor == nil {
			return results, nil
		}
		cursor = *page.NextCursor
		if cursor == "" || len(cursor) > 4096 || len(page.Items) == 0 {
			return nil, ErrInvalidResponse
		}
		if _, duplicate := seenCursors[cursor]; duplicate {
			return nil, ErrInvalidResponse
		}
		seenCursors[cursor] = struct{}{}
	}
	return nil, ErrInvalidResponse
}

type VaultKeyOpener interface {
	OpenWrappedVaultKey([]byte, []byte, []byte, string, string, string) ([]byte, error)
}

type VaultService struct {
	http     HTTPClient
	state    deviceidentity.Store
	rootKeys deviceidentity.Store
	identity HybridIdentity
	random   io.Reader
	now      func() time.Time
	// lockProfile keeps two processes of one profile from changing its state at once.
	lockProfile func(*account.Profile) (func(), error)
}

func NewVaultService(state, rootKeys deviceidentity.Store) *VaultService {
	return &VaultService{
		http: endpointpolicy.Guard(&http.Client{Timeout: 20 * time.Second}), state: state, rootKeys: rootKeys,
		random: rand.Reader, now: time.Now,
	}
}

func NewVaultServiceForTest(httpClient HTTPClient, state, rootKeys deviceidentity.Store, random io.Reader, now func() time.Time) *VaultService {
	var mu sync.Mutex
	return &VaultService{http: endpointpolicy.Guard(httpClient), state: state, rootKeys: rootKeys, random: random, now: now,
		lockProfile: func(*account.Profile) (func(), error) { mu.Lock(); return mu.Unlock, nil }}
}

// WithProfileLock takes the lock that account.FileStore shares between processes.
func (s *VaultService) WithProfileLock(lock func(*account.Profile) (func(), error)) *VaultService {
	s.lockProfile = lock
	return s
}

func (s *VaultService) Connect(ctx context.Context, profile account.Profile, accessToken string, device Device, opener VaultKeyOpener) (VaultConnection, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return VaultConnection{}, err
	}
	if device.OrganizationID != profile.OrganizationID || device.Kind != "cli" || device.TrustState != "trusted" || opener == nil {
		return VaultConnection{}, ErrApprovalRequired
	}
	state, err := s.loadState(profile.ID)
	if errors.Is(err, ErrNotRegistered) {
		state = vaultState{Version: 1, ProfileID: profile.ID}
		state.Initialization, err = randomToken(s.random)
		if err == nil {
			err = s.saveState(profile.ID, state)
		}
	}
	if err != nil {
		return VaultConnection{}, err
	}

	endpointValue, err := endpoint(profile.Server, "/v1/organizations/"+profile.OrganizationID+"/vaults/personal")
	if err != nil {
		return VaultConnection{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, endpointValue, nil)
	if err != nil {
		return VaultConnection{}, ErrRemoteRejected
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", state.Initialization)
	var vault personalVault
	if err := s.sendJSON(request, &vault); err != nil {
		return VaultConnection{}, err
	}
	if !validIdentifier(vault.ID, "vlt_") || vault.OrganizationID != profile.OrganizationID || vault.Kind != "personal" {
		return VaultConnection{}, ErrInvalidResponse
	}

	hybrid, err := s.loadHybridState(profile.ID, device.ID)
	if err != nil {
		return VaultConnection{}, err
	}
	if s.identity != nil {
		if err := s.EnrolHybridKeys(ctx, profile, accessToken, device.ID); err != nil {
			return VaultConnection{}, err
		}
		if hybrid, err = s.loadHybridState(profile.ID, device.ID); err != nil {
			return VaultConnection{}, err
		}
	}
	created, received := "", false
	if hybrid.Enrolled {
		if created, received, err = s.receiveHybridKeys(ctx, profile, accessToken, vault.ID, hybrid); err != nil {
			return VaultConnection{}, err
		}
	}
	if !received {
		if hybrid.Format != formatOriginal {
			return VaultConnection{}, ErrInvalidResponse
		}
		if created, err = s.receiveStandardKeys(ctx, profile, accessToken, vault.ID, device.ID, opener); err != nil {
			return VaultConnection{}, err
		}
	}
	state.VaultID, state.DeviceID, state.UpdatedAt = vault.ID, device.ID, s.now().UTC()
	if err := s.saveState(profile.ID, state); err != nil {
		if created != "" {
			_ = s.rootKeys.Delete(created)
		}
		return VaultConnection{}, err
	}
	if s.identity != nil {
		if hybrid, err = s.loadHybridState(profile.ID, device.ID); err == nil {
			err = s.rememberConversionValue(profile, vault.ID, device.ID, &hybrid)
		}
		if err != nil {
			return VaultConnection{}, err
		}
	}
	return s.Status(profile.ID)
}

// receiveStandardKeys stores the keys of the P-256 wrap that a device got before it had
// post-quantum keys.
func (s *VaultService) receiveStandardKeys(ctx context.Context, profile account.Profile, accessToken, vaultID, deviceID string, opener VaultKeyOpener) (string, error) {
	keyEndpoint, _ := endpoint(profile.Server, "/v1/vaults/"+vaultID+"/device-key")
	keyRequest, _ := http.NewRequestWithContext(ctx, http.MethodGet, keyEndpoint, nil)
	keyRequest.Header.Set("Authorization", "Bearer "+accessToken)
	keyRequest.Header.Set("Accept", "application/json")
	var wrapped wrappedVaultKey
	if err := s.sendJSON(keyRequest, &wrapped); err != nil {
		return "", err
	}
	if wrapped.VaultID != vaultID || wrapped.DeviceID != deviceID {
		return "", ErrInvalidResponse
	}
	opened, rootless, err := openWrapped(opener, wrapped, profile.OrganizationID)
	if err != nil {
		return "", err
	}
	return s.storeApprovedKey(profile, vaultID, deviceID, opened, rootless)
}

// storeApprovedKey never replaces a stored key with a different one. A rootless
// bundle that matches the stored root replaces it, so approving an older CLI again
// is enough to take its root away. It returns the account it newly wrote, if any.
func (s *VaultService) storeApprovedKey(profile account.Profile, vaultID, deviceID string, opened []byte, rootless bool) (string, error) {
	bundle, err := sealedresult.ParseBundle(opened)
	if !rootless {
		bundle, err = sealedresult.BundleFromRoot(opened, profile.OrganizationID, vaultID, deviceID)
	}
	if err != nil {
		return "", errors.New("open approved vault key")
	}
	storedBundle, bundleErr := s.rootKeys.Get(bundleAccount(profile.ID))
	storedRoot, rootErr := s.rootKeys.Get(rootAccount(profile.ID))
	if (bundleErr != nil && !errors.Is(bundleErr, deviceidentity.ErrNotFound)) || (rootErr != nil && !errors.Is(rootErr, deviceidentity.ErrNotFound)) {
		return "", errors.New("read stored approved vault key")
	}
	if rootErr == nil {
		derived, err := sealedresult.BundleFromRoot(storedRoot, profile.OrganizationID, vaultID, deviceID)
		if err != nil {
			return "", errors.New("stored approved vault key is invalid")
		}
		if subtle.ConstantTimeCompare(derived.Bytes(), bundle.Bytes()) != 1 {
			return "", ErrVaultKeyMismatch
		}
	}
	if bundleErr == nil {
		if subtle.ConstantTimeCompare(storedBundle, bundle.Bytes()) != 1 {
			return "", ErrVaultKeyMismatch
		}
		rootless = true
	}
	switch {
	case !rootless && rootErr == nil:
		return "", nil
	case !rootless:
		if err := s.rootKeys.Set(rootAccount(profile.ID), opened); err != nil {
			return "", errors.New("store approved vault key")
		}
		return rootAccount(profile.ID), nil
	}
	created := ""
	if bundleErr != nil {
		if err := s.rootKeys.Set(bundleAccount(profile.ID), bundle.Bytes()); err != nil {
			return "", errors.New("store approved vault key")
		}
		created = bundleAccount(profile.ID)
	}
	if rootErr == nil {
		if err := s.rootKeys.Delete(rootAccount(profile.ID)); err != nil {
			return "", errors.New("remove the replaced vault key")
		}
		// The bundle is now the only copy, so a later failure must keep it.
		created = ""
	}
	return created, nil
}

func (s *VaultService) Status(profileID string) (VaultConnection, error) {
	state, err := s.loadState(profileID)
	if err != nil {
		if errors.Is(err, ErrNotRegistered) {
			return VaultConnection{}, nil
		}
		return VaultConnection{}, err
	}
	if state.VaultID == "" || state.DeviceID == "" {
		return VaultConnection{}, nil
	}
	rootless, length := true, sealedresult.BundleBytes
	key, err := s.rootKeys.Get(bundleAccount(profileID))
	if errors.Is(err, deviceidentity.ErrNotFound) {
		rootless, length = false, 32
		key, err = s.rootKeys.Get(rootAccount(profileID))
	}
	if errors.Is(err, deviceidentity.ErrNotFound) {
		return VaultConnection{}, nil
	}
	if err != nil || len(key) != length {
		return VaultConnection{}, errors.New("approved vault key is unavailable")
	}
	hybrid, err := s.loadHybridState(profileID, state.DeviceID)
	if err != nil {
		return VaultConnection{}, err
	}
	return VaultConnection{Connected: true, VaultID: state.VaultID, DeviceID: state.DeviceID, UpdatedAt: state.UpdatedAt, Rootless: rootless, Generation: hybrid.Generation}, nil
}

// Forget removes the server connection metadata and the device-bound wrapped
// root key for one account. It intentionally leaves the encrypted local vault.
func (s *VaultService) Forget(profileID string) error {
	if strings.TrimSpace(profileID) == "" {
		return errors.New("remote vault profile is invalid")
	}
	var failures []error
	for _, account := range []string{vaultStateAccount(profileID), organizationEpochAccount(profileID)} {
		if err := s.state.Delete(account); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
			failures = append(failures, errors.New("remove remote vault state"))
		}
	}
	for _, account := range []string{rootAccount(profileID), bundleAccount(profileID), hybridStateAccount(profileID)} {
		if err := s.rootKeys.Delete(account); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
			failures = append(failures, errors.New("remove approved vault key"))
		}
	}
	if err := (requestKeys{s.rootKeys, profileID}).removeAll(); err != nil {
		failures = append(failures, errors.New("remove request keys"))
	}
	return errors.Join(failures...)
}

func (s *VaultService) Items(ctx context.Context, profile account.Profile, accessToken string) ([]typedvault.Item, error) {
	snapshot, err := s.Snapshot(ctx, profile, accessToken)
	var undecrypted *ItemDecryptionError
	if errors.As(err, &undecrypted) {
		// After a conversion this CLI gets keys that open no values.
		if connection, statusErr := s.Status(profile.ID); statusErr == nil {
			if followed, followErr := s.followKeys(ctx, profile, accessToken, connection); followErr != nil {
				return nil, followErr
			} else if followed {
				return nil, ErrRootless
			}
		}
	}
	return snapshot.Items, err
}

// RequestItemReference is an exact item revision selected by an ordinary
// action request. It carries no values or broader vault access permission.
type RequestItemReference struct {
	ItemID   string
	Revision uint64
}

// RequestItems uses the existing encrypted page list (there is no individual
// item-read endpoint), validates its full public shape, and opens only exact
// selected current live revisions. It is a legacy rootful data-minimization
// boundary, not cryptographic rootless authorization or a field-level cipher.
func (s *VaultService) RequestItems(ctx context.Context, profile account.Profile, accessToken string, references []RequestItemReference) ([]typedvault.Item, error) {
	if len(references) == 0 {
		return []typedvault.Item{}, nil
	}
	if len(references) > 32 {
		return nil, ErrInvalidResponse
	}
	wanted := make(map[RequestItemReference]struct{}, len(references))
	for _, reference := range references {
		// Match the existing action-intent limits. The reference is never
		// interpolated into a URL; only exact validated list IDs can match.
		if reference.ItemID == "" || len(reference.ItemID) > 128 || reference.Revision == 0 {
			return nil, ErrInvalidResponse
		}
		wanted[reference] = struct{}{}
	}
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return nil, err
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return nil, err
	}
	if !connection.Connected {
		return nil, ErrNotRegistered
	}
	endpointValue, err := endpoint(profile.Server, "/v1/vaults/"+connection.VaultID+"/items")
	if err != nil {
		return nil, err
	}
	values, err := s.allEncryptedItems(ctx, endpointValue, accessToken, connection.Generation)
	if err != nil {
		return nil, err
	}
	type selectedHead struct {
		reference        RequestItemReference
		metadata, secret []byte
	}
	selected := make([]selectedHead, 0, len(wanted))
	// The existing VaultItem contract carries signed-Int64 revisions and
	// at most 64 KiB per opaque base64url envelope.
	const maxEnvelopeBytes = 64 << 10
	const maxEnvelopeTextBytes = (maxEnvelopeBytes*4 + 2) / 3
	for _, encrypted := range values {
		if encrypted.VaultID != connection.VaultID || encrypted.Revision == 0 || encrypted.Revision > math.MaxInt64 {
			return nil, ErrInvalidResponse
		}
		if encrypted.Deleted {
			if !validIdentifier(encrypted.ID, "itm_") || encrypted.Revision < 2 || encrypted.MetadataEnvelope != nil || encrypted.SecretEnvelope != nil {
				return nil, ErrInvalidResponse
			}
			continue
		}
		if encrypted.MetadataEnvelope == nil || encrypted.SecretEnvelope == nil ||
			len(*encrypted.MetadataEnvelope) > maxEnvelopeTextBytes || len(*encrypted.SecretEnvelope) > maxEnvelopeTextBytes ||
			strings.ContainsAny(*encrypted.MetadataEnvelope, "\r\n") || strings.ContainsAny(*encrypted.SecretEnvelope, "\r\n") {
			return nil, ErrInvalidResponse
		}
		metadata, e1 := base64.RawURLEncoding.Strict().DecodeString(*encrypted.MetadataEnvelope)
		secret, e2 := base64.RawURLEncoding.Strict().DecodeString(*encrypted.SecretEnvelope)
		if errors.Join(e1, e2) != nil || len(metadata) > maxEnvelopeBytes || len(secret) > maxEnvelopeBytes {
			return nil, ErrInvalidResponse
		}
		// Validate public framing for every live head, but never authenticate or
		// decrypt an unrelated or stale revision merely to prepare a request.
		if cryptobox.ValidateEnvelopeShape(metadata, cryptobox.ClassificationMetadata) != nil || !validSecretShape(secret) {
			return nil, &ItemDecryptionError{ItemID: encrypted.ID, Revision: encrypted.Revision}
		}
		reference := RequestItemReference{ItemID: encrypted.ID, Revision: encrypted.Revision}
		if _, ok := wanted[reference]; ok {
			selected = append(selected, selectedHead{reference, metadata, secret})
		}
	}
	items := make([]typedvault.Item, 0, len(selected))
	if len(selected) == 0 {
		return items, nil
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return nil, err
	}
	for _, head := range selected {
		item, err := typedvault.Open(root, profile.OrganizationID, connection.VaultID, head.reference.ItemID, head.reference.Revision, head.metadata, head.secret)
		if err != nil {
			if !errors.Is(err, typedvault.ErrAuthenticationFailed) {
				return nil, &ItemDocumentError{ItemID: head.reference.ItemID, Revision: head.reference.Revision}
			}
			return nil, &ItemDecryptionError{ItemID: head.reference.ItemID, Revision: head.reference.Revision}
		}
		items = append(items, item)
	}
	// Missing/deleted/revised references remain absent; the existing input
	// resolver produces its precise item/field/policy/value diagnostics.
	return items, nil
}

func (s *VaultService) Snapshot(ctx context.Context, profile account.Profile, accessToken string) (VaultSnapshot, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return VaultSnapshot{}, err
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return VaultSnapshot{}, err
	}
	if !connection.Connected {
		return VaultSnapshot{}, ErrNotRegistered
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return VaultSnapshot{}, err
	}
	endpointValue, err := endpoint(profile.Server, "/v1/vaults/"+connection.VaultID+"/items")
	if err != nil {
		return VaultSnapshot{}, err
	}
	values, err := s.allEncryptedItems(ctx, endpointValue, accessToken, connection.Generation)
	if err != nil {
		return VaultSnapshot{}, err
	}
	items := make([]typedvault.Item, 0, len(values))
	tombstones := make([]VaultTombstone, 0)
	for _, encrypted := range values {
		if encrypted.VaultID != connection.VaultID {
			return VaultSnapshot{}, ErrInvalidResponse
		}
		if encrypted.Deleted {
			if !validIdentifier(encrypted.ID, "itm_") || encrypted.Revision < 2 ||
				encrypted.MetadataEnvelope != nil || encrypted.SecretEnvelope != nil {
				return VaultSnapshot{}, ErrInvalidResponse
			}
			tombstones = append(tombstones, VaultTombstone{ID: encrypted.ID, Revision: encrypted.Revision})
			continue
		}
		if encrypted.VaultID != connection.VaultID || encrypted.MetadataEnvelope == nil || encrypted.SecretEnvelope == nil || encrypted.Revision == 0 {
			return VaultSnapshot{}, ErrInvalidResponse
		}
		metadata, e1 := base64.RawURLEncoding.DecodeString(*encrypted.MetadataEnvelope)
		secret, e2 := base64.RawURLEncoding.DecodeString(*encrypted.SecretEnvelope)
		if errors.Join(e1, e2) != nil {
			return VaultSnapshot{}, ErrInvalidResponse
		}
		item, err := typedvault.Open(root, profile.OrganizationID, connection.VaultID, encrypted.ID, encrypted.Revision, metadata, secret)
		if err != nil {
			if !errors.Is(err, typedvault.ErrAuthenticationFailed) {
				return VaultSnapshot{}, &ItemDocumentError{ItemID: encrypted.ID, Revision: encrypted.Revision}
			}
			return VaultSnapshot{}, &ItemDecryptionError{ItemID: encrypted.ID, Revision: encrypted.Revision}
		}
		items = append(items, item)
	}
	sort.Slice(items, func(left, right int) bool {
		return strings.ToLower(items[left].Title) < strings.ToLower(items[right].Title)
	})
	sort.Slice(tombstones, func(left, right int) bool { return tombstones[left].ID < tombstones[right].ID })
	return VaultSnapshot{Connection: connection, Items: items, Tombstones: tombstones}, nil
}

func (s *VaultService) allEncryptedItems(ctx context.Context, url, token string, generation int) ([]encryptedItem, error) {
	var values []encryptedItem
	cursor := ""
	seenCursors, seenIDs := map[string]bool{}, map[string]bool{}
	totalEnvelopeBytes := 0
	for pageNumber := 0; pageNumber < 100; pageNumber++ {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		query := request.URL.Query()
		query.Set("page_size", "100")
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request.URL.RawQuery = query.Encode()
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Accept", "application/json")
		nameKeys(request, generation)
		var page encryptedItemPage
		if err := s.sendJSON(request, &page); err != nil {
			return nil, err
		}
		if len(page.Items) > 100 {
			return nil, ErrInvalidResponse
		}
		for _, value := range page.Items {
			if value.MetadataEnvelope != nil {
				totalEnvelopeBytes += len(*value.MetadataEnvelope)
			}
			if value.SecretEnvelope != nil {
				totalEnvelopeBytes += len(*value.SecretEnvelope)
			}
			if totalEnvelopeBytes > 64<<20 {
				return nil, ErrInvalidResponse
			}
			if !validIdentifier(value.ID, "itm_") || seenIDs[value.ID] {
				return nil, ErrInvalidResponse
			}
			seenIDs[value.ID] = true
			values = append(values, value)
		}
		if page.NextCursor == nil {
			return values, nil
		}
		cursor = *page.NextCursor
		if cursor == "" || len(cursor) > 4096 || seenCursors[cursor] || len(page.Items) == 0 {
			return nil, ErrInvalidResponse
		}
		seenCursors[cursor] = true
	}
	return nil, ErrInvalidResponse
}

func (s *VaultService) Put(ctx context.Context, profile account.Profile, accessToken string, item typedvault.Item) error {
	return s.put(ctx, profile, accessToken, item, nil)
}

// PutForConnection refuses to redirect a planned write after a reconnect.
func (s *VaultService) PutForConnection(ctx context.Context, profile account.Profile, accessToken string, item typedvault.Item, expected VaultConnection) error {
	return s.put(ctx, profile, accessToken, item, &expected)
}

func (s *VaultService) put(ctx context.Context, profile account.Profile, accessToken string, item typedvault.Item, expected *VaultConnection) error {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return err
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return err
	}
	if !connection.Connected || (expected != nil && connection != *expected) {
		return ErrNotRegistered
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return err
	}
	metadata, secret, err := typedvault.Seal(root, profile.OrganizationID, connection.VaultID, item, s.random)
	if err != nil {
		return errors.New("seal remote typed item")
	}
	return s.putEnvelopes(ctx, profile, accessToken, connection, item, metadata, secret)
}

func (s *VaultService) putEnvelopes(ctx context.Context, profile account.Profile, accessToken string, connection VaultConnection, item typedvault.Item, metadata, secret []byte) error {
	body, err := json.Marshal(map[string]any{
		"revision": item.Revision, "metadataEnvelope": base64.RawURLEncoding.EncodeToString(metadata),
		"secretEnvelope": base64.RawURLEncoding.EncodeToString(secret),
	})
	if err != nil {
		return ErrInvalidResponse
	}
	endpointValue, err := endpoint(profile.Server, "/v1/vaults/"+connection.VaultID+"/items/"+item.ID)
	if err != nil {
		return err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodPut, endpointValue, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	nameKeys(request, connection.Generation)
	idempotency, err := randomToken(s.random)
	if err != nil {
		return err
	}
	request.Header.Set("Idempotency-Key", idempotency)
	var stored encryptedItem
	if err := s.sendJSON(request, &stored); err != nil {
		return err
	}
	if stored.ID != item.ID || stored.VaultID != connection.VaultID || stored.Revision != item.Revision ||
		stored.Deleted || stored.MetadataEnvelope == nil || stored.SecretEnvelope == nil {
		return ErrInvalidResponse
	}
	storedMetadata, e1 := base64.RawURLEncoding.DecodeString(*stored.MetadataEnvelope)
	storedSecret, e2 := base64.RawURLEncoding.DecodeString(*stored.SecretEnvelope)
	if errors.Join(e1, e2) != nil || !bytes.Equal(storedMetadata, metadata) || !bytes.Equal(storedSecret, secret) {
		return ErrInvalidResponse
	}
	return nil
}

// ValidateAttachmentForInjection verifies that the exact revision is ready before
// a request is posted. The approver, which can read the file's policy, enforces it.
func (s *VaultService) ValidateAttachmentForInjection(ctx context.Context, profile account.Profile, accessToken string, reference actionintent.AttachmentReference) error {
	_, err := s.findReferencedAttachment(ctx, profile, accessToken, reference)
	return err
}

// EncryptedAttachment is one exact downloaded revision. Only an approved content
// key opens it.
type EncryptedAttachment struct {
	Context          attachmentcrypto.Context
	Ciphertext       []byte
	CiphertextSHA256 string
}

func (s *VaultService) DownloadAttachment(ctx context.Context, profile account.Profile, accessToken string, reference actionintent.AttachmentReference) (EncryptedAttachment, error) {
	found, err := s.findReferencedAttachment(ctx, profile, accessToken, reference)
	if err != nil {
		return EncryptedAttachment{}, err
	}
	ciphertext, err := s.downloadAttachment(ctx, profile, accessToken, found)
	if err != nil {
		return EncryptedAttachment{}, err
	}
	return EncryptedAttachment{Context: found.context, Ciphertext: ciphertext, CiphertextSHA256: found.ciphertextSHA256}, nil
}

type resolvedAttachment struct {
	context          attachmentcrypto.Context
	metadataEnvelope []byte
	ciphertextLength int64
	ciphertextSHA256 string
	// generation is that of the Personal vault's keys.
	generation int
}

func (s *VaultService) findReferencedAttachment(ctx context.Context, profile account.Profile, accessToken string, reference actionintent.AttachmentReference) (resolvedAttachment, error) {
	if reference.Vault != nil {
		return s.findOrganizationAttachment(ctx, profile, accessToken, reference)
	}
	return withCurrentKeys(ctx, s, profile, accessToken, func() (resolvedAttachment, error) {
		return s.findAttachment(ctx, profile, accessToken, reference.ItemID, reference.AttachmentID, reference.Revision)
	})
}

func (s *VaultService) findAttachment(ctx context.Context, profile account.Profile, accessToken, itemID, attachmentID string, revision uint64) (resolvedAttachment, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return resolvedAttachment{}, err
	}
	if !validIdentifier(itemID, "itm_") || !validIdentifier(attachmentID, "att_") || revision == 0 || revision > math.MaxInt64 {
		return resolvedAttachment{}, ErrInvalidResponse
	}
	connection, err := s.Status(profile.ID)
	if err != nil || !connection.Connected {
		return resolvedAttachment{}, ErrNotRegistered
	}
	listEndpoint, err := endpoint(profile.Server, "/v1/vaults/"+connection.VaultID+"/items/"+itemID+"/attachments")
	if err != nil {
		return resolvedAttachment{}, err
	}
	var found *encryptedAttachment
	var cursor string
	seenCursors := map[string]struct{}{}
	for pageNumber := 0; pageNumber < 100 && found == nil; pageNumber++ {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, listEndpoint, nil)
		query := request.URL.Query()
		query.Set("page_size", "100")
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request.URL.RawQuery = query.Encode()
		request.Header.Set("Authorization", "Bearer "+accessToken)
		request.Header.Set("Accept", "application/json")
		nameKeys(request, connection.Generation)
		var page encryptedAttachmentPage
		if err := s.sendJSON(request, &page); keysChanged(err) {
			return resolvedAttachment{}, err
		} else if err != nil {
			return resolvedAttachment{}, errors.New("read encrypted attachment metadata")
		}
		for index := range page.Items {
			candidate := &page.Items[index]
			if candidate.ID == attachmentID && candidate.Revision == revision {
				copy := *candidate
				found = &copy
				break
			}
		}
		if page.NextCursor == nil {
			break
		}
		cursor = strings.TrimSpace(*page.NextCursor)
		if cursor == "" {
			return resolvedAttachment{}, ErrInvalidResponse
		}
		if _, duplicate := seenCursors[cursor]; duplicate {
			return resolvedAttachment{}, ErrInvalidResponse
		}
		seenCursors[cursor] = struct{}{}
	}
	if found == nil || found.VaultID != connection.VaultID || found.ItemID != itemID || found.State != "ready" ||
		found.CiphertextLength < 28 || found.CiphertextLength > attachmentcrypto.MaximumCiphertextBytes || len(found.CiphertextSHA256) != 64 {
		return resolvedAttachment{}, ErrInvalidResponse
	}
	metadataEnvelope, err := base64.RawURLEncoding.DecodeString(found.MetadataEnvelope)
	if err != nil {
		return resolvedAttachment{}, ErrInvalidResponse
	}
	attachmentContext := attachmentcrypto.Context{OrganizationID: profile.OrganizationID, VaultID: connection.VaultID,
		ItemID: itemID, AttachmentID: attachmentID, Revision: revision}
	return resolvedAttachment{context: attachmentContext, metadataEnvelope: metadataEnvelope,
		ciphertextLength: found.CiphertextLength, ciphertextSHA256: strings.ToLower(found.CiphertextSHA256), generation: connection.Generation}, nil
}

// prepareAttachment serves explicit owner backup and policy resealing. It never
// feeds process injection.
func (s *VaultService) prepareAttachment(ctx context.Context, profile account.Profile, accessToken, itemID, attachmentID string, revision uint64) (PreparedAttachment, error) {
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return PreparedAttachment{}, err
	}
	found, err := s.findAttachment(ctx, profile, accessToken, itemID, attachmentID, revision)
	if err != nil {
		return PreparedAttachment{}, err
	}
	metadata, err := attachmentcrypto.MetadataOnly(root, found.metadataEnvelope, found.context)
	if err != nil {
		return PreparedAttachment{}, errors.New("open encrypted attachment metadata")
	}
	ciphertext, err := s.downloadAttachment(ctx, profile, accessToken, found)
	if err != nil {
		return PreparedAttachment{}, err
	}
	return PreparedAttachment{Context: found.context, Metadata: metadata, MetadataEnvelope: found.metadataEnvelope,
		Ciphertext: ciphertext, CiphertextSHA256: found.ciphertextSHA256}, nil
}

func (s *VaultService) downloadAttachment(ctx context.Context, profile account.Profile, accessToken string, attachment resolvedAttachment) ([]byte, error) {
	contentPath, query := "/items/"+attachment.context.ItemID+"/attachments/"+attachment.context.AttachmentID+"/content", ""
	shared := attachment.context.OrganizationID != profile.OrganizationID
	if shared {
		contentPath = organizationVaultPath(actionintent.VaultReference{OrganizationID: attachment.context.OrganizationID, VaultID: attachment.context.VaultID}) + contentPath
	} else {
		contentPath = "/v1/vaults/" + attachment.context.VaultID + contentPath
		query = "revision=" + strconv.FormatUint(attachment.context.Revision, 10)
	}
	contentEndpoint, _ := endpoint(profile.Server, contentPath)
	contentRequest, _ := http.NewRequestWithContext(ctx, http.MethodGet, contentEndpoint, nil)
	contentRequest.URL.RawQuery = query
	contentRequest.Header.Set("Authorization", "Bearer "+accessToken)
	contentRequest.Header.Set("Accept", "application/octet-stream")
	if !shared {
		nameKeys(contentRequest, attachment.generation)
	}
	response, err := s.http.Do(contentRequest)
	if err != nil {
		return nil, ErrRemoteRejected
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maximumVaultResponse))
		return nil, &Rejection{StatusCode: response.StatusCode}
	}
	ciphertext, err := io.ReadAll(io.LimitReader(response.Body, attachmentcrypto.MaximumCiphertextBytes+1))
	if err != nil || int64(len(ciphertext)) != attachment.ciphertextLength || len(ciphertext) > attachmentcrypto.MaximumCiphertextBytes {
		return nil, ErrInvalidResponse
	}
	digest := sha256.Sum256(ciphertext)
	headerDigest := strings.ToLower(response.Header.Get("X-C6S-Ciphertext-SHA256"))
	if hex.EncodeToString(digest[:]) != attachment.ciphertextSHA256 || (!shared && headerDigest != attachment.ciphertextSHA256) {
		return nil, ErrInvalidResponse
	}
	return ciphertext, nil
}

func (s *VaultService) Delete(ctx context.Context, profile account.Profile, accessToken, itemID string, expectedRevision uint64) error {
	if !validIdentifier(itemID, "itm_") {
		return ErrInvalidResponse
	}
	return s.deleteRevision(ctx, profile, accessToken, "/items/"+itemID, expectedRevision)
}

func (s *VaultService) DeleteAttachment(ctx context.Context, profile account.Profile, accessToken, itemID, attachmentID string, expectedRevision uint64) error {
	if !validIdentifier(itemID, "itm_") || !validIdentifier(attachmentID, "att_") {
		return ErrInvalidResponse
	}
	return s.deleteRevision(ctx, profile, accessToken, "/items/"+itemID+"/attachments/"+attachmentID, expectedRevision)
}

// deleteRevision needs no vault key, so a CLI without the vault root can use it too.
func (s *VaultService) deleteRevision(ctx context.Context, profile account.Profile, accessToken, path string, expectedRevision uint64) error {
	_, err := withCurrentKeys(ctx, s, profile, accessToken, func() (struct{}, error) {
		return struct{}{}, s.deleteCurrentRevision(ctx, profile, accessToken, path, expectedRevision)
	})
	return err
}

func (s *VaultService) deleteCurrentRevision(ctx context.Context, profile account.Profile, accessToken, path string, expectedRevision uint64) error {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return err
	}
	if expectedRevision == 0 {
		return ErrInvalidResponse
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return err
	}
	if !connection.Connected {
		return ErrNotRegistered
	}
	endpointValue, err := endpoint(profile.Server, "/v1/vaults/"+connection.VaultID+path)
	if err != nil {
		return err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodDelete, endpointValue, nil)
	query := request.URL.Query()
	query.Set("expected_revision", fmt.Sprintf("%d", expectedRevision))
	request.URL.RawQuery = query.Encode()
	request.Header.Set("Authorization", "Bearer "+accessToken)
	nameKeys(request, connection.Generation)
	idempotency, err := randomToken(s.random)
	if err != nil {
		return err
	}
	request.Header.Set("Idempotency-Key", idempotency)
	if err := s.sendJSON(request, noContent{}); err != nil {
		if errors.Is(err, endpointpolicy.ErrTransport) {
			return ErrRemoteRejected
		}
		return err
	}
	return nil
}

func (s *VaultService) sendJSON(request *http.Request, target any) error {
	response, err := s.http.Do(request)
	if err != nil {
		// No HTTP response was accepted. Keep the value-free transport failure
		// distinct from a rejected response; never expose its underlying URL or error.
		return endpointpolicy.ErrTransport
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		return ErrSessionExpired
	}
	if response.StatusCode == http.StatusForbidden {
		return ErrApprovalRequired
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, maximumVaultResponse))
		var problem struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(body, &problem)
		return &Rejection{StatusCode: response.StatusCode, Code: problem.Code}
	}
	if _, empty := target.(noContent); empty {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumVaultResponse+1))
	if err != nil || len(body) > maximumVaultResponse {
		return ErrInvalidResponse
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return ErrInvalidResponse
	}
	return nil
}

func (s *VaultService) loadState(profileID string) (vaultState, error) {
	return loadVaultState(s.state, profileID)
}

func loadVaultState(store deviceidentity.Store, profileID string) (vaultState, error) {
	value, err := store.Get(vaultStateAccount(profileID))
	if errors.Is(err, deviceidentity.ErrNotFound) {
		return vaultState{}, ErrNotRegistered
	}
	if err != nil {
		return vaultState{}, errors.New("read remote vault state")
	}
	var state vaultState
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&state) != nil || state.Version != 1 || state.ProfileID != profileID || state.Initialization == "" ||
		(state.VaultID != "" && !validIdentifier(state.VaultID, "vlt_")) ||
		(state.DeviceID != "" && !validIdentifier(state.DeviceID, "dev_")) {
		return vaultState{}, errors.New("remote vault state is invalid")
	}
	return state, nil
}

func (s *VaultService) saveState(profileID string, state vaultState) error {
	encoded, err := json.Marshal(state)
	if err != nil || s.state.Set(vaultStateAccount(profileID), encoded) != nil {
		return errors.New("store remote vault state")
	}
	return nil
}

func vaultStateAccount(profileID string) string { return "remote-vault-state-v1:" + profileID }
func rootAccount(profileID string) string       { return "remote-vault-root-v1:" + profileID }
