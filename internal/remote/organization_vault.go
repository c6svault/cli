package remote

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/cryptobox"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/secretfields"
	"github.com/c6svault/cli/internal/typedvault"
)

// OrganizationVaultError says why an organization's vault can't be used, in words for the user.
type OrganizationVaultError string

func (e OrganizationVaultError) Error() string { return string(e) }

const (
	ErrNoOrganizationKey        OrganizationVaultError = "this CLI has no key for this vault yet; open the vault in c6s on your iPhone once and try again"
	ErrPersonalOrganization     OrganizationVaultError = "this is the Personal organization; use the command without its vault"
	ErrOrganizationVaultMissing OrganizationVaultError = "the vault was not found, or you have no access to it"
	ErrOrganizationVaultRole    OrganizationVaultError = "your role in this vault does not allow changes, or this CLI is not trusted"
	ErrOrganizationKeyChanged   OrganizationVaultError = "the vault got a new key meanwhile; try again"
	ErrOrganizationItemChanged  OrganizationVaultError = "the item changed meanwhile; inspect it again"
	ErrOrganizationItemFiles    OrganizationVaultError = "the item's files changed meanwhile, or it has 100 files already; list them and try again"
	ErrOrganizationFileMissing  OrganizationVaultError = "the item has no such file ready; list its files with `c6s attachment list`"
	ErrOrganizationKeyRollback  OrganizationVaultError = "the server offered an older key of this vault than this CLI already used; nothing was written"
)

var organizationPerson = regexp.MustCompile(`^usr_[0-9A-HJKMNP-TV-Z]{26}$`)

// OrganizationVault is a vault that the owner can open. Name is nil when it has none, and
// Readable is false when this CLI has no key for it yet. Employee is a vault that only the
// owner uses (RFC 0035).
type OrganizationVault struct {
	ID                   string               `json:"id"`
	Name                 *string              `json:"name,omitempty"`
	Role                 string               `json:"role"`
	Readable             bool                 `json:"readable"`
	KeyChangeRecommended bool                 `json:"keyChangeRecommended,omitempty"`
	Employee             bool                 `json:"employee,omitempty"`
	People               []OrganizationPerson `json:"people,omitempty"`
}

// OrganizationPerson has DirectRole for what they got by name, and none when only a team gives access.
type OrganizationPerson struct {
	UserID     string `json:"userId"`
	Role       string `json:"role"`
	DirectRole string `json:"directRole,omitempty"`
}

type organizationVaultWire struct {
	ID                   string `json:"id"`
	Role                 string `json:"role"`
	Format               int    `json:"format"`
	Epoch                uint64 `json:"epoch"`
	KeyChangeRecommended bool   `json:"keyChangeRecommended"`
	Employee             bool   `json:"employee,omitempty"`
}

func (v organizationVaultWire) valid() bool {
	return actionintent.ValidVaultRole(v.Role) && (v.Format == 1 || v.Format == 2) && v.Epoch > 0 && v.Epoch <= math.MaxInt64
}

type organizationItemWire struct {
	ID               string          `json:"id"`
	Revision         uint64          `json:"revision"`
	Epoch            *uint64         `json:"epoch"`
	MetadataEnvelope *string         `json:"metadataEnvelope"`
	SecretEnvelope   *string         `json:"secretEnvelope"`
	Deleted          bool            `json:"deleted"`
	Writers          json.RawMessage `json:"writers"`
	CreatedAt        time.Time       `json:"createdAt"`
	UpdatedAt        time.Time       `json:"updatedAt"`
}

// organizationAccess is one vault with the keys that this CLI has for it.
type organizationAccess struct {
	profile  account.Profile
	token    string
	vault    actionintent.VaultReference
	state    organizationVaultWire
	people   []OrganizationPerson
	deviceID string
	keys     map[uint64]secretfields.OrganizationKey
}

func organizationVaultPath(vault actionintent.VaultReference) string {
	return "/v1/organizations/" + vault.OrganizationID + "/team-vaults/" + vault.VaultID
}

// OrganizationVaults lists the vaults of one organization that the owner can open.
func (s *VaultService) OrganizationVaults(ctx context.Context, profile account.Profile, token, organizationID string) ([]OrganizationVault, error) {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return nil, err
	}
	if organizationID == profile.OrganizationID {
		return nil, ErrPersonalOrganization
	}
	if !validIdentifier(organizationID, "org_") {
		return nil, ErrRemoteRejected
	}
	var list struct {
		Items []organizationVaultWire `json:"items"`
	}
	if err := s.organizationCall(ctx, profile, token, http.MethodGet, "/v1/organizations/"+organizationID+"/team-vaults", nil, nil, &list); err != nil {
		return nil, err
	}
	vaults := make([]OrganizationVault, 0, len(list.Items))
	for _, state := range list.Items {
		access, err := s.openOrganizationVault(ctx, profile, token, actionintent.VaultReference{OrganizationID: organizationID, VaultID: state.ID})
		if errors.Is(err, ErrOrganizationVaultMissing) {
			// The access ended between the two reads.
			continue
		}
		readable := !errors.Is(err, ErrNoOrganizationKey)
		if err != nil && readable {
			return nil, err
		}
		vault := OrganizationVault{ID: state.ID, Role: access.state.Role, Readable: readable, KeyChangeRecommended: access.state.KeyChangeRecommended, Employee: access.state.Employee, People: access.people}
		if readable {
			if vault.Name, err = s.organizationVaultName(ctx, access); err != nil {
				return nil, err
			}
		}
		vaults = append(vaults, vault)
	}
	return vaults, nil
}

// organizationVaultName reads the title of the vault's name item (RFC 0028). One that can't
// be read counts as no name, because every editor of the vault can write it.
func (s *VaultService) organizationVaultName(ctx context.Context, access organizationAccess) (*string, error) {
	item, err := s.organizationItem(ctx, access, access.vault.NameItemID(), true)
	if err != nil || item == nil {
		return nil, err
	}
	metadata, err := access.metadata(*item)
	if err != nil || !actionintent.ValidVaultName(metadata.Title) {
		return nil, nil
	}
	return &metadata.Title, nil
}

// organizationItem reads one live item, or nil when the vault does not have it.
func (s *VaultService) organizationItem(ctx context.Context, access organizationAccess, itemID string, metadataOnly bool) (*organizationItemWire, error) {
	var item organizationItemWire
	err := s.organizationRead(ctx, access, "/items/"+itemID, nil, metadataOnly, &item)
	if errors.Is(err, ErrOrganizationVaultMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if item.ID != itemID || item.Revision == 0 || item.Revision > math.MaxInt64 {
		return nil, ErrInvalidResponse
	}
	if item.Deleted {
		return nil, nil
	}
	return &item, nil
}

// namedOrganizationItems reads the named live items. The one that holds the vault's name
// counts as missing.
func (s *VaultService) namedOrganizationItems(ctx context.Context, access organizationAccess, itemIDs []string, metadataOnly bool) ([]organizationItemWire, error) {
	itemIDs = slices.DeleteFunc(distinctItemIDs(itemIDs), func(id string) bool { return id == access.vault.NameItemID() })
	return readEach(ctx, itemIDs, func(ctx context.Context, id string) (*organizationItemWire, error) {
		return s.organizationItem(ctx, access, id, metadataOnly)
	})
}

// openOrganizationVault reads a vault's state and opens this CLI's keys for it. With
// ErrNoOrganizationKey it still returns the state.
func (s *VaultService) openOrganizationVault(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference) (organizationAccess, error) {
	access := organizationAccess{profile: profile, token: token, vault: vault, keys: map[uint64]secretfields.OrganizationKey{}}
	fail := func(err error) (organizationAccess, error) { return access, err }
	if err := validateInputs(profile, token, s.now()); err != nil {
		return fail(err)
	}
	if vault.OrganizationID == profile.OrganizationID {
		return fail(ErrPersonalOrganization)
	}
	if !vault.Valid() {
		return fail(ErrRemoteRejected)
	}
	connection, err := s.Status(profile.ID)
	if err != nil {
		return fail(err)
	}
	if !connection.Connected {
		return fail(ErrNotRegistered)
	}
	access.deviceID = connection.DeviceID
	var detail struct {
		Vault         organizationVaultWire `json:"vault"`
		People        []OrganizationPerson  `json:"people"`
		PreviousRoots json.RawMessage       `json:"previousRoots"`
	}
	if err := s.organizationCall(ctx, profile, token, http.MethodGet, organizationVaultPath(vault), nil, nil, &detail); err != nil {
		return fail(err)
	}
	if !detail.Vault.valid() || detail.Vault.ID != vault.VaultID {
		return fail(ErrInvalidResponse)
	}
	for _, person := range detail.People {
		if !organizationPerson.MatchString(person.UserID) || !actionintent.ValidVaultRole(person.Role) || (person.DirectRole != "" && !actionintent.ValidVaultRole(person.DirectRole)) {
			return fail(ErrInvalidResponse)
		}
	}
	access.state = detail.Vault
	if access.state.Role == "manage" {
		// Only a manager sees who else has access.
		access.people = detail.People
	}
	if access.state.Format == 1 {
		// An iPhone moves the vault to the format of this CLI when it opens it.
		return fail(ErrNoOrganizationKey)
	}
	var published struct {
		Items []struct {
			DeviceID string `json:"deviceId"`
			Keys     []struct {
				Epoch    uint64 `json:"epoch"`
				Envelope string `json:"envelope"`
			} `json:"keys"`
		} `json:"items"`
	}
	if err := s.organizationCall(ctx, profile, token, http.MethodGet, organizationVaultPath(vault)+"/cli-keys", nil, nil, &published); err != nil {
		return fail(err)
	}
	// The bundles are sealed under this CLI's key in the Personal vault, which changes
	// once, when the owner converts that vault.
	for range 2 {
		bundle, err := loadBundle(s.rootKeys, profile.ID, profile.OrganizationID, connection.VaultID, connection.DeviceID)
		if err != nil {
			return fail(err)
		}
		opened := true
		for _, device := range published.Items {
			if device.DeviceID != connection.DeviceID {
				continue
			}
			for _, sealed := range device.Keys {
				envelope, err := decode(sealed.Envelope)
				if err != nil {
					return fail(ErrInvalidResponse)
				}
				key, err := secretfields.OpenOrganizationKey(bundle.ChannelKey, envelope, secretfields.Vault{OrganizationID: profile.OrganizationID, VaultID: connection.VaultID},
					secretfields.Vault{OrganizationID: vault.OrganizationID, VaultID: vault.VaultID}, connection.DeviceID, sealed.Epoch)
				if err != nil {
					opened = false
					continue
				}
				access.keys[sealed.Epoch] = key
			}
		}
		if opened {
			break
		}
		if followed, err := s.followKeys(ctx, profile, token, connection); err != nil {
			return fail(err)
		} else if !followed {
			break
		}
	}
	if _, found := access.keys[access.state.Epoch]; !found {
		return fail(ErrNoOrganizationKey)
	}
	return access, nil
}

// sealed decodes a live item without opening it.
func (a organizationAccess) sealed(item organizationItemWire) (typedvault.SealedItem, error) {
	sealed, err := a.sealedMetadata(item)
	if err != nil {
		return typedvault.SealedItem{}, err
	}
	if item.SecretEnvelope == nil {
		return typedvault.SealedItem{}, ErrInvalidResponse
	}
	values, err := decode(*item.SecretEnvelope)
	if err != nil || !secretfields.IsValues(values) || !validSecretShape(values) {
		return typedvault.SealedItem{}, ErrInvalidResponse
	}
	sealed.Values = values
	return sealed, nil
}

// sealedMetadata is sealed without the values, which the answer may leave out.
func (a organizationAccess) sealedMetadata(item organizationItemWire) (typedvault.SealedItem, error) {
	if item.MetadataEnvelope == nil || item.Epoch == nil {
		return typedvault.SealedItem{}, ErrInvalidResponse
	}
	metadata, err := decode(*item.MetadataEnvelope)
	if err != nil || cryptobox.ValidateEnvelopeShape(metadata, cryptobox.ClassificationMetadata) != nil {
		return typedvault.SealedItem{}, ErrInvalidResponse
	}
	key, found := a.keys[*item.Epoch]
	if !found {
		return typedvault.SealedItem{}, ErrNoOrganizationKey
	}
	return typedvault.SealedItem{Revision: item.Revision, MetadataEnvelope: metadata, MetadataKey: key.MetadataKey}, nil
}

func (a organizationAccess) metadata(item organizationItemWire) (typedvault.ItemMetadata, error) {
	sealed, err := a.sealedMetadata(item)
	if err != nil {
		return typedvault.ItemMetadata{}, err
	}
	metadata, err := typedvault.OpenItemMetadataWithKey(sealed.MetadataKey, a.vault.OrganizationID, a.vault.VaultID, item.ID, item.Revision, sealed.MetadataEnvelope)
	if err != nil {
		return typedvault.ItemMetadata{}, &ItemDocumentError{ItemID: item.ID, Revision: item.Revision}
	}
	return metadata, nil
}

// organizationItems lists the live items without their values, and without the one that
// holds the vault's name.
func (s *VaultService) organizationItems(ctx context.Context, access organizationAccess) (map[string]organizationItemWire, error) {
	items := map[string]organizationItemWire{}
	cursors, size, cursor := map[string]bool{}, 0, ""
	for range 1000 {
		query := url.Values{"limit": {"100"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		var page struct {
			Items      []organizationItemWire `json:"items"`
			NextCursor *string                `json:"nextCursor"`
		}
		if err := s.organizationRead(ctx, access, "/items", query, true, &page); err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			if !validIdentifier(item.ID, "itm_") || item.Revision == 0 || item.Revision > math.MaxInt64 {
				return nil, ErrInvalidResponse
			}
			// An item that changes meanwhile comes again on a later page.
			if known, found := items[item.ID]; found && known.Revision >= item.Revision {
				continue
			}
			for _, envelope := range []*string{item.MetadataEnvelope, item.SecretEnvelope} {
				if envelope != nil {
					size += len(*envelope)
				}
			}
			if size > 64<<20 {
				return nil, ErrInvalidResponse
			}
			items[item.ID] = item
		}
		if page.NextCursor == nil {
			for id, item := range items {
				if item.Deleted || id == access.vault.NameItemID() {
					delete(items, id)
				}
			}
			return items, nil
		}
		if cursor = *page.NextCursor; cursor == "" || cursors[cursor] {
			return nil, ErrInvalidResponse
		}
		cursors[cursor] = true
	}
	return nil, ErrInvalidResponse
}

// OrganizationItems is MetadataItems for a vault of an organization.
func (s *VaultService) OrganizationItems(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference) ([]typedvault.ItemMetadata, error) {
	access, err := s.openOrganizationVault(ctx, profile, token, vault)
	if err != nil {
		return nil, err
	}
	items, err := s.organizationItems(ctx, access)
	if err != nil {
		return nil, err
	}
	return access.allMetadata(slices.Collect(maps.Values(items)))
}

// OrganizationItemMetadata is ItemMetadata for a vault of an organization.
func (s *VaultService) OrganizationItemMetadata(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference, itemIDs []string) ([]typedvault.ItemMetadata, error) {
	access, err := s.openOrganizationVault(ctx, profile, token, vault)
	if err != nil {
		return nil, err
	}
	items, err := s.namedOrganizationItems(ctx, access, itemIDs, true)
	if err != nil {
		return nil, err
	}
	return access.allMetadata(items)
}

func (a organizationAccess) allMetadata(items []organizationItemWire) ([]typedvault.ItemMetadata, error) {
	out := make([]typedvault.ItemMetadata, 0, len(items))
	for _, item := range items {
		metadata, err := a.metadata(item)
		if err != nil {
			return nil, err
		}
		out = append(out, metadata)
	}
	sortItems(out)
	return out, nil
}

// ApplyOrganizationChanges writes item changes to a vault of an organization, one after
// another, and returns how many the server stored. It never reads a value.
func (s *VaultService) ApplyOrganizationChanges(ctx context.Context, profile account.Profile, token string, vault actionintent.VaultReference, changes []actionintent.ItemChange) (int, error) {
	if len(changes) == 0 {
		return 0, nil
	}
	refuse := func(index int, err error) (int, error) { return 0, &UnsealedChangeError{changes[index].ItemID, err} }
	access, err := s.openOrganizationVault(ctx, profile, token, vault)
	if err != nil {
		return refuse(0, err)
	}
	if access.state.Role == "view" {
		return refuse(0, ErrOrganizationVaultRole)
	}
	// A server that offers an older epoch could make this CLI write for someone who was removed.
	if err := s.useOrganizationEpoch(access); err != nil {
		return refuse(0, err)
	}
	current := map[string]organizationItemWire{}
	changed := []string{}
	for _, change := range changes {
		if change.Op != "create" {
			changed = append(changed, change.ItemID)
		}
	}
	heads, err := s.namedOrganizationItems(ctx, access, changed, false)
	if err != nil {
		return refuse(0, err)
	}
	for _, head := range heads {
		current[head.ID] = head
	}
	key := access.keys[access.state.Epoch]
	sealer := typedvault.ItemSealer{OrganizationID: vault.OrganizationID, VaultID: vault.VaultID, MetadataKey: key.MetadataKey, Writer: key.Writer, Random: s.random}
	// Seal everything first, so that a change that cannot be sealed leaves nothing half done.
	sealed := make([]typedvault.SealedItem, len(changes))
	for index, change := range changes {
		if change.ItemID == vault.NameItemID() {
			return refuse(index, ErrOrganizationItemChanged)
		}
		var before *typedvault.SealedItem
		if change.Op != "create" {
			item, found := current[change.ItemID]
			if !found || change.Revision == nil || item.Revision != *change.Revision {
				return refuse(index, ErrOrganizationItemChanged)
			}
			opened, err := access.sealed(item)
			if err != nil {
				return refuse(index, err)
			}
			before = &opened
		}
		if sealed[index], err = sealer.Apply(before, change); err != nil {
			return refuse(index, err)
		}
	}
	for index, item := range sealed {
		body := map[string]any{"revision": item.Revision, "epoch": access.state.Epoch, "metadataEnvelope": encode(item.MetadataEnvelope), "secretEnvelope": encode(item.Values)}
		var stored organizationItemWire
		if err := s.organizationCall(ctx, profile, token, http.MethodPut, organizationVaultPath(vault)+"/items/"+changes[index].ItemID, nil, body, &stored); err != nil {
			return index, err
		}
		if stored.ID != changes[index].ItemID || stored.Revision != item.Revision || stored.Deleted || stored.MetadataEnvelope == nil || stored.SecretEnvelope == nil ||
			*stored.MetadataEnvelope != encode(item.MetadataEnvelope) || *stored.SecretEnvelope != encode(item.Values) {
			return index, ErrInvalidResponse
		}
	}
	return len(sealed), nil
}

func organizationEpochAccount(profileID string) string {
	return "remote-organization-epochs-v1:" + profileID
}

// useOrganizationEpoch remembers the newest epoch that this CLI wrote with, and refuses an
// older one (RFC 0032).
func (s *VaultService) useOrganizationEpoch(access organizationAccess) error {
	if s.lockProfile == nil {
		return errors.New("the key state of organization vaults can't be locked")
	}
	unlock, err := s.lockProfile(&access.profile)
	if err != nil {
		return err
	}
	defer unlock()
	epochs := map[string]uint64{}
	raw, err := s.state.Get(organizationEpochAccount(access.profile.ID))
	if err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
		return errors.New("read the key state of organization vaults")
	}
	if err == nil && json.Unmarshal(raw, &epochs) != nil {
		return errors.New("the key state of organization vaults is invalid")
	}
	name, epoch := access.vault.String(), access.state.Epoch
	if epoch < epochs[name] {
		return ErrOrganizationKeyRollback
	}
	if epoch == epochs[name] {
		return nil
	}
	epochs[name] = epoch
	raw, err = json.Marshal(epochs)
	if err != nil || s.state.Set(organizationEpochAccount(access.profile.ID), raw) != nil {
		return errors.New("store the key state of organization vaults")
	}
	return nil
}

// organizationRead reads from a vault that is already open.
func (s *VaultService) organizationRead(ctx context.Context, access organizationAccess, path string, query url.Values, metadataOnly bool, target any) error {
	header := http.Header{}
	if metadataOnly {
		header.Set(itemViewHeader, metadataView)
	}
	return s.organizationSend(ctx, access.profile, access.token, http.MethodGet, organizationVaultPath(access.vault)+path, query, header, nil, target)
}

// organizationCall sends one request to the routes of RFC 0032. A nil target expects no content.
func (s *VaultService) organizationCall(ctx context.Context, profile account.Profile, token, method, path string, query url.Values, body, target any) error {
	return s.organizationSend(ctx, profile, token, method, path, query, nil, body, target)
}

func (s *VaultService) organizationSend(ctx context.Context, profile account.Profile, token, method, path string, query url.Values, header http.Header, body, target any) error {
	address, err := endpoint(profile.Server, path)
	if err != nil {
		return err
	}
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	content, contentType, err := organizationBody(body)
	if err != nil {
		return ErrRemoteRejected
	}
	request, err := http.NewRequestWithContext(ctx, method, address, content)
	if err != nil {
		return ErrRemoteRejected
	}
	setActionHeaders(request, token)
	maps.Copy(request.Header, header)
	request.Header.Set("Content-Type", contentType)
	if body == nil {
		request.Header.Del("Content-Type")
	}
	if method != http.MethodGet {
		key, err := randomToken(s.random)
		if err != nil {
			return err
		}
		request.Header.Set("Idempotency-Key", key)
	}
	if target == nil {
		target = noContent{}
	}
	err = s.sendJSON(request, target)
	rejected, _ := errors.AsType[*Rejection](err)
	switch {
	case errors.Is(err, ErrApprovalRequired):
		return ErrOrganizationVaultRole
	case rejected == nil:
		return err
	case rejected.StatusCode == http.StatusNotFound:
		return ErrOrganizationVaultMissing
	case rejected.Code == "organization_item_conflict":
		return ErrOrganizationItemChanged
	case rejected.Code == "organization_item_files":
		return ErrOrganizationItemFiles
	case rejected.Code == "organization_vault_epoch":
		return ErrOrganizationKeyChanged
	case rejected.Code == "organization_vault_format":
		return ErrNoOrganizationKey
	}
	return err
}

// noContent is the target of an answer without a body.
type noContent struct{}
