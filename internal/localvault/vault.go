package localvault

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/totp"

	"github.com/c6svault/cli/internal/cryptobox"
	"github.com/c6svault/cli/internal/deviceidentity"
)

const (
	rootKeyAccount = "personal-root-key-v1"
	fileVersion    = 1
	localOrgID     = "org_local_personal"
	localVaultID   = "vlt_local_personal"
	maxFileSize    = 16 << 20
)

var (
	ErrNotInitialized = errors.New("local vault is not initialized")
	ErrAlreadyExists  = errors.New("local vault is already initialized")
	ErrItemNotFound   = errors.New("vault item not found")
)

type KeyStore interface {
	Get(account string) ([]byte, error)
	Set(account string, value []byte) error
	Delete(account string) error
	Protection() string
}

type Field struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	Kind          string `json:"kind"`
	Sensitive     bool   `json:"sensitive"`
	AgentPolicy   string `json:"agentPolicy"`
	OTPCodePolicy string `json:"otpCodePolicy,omitempty"`
	Value         string `json:"value,omitempty"`
}

type Item struct {
	ID                  string  `json:"id"`
	Title               string  `json:"title"`
	Kind                string  `json:"kind"`
	Favorite            bool    `json:"favorite"`
	Revision            uint64  `json:"revision"`
	Fields              []Field `json:"fields"`
	UpdatedAt           string  `json:"updatedAt"`
	SyncDisposition     string  `json:"syncDisposition,omitempty"`
	HostedItemID        string  `json:"hostedItemId,omitempty"`
	HostedRevision      uint64  `json:"hostedRevision,omitempty"`
	HostedContentDigest string  `json:"-"`
}

type ItemSummary struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Kind            string `json:"kind"`
	Favorite        bool   `json:"favorite"`
	Revision        uint64 `json:"revision"`
	FieldCount      int    `json:"fieldCount"`
	UpdatedAt       string `json:"updatedAt"`
	SyncDisposition string `json:"syncDisposition,omitempty"`
	HostedItemID    string `json:"hostedItemId,omitempty"`
	HostedRevision  uint64 `json:"hostedRevision,omitempty"`
}

type Status struct {
	Initialized bool   `json:"initialized"`
	Path        string `json:"path"`
	Protection  string `json:"protection"`
	ItemCount   int    `json:"itemCount"`
}

type FieldInput struct {
	Label       string
	Value       string
	Kind        string
	Sensitive   bool
	AgentPolicy string
}

type CreateInput struct {
	Title    string
	Kind     string
	Favorite bool
	Fields   []FieldInput
}

type Service struct {
	path   string
	keys   KeyStore
	random io.Reader
	now    func() time.Time
}

type diskVault struct {
	Version        int        `json:"version"`
	OrganizationID string     `json:"organizationId"`
	VaultID        string     `json:"vaultId"`
	Items          []diskItem `json:"items"`
}

type diskItem struct {
	ID               string `json:"id"`
	Revision         uint64 `json:"revision"`
	MetadataEnvelope string `json:"metadataEnvelope"`
	SecretEnvelope   string `json:"secretEnvelope"`
	Deleted          bool   `json:"deleted"`
}

type itemMetadata struct {
	Title               string          `json:"title"`
	Kind                string          `json:"kind"`
	Favorite            bool            `json:"favorite"`
	Fields              []fieldMetadata `json:"fields"`
	UpdatedAt           string          `json:"updatedAt"`
	SyncDisposition     string          `json:"syncDisposition,omitempty"`
	HostedItemID        string          `json:"hostedItemId,omitempty"`
	HostedRevision      uint64          `json:"hostedRevision,omitempty"`
	HostedContentDigest string          `json:"hostedContentDigest,omitempty"`
}

const (
	SyncHosted                = "hosted"
	SyncLocalOnlyConflictCopy = "local_only_conflict_copy"
)

type fieldMetadata struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	Kind          string `json:"kind"`
	Sensitive     bool   `json:"sensitive"`
	AgentPolicy   string `json:"agentPolicy"`
	OTPCodePolicy string `json:"otpCodePolicy,omitempty"`
}

type itemSecret struct {
	Values map[string]string `json:"values"`
}

func New(path string, keys KeyStore) *Service {
	return &Service{path: path, keys: keys, random: rand.Reader, now: time.Now}
}

func DefaultPath(channel releasechannel.Channel) (string, error) {
	directory, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve configuration directory: %w", err)
	}
	return filepath.Join(directory, channel.StateDirectory(), "vault-v1.json"), nil
}

func (s *Service) Init() (Status, error) {
	if _, err := os.Stat(s.path); err == nil {
		return Status{}, ErrAlreadyExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return Status{}, fmt.Errorf("inspect vault: %w", err)
	}
	if _, err := s.keys.Get(rootKeyAccount); err == nil {
		return Status{}, errors.New("vault key exists without a vault file; refusing to replace it")
	} else if !errors.Is(err, deviceidentity.ErrNotFound) {
		return Status{}, fmt.Errorf("inspect vault key: %w", err)
	}

	root := make([]byte, 32)
	if _, err := io.ReadFull(s.random, root); err != nil {
		return Status{}, fmt.Errorf("generate vault key: %w", err)
	}
	if err := s.keys.Set(rootKeyAccount, root); err != nil {
		return Status{}, fmt.Errorf("store vault key: %w", err)
	}
	vault := diskVault{Version: fileVersion, OrganizationID: localOrgID, VaultID: localVaultID, Items: []diskItem{}}
	if err := s.write(vault); err != nil {
		_ = s.keys.Delete(rootKeyAccount)
		return Status{}, err
	}
	return s.Status()
}

func (s *Service) Status() (Status, error) {
	vault, _, err := s.load()
	if errors.Is(err, ErrNotInitialized) {
		return Status{Initialized: false, Path: s.path, Protection: s.keys.Protection()}, nil
	}
	if err != nil {
		return Status{}, err
	}
	count := 0
	for _, item := range vault.Items {
		if !item.Deleted {
			count++
		}
	}
	return Status{Initialized: true, Path: s.path, Protection: s.keys.Protection(), ItemCount: count}, nil
}

func (s *Service) List() ([]ItemSummary, error) {
	vault, root, err := s.load()
	if err != nil {
		return nil, err
	}
	items := make([]ItemSummary, 0, len(vault.Items))
	for _, stored := range vault.Items {
		if stored.Deleted {
			continue
		}
		metadata, err := openMetadata(root, vault, stored)
		if err != nil {
			return nil, err
		}
		items = append(items, ItemSummary{ID: stored.ID, Title: metadata.Title, Kind: metadata.Kind, Favorite: metadata.Favorite, Revision: stored.Revision, FieldCount: len(metadata.Fields), UpdatedAt: metadata.UpdatedAt, SyncDisposition: metadata.SyncDisposition, HostedItemID: metadata.HostedItemID, HostedRevision: metadata.HostedRevision})
	}
	sort.Slice(items, func(i, j int) bool {
		return strings.ToLower(items[i].Title) < strings.ToLower(items[j].Title)
	})
	return items, nil
}

// Export opens active items for an explicit encrypted transfer. Callers must
// never print the returned values or persist them outside another vault envelope.
func (s *Service) Export() ([]Item, error) {
	vault, root, err := s.load()
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(vault.Items))
	for _, stored := range vault.Items {
		if stored.Deleted {
			continue
		}
		item, err := openStoredItem(root, vault, stored)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		return strings.ToLower(items[i].Title) < strings.ToLower(items[j].Title)
	})
	return items, nil
}

// ExportItem opens only the selected active item for an explicit encrypted
// transfer. Like Export, its values must never be printed or persisted in plaintext.
func (s *Service) ExportItem(id string) (Item, error) {
	return s.openItem(id)
}

func (s *Service) Inspect(id string) (Item, error) {
	item, err := s.openItem(id)
	if err != nil {
		return Item{}, err
	}
	for index := range item.Fields {
		item.Fields[index].Value = ""
	}
	return item, nil
}

func (s *Service) Reveal(id, field string) (Field, error) {
	item, err := s.openItem(id)
	if err != nil {
		return Field{}, err
	}
	for _, candidate := range item.Fields {
		if candidate.ID == field || strings.EqualFold(candidate.Label, field) {
			return candidate, nil
		}
	}
	return Field{}, ErrItemNotFound
}

func (s *Service) Create(input CreateInput) (ItemSummary, error) {
	if err := validateCreate(input); err != nil {
		return ItemSummary{}, err
	}
	vault, root, err := s.load()
	if err != nil {
		return ItemSummary{}, err
	}
	id, err := randomID(s.random, "itm_")
	if err != nil {
		return ItemSummary{}, err
	}
	fields := make([]Field, 0, len(input.Fields))
	for _, candidate := range input.Fields {
		fieldID, err := randomID(s.random, "fld_")
		if err != nil {
			return ItemSummary{}, err
		}
		policy := candidate.AgentPolicy
		if policy == "" {
			policy = "reference_only"
		}
		fields = append(fields, Field{ID: fieldID, Label: strings.TrimSpace(candidate.Label), Kind: candidate.Kind, Sensitive: candidate.Sensitive, AgentPolicy: policy, Value: candidate.Value})
	}
	item := Item{ID: id, Title: strings.TrimSpace(input.Title), Kind: input.Kind, Favorite: input.Favorite, Revision: 1, Fields: fields, UpdatedAt: s.now().UTC().Format(time.RFC3339)}
	stored, err := sealItem(root, vault, item)
	if err != nil {
		return ItemSummary{}, err
	}
	vault.Items = append(vault.Items, stored)
	if err := s.write(vault); err != nil {
		return ItemSummary{}, err
	}
	return summary(item), nil
}

// Import validates and encrypts a batch before committing it in one vault-file transaction.
func (s *Service) Import(inputs []CreateInput) ([]ItemSummary, error) {
	if len(inputs) == 0 || len(inputs) > 10_000 {
		return nil, errors.New("import must contain 1..10000 items")
	}
	for _, input := range inputs {
		if err := validateCreate(input); err != nil {
			return nil, err
		}
	}
	vault, root, err := s.load()
	if err != nil {
		return nil, err
	}
	if len(vault.Items) != 0 {
		return nil, errors.New("Bitwarden import requires an empty local vault")
	}
	summaries := make([]ItemSummary, 0, len(inputs))
	for _, input := range inputs {
		id, err := randomID(s.random, "itm_")
		if err != nil {
			return nil, err
		}
		fields := make([]Field, 0, len(input.Fields))
		for _, candidate := range input.Fields {
			fieldID, err := randomID(s.random, "fld_")
			if err != nil {
				return nil, err
			}
			policy := candidate.AgentPolicy
			if policy == "" {
				policy = "reference_only"
			}
			fields = append(fields, Field{ID: fieldID, Label: strings.TrimSpace(candidate.Label), Kind: candidate.Kind, Sensitive: candidate.Sensitive, AgentPolicy: policy, Value: candidate.Value})
		}
		item := Item{ID: id, Title: strings.TrimSpace(input.Title), Kind: input.Kind, Favorite: input.Favorite, Revision: 1, Fields: fields, UpdatedAt: s.now().UTC().Format(time.RFC3339)}
		stored, err := sealItem(root, vault, item)
		if err != nil {
			return nil, err
		}
		vault.Items = append(vault.Items, stored)
		summaries = append(summaries, summary(item))
	}
	if err := s.write(vault); err != nil {
		return nil, err
	}
	return summaries, nil
}

func (s *Service) Set(id string, input FieldInput) (ItemSummary, error) {
	if err := validateField(input); err != nil {
		return ItemSummary{}, err
	}
	if input.AgentPolicy == "" {
		input.AgentPolicy = "reference_only"
	}
	vault, root, err := s.load()
	if err != nil {
		return ItemSummary{}, err
	}
	index, stored, err := findDiskItem(vault, id)
	if err != nil {
		return ItemSummary{}, err
	}
	item, err := openStoredItem(root, vault, stored)
	if err != nil {
		return ItemSummary{}, err
	}
	updated := false
	for fieldIndex := range item.Fields {
		if item.Fields[fieldIndex].ID == input.Label || strings.EqualFold(item.Fields[fieldIndex].Label, input.Label) {
			item.Fields[fieldIndex].Value = input.Value
			item.Fields[fieldIndex].Kind = input.Kind
			item.Fields[fieldIndex].Sensitive = input.Sensitive
			item.Fields[fieldIndex].AgentPolicy = input.AgentPolicy
			updated = true
			break
		}
	}
	if !updated {
		fieldID, err := randomID(s.random, "fld_")
		if err != nil {
			return ItemSummary{}, err
		}
		item.Fields = append(item.Fields, Field{ID: fieldID, Label: strings.TrimSpace(input.Label), Kind: input.Kind, Sensitive: input.Sensitive, AgentPolicy: input.AgentPolicy, Value: input.Value})
	}
	item.Revision++
	item.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	resealed, err := sealItem(root, vault, item)
	if err != nil {
		return ItemSummary{}, err
	}
	vault.Items[index] = resealed
	if err := s.write(vault); err != nil {
		return ItemSummary{}, err
	}
	return summary(item), nil
}

// SetAgentPolicy changes only one existing field's agent-use policy. It never
// accepts or returns the field value; opening and resealing stay inside the
// encrypted local-vault boundary.
func (s *Service) SetAgentPolicy(id, field, policy string) (ItemSummary, error) {
	if !validAgentPolicy(policy) {
		return ItemSummary{}, errors.New("unsupported agent policy")
	}
	vault, root, err := s.load()
	if err != nil {
		return ItemSummary{}, err
	}
	index, stored, err := findDiskItem(vault, id)
	if err != nil {
		return ItemSummary{}, err
	}
	item, err := openStoredItem(root, vault, stored)
	if err != nil {
		return ItemSummary{}, err
	}
	fieldIndex := -1
	for candidateIndex, candidate := range item.Fields {
		if candidate.ID == field || strings.EqualFold(candidate.Label, field) {
			fieldIndex = candidateIndex
			break
		}
	}
	if fieldIndex < 0 {
		return ItemSummary{}, ErrItemNotFound
	}
	if item.Fields[fieldIndex].Kind == "totp_seed" && policy != "never_agent" {
		return ItemSummary{}, errors.New("TOTP seeds must remain never_agent")
	}
	if item.Fields[fieldIndex].AgentPolicy == policy {
		return summary(item), nil
	}
	item.Fields[fieldIndex].AgentPolicy = policy
	item.Revision++
	item.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	resealed, err := sealItem(root, vault, item)
	if err != nil {
		return ItemSummary{}, err
	}
	vault.Items[index] = resealed
	if err := s.write(vault); err != nil {
		return ItemSummary{}, err
	}
	return summary(item), nil
}

func (s *Service) Edit(id string, title, kind *string, favorite *bool) (ItemSummary, error) {
	if title == nil && kind == nil && favorite == nil {
		return ItemSummary{}, errors.New("at least one item property is required")
	}
	if title != nil && (strings.TrimSpace(*title) == "" || len([]byte(*title)) > 256) {
		return ItemSummary{}, errors.New("title must be 1..256 UTF-8 bytes")
	}
	if kind != nil && !validItemKind(*kind) {
		return ItemSummary{}, errors.New("unsupported item kind")
	}
	vault, root, err := s.load()
	if err != nil {
		return ItemSummary{}, err
	}
	index, stored, err := findDiskItem(vault, id)
	if err != nil {
		return ItemSummary{}, err
	}
	item, err := openStoredItem(root, vault, stored)
	if err != nil {
		return ItemSummary{}, err
	}
	if title != nil {
		item.Title = strings.TrimSpace(*title)
	}
	if kind != nil {
		item.Kind = *kind
	}
	if favorite != nil {
		item.Favorite = *favorite
	}
	item.Revision++
	item.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	resealed, err := sealItem(root, vault, item)
	if err != nil {
		return ItemSummary{}, err
	}
	vault.Items[index] = resealed
	if err := s.write(vault); err != nil {
		return ItemSummary{}, err
	}
	return summary(item), nil
}

func (s *Service) RemoveField(id, field string) (ItemSummary, error) {
	vault, root, err := s.load()
	if err != nil {
		return ItemSummary{}, err
	}
	index, stored, err := findDiskItem(vault, id)
	if err != nil {
		return ItemSummary{}, err
	}
	item, err := openStoredItem(root, vault, stored)
	if err != nil {
		return ItemSummary{}, err
	}
	fieldIndex := -1
	for candidateIndex, candidate := range item.Fields {
		if candidate.ID == field || strings.EqualFold(candidate.Label, field) {
			fieldIndex = candidateIndex
			break
		}
	}
	if fieldIndex < 0 {
		return ItemSummary{}, ErrItemNotFound
	}
	item.Fields = append(item.Fields[:fieldIndex], item.Fields[fieldIndex+1:]...)
	item.Revision++
	item.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	resealed, err := sealItem(root, vault, item)
	if err != nil {
		return ItemSummary{}, err
	}
	vault.Items[index] = resealed
	if err := s.write(vault); err != nil {
		return ItemSummary{}, err
	}
	return summary(item), nil
}

func (s *Service) Delete(id string) error {
	vault, _, err := s.load()
	if err != nil {
		return err
	}
	index, item, err := findDiskItem(vault, id)
	if err != nil {
		return err
	}
	item.Revision++
	item.Deleted = true
	vault.Items[index] = item
	return s.write(vault)
}

// RecordHostedBinding marks one unchanged local item as already represented by an
// active hosted item. The receipt is encrypted with local metadata and does not
// change the semantic local revision.
func (s *Service) RecordHostedBinding(id string, expectedRevision uint64, hostedID string, hostedRevision uint64, contentDigest string) error {
	if hostedID == "" || hostedRevision == 0 || len(contentDigest) != 64 {
		return errors.New("invalid hosted binding")
	}
	vault, root, err := s.load()
	if err != nil {
		return err
	}
	index, stored, err := findDiskItem(vault, id)
	if err != nil {
		return err
	}
	if stored.Revision != expectedRevision {
		return errors.New("local item revision changed")
	}
	item, err := openStoredItem(root, vault, stored)
	if err != nil {
		return err
	}
	item.SyncDisposition = SyncHosted
	item.HostedItemID = hostedID
	item.HostedRevision = hostedRevision
	item.HostedContentDigest = contentDigest
	resealed, err := sealItem(root, vault, item)
	if err != nil {
		return err
	}
	vault.Items[index] = resealed
	return s.write(vault)
}

// ResolveKeepRemote atomically removes one stale local branch from bootstrap
// consideration and preserves its complete content under a fresh local-only ID.
// It performs no remote operation.
func (s *Service) ResolveKeepRemote(id string, expectedRevision uint64) (ItemSummary, error) {
	vault, root, err := s.load()
	if err != nil {
		return ItemSummary{}, err
	}
	index, stored, err := findDiskItem(vault, id)
	if err != nil {
		return ItemSummary{}, err
	}
	if stored.Revision != expectedRevision {
		return ItemSummary{}, errors.New("local item revision changed")
	}
	item, err := openStoredItem(root, vault, stored)
	if err != nil {
		return ItemSummary{}, err
	}
	preservedID, err := randomID(s.random, "itm_")
	if err != nil {
		return ItemSummary{}, err
	}
	for _, candidate := range vault.Items {
		if candidate.ID == preservedID {
			return ItemSummary{}, errors.New("generated conflict-copy identifier already exists")
		}
	}
	preserved := item
	preserved.ID = preservedID
	preserved.Revision = 1
	preserved.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	preserved.SyncDisposition = SyncLocalOnlyConflictCopy
	preserved.HostedItemID = ""
	preserved.HostedRevision = 0
	preserved.HostedContentDigest = ""
	preservedStored, err := sealItem(root, vault, preserved)
	if err != nil {
		return ItemSummary{}, err
	}
	stored.Revision++
	stored.Deleted = true
	vault.Items[index] = stored
	vault.Items = append(vault.Items, preservedStored)
	if err := s.write(vault); err != nil {
		return ItemSummary{}, err
	}
	return summary(preserved), nil
}

func (s *Service) openItem(id string) (Item, error) {
	vault, root, err := s.load()
	if err != nil {
		return Item{}, err
	}
	_, stored, err := findDiskItem(vault, id)
	if err != nil {
		return Item{}, err
	}
	return openStoredItem(root, vault, stored)
}

func (s *Service) load() (diskVault, []byte, error) {
	root, err := s.keys.Get(rootKeyAccount)
	if errors.Is(err, deviceidentity.ErrNotFound) {
		return diskVault{}, nil, ErrNotInitialized
	}
	if err != nil {
		return diskVault{}, nil, fmt.Errorf("load vault key: %w", err)
	}
	if len(root) != 32 {
		return diskVault{}, nil, errors.New("vault key has invalid length")
	}
	if _, err := os.Lstat(s.path); errors.Is(err, os.ErrNotExist) {
		return diskVault{}, nil, ErrNotInitialized
	}
	data, err := privatefile.Read(s.path, maxFileSize, true)
	if err != nil {
		return diskVault{}, nil, fmt.Errorf("open vault: %w", err)
	}
	defer clear(data)
	var vault diskVault
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&vault); err != nil {
		return diskVault{}, nil, errors.New("decode encrypted vault")
	}
	if vault.Version != fileVersion || vault.OrganizationID != localOrgID || vault.VaultID != localVaultID {
		return diskVault{}, nil, errors.New("unsupported vault format")
	}
	return vault, root, nil
}

func (s *Service) write(vault diskVault) error {
	data, err := json.Marshal(vault)
	if err != nil {
		return fmt.Errorf("encode encrypted vault: %w", err)
	}
	// Encryption, base64, and JSON add overhead to the input. Never commit a
	// snapshot that load cannot read, even when every individual field is valid.
	if len(data) > maxFileSize {
		return errors.New("encrypted vault exceeds 16 MiB")
	}
	if err := privatefile.MkdirAll(filepath.Dir(s.path)); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}
	temporary, err := privatefile.CreateTemp(filepath.Dir(s.path), ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("create vault transaction: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("protect vault transaction: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return fmt.Errorf("write vault transaction: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync vault transaction: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close vault transaction: %w", err)
	}
	if err := privatefile.Replace(temporaryPath, s.path); err != nil {
		return fmt.Errorf("commit vault transaction: %w", err)
	}
	return nil
}

func sealItem(root []byte, vault diskVault, item Item) (diskItem, error) {
	metadata := itemMetadata{Title: item.Title, Kind: item.Kind, Favorite: item.Favorite, UpdatedAt: item.UpdatedAt, Fields: make([]fieldMetadata, 0, len(item.Fields)), SyncDisposition: item.SyncDisposition, HostedItemID: item.HostedItemID, HostedRevision: item.HostedRevision, HostedContentDigest: item.HostedContentDigest}
	secret := itemSecret{Values: make(map[string]string, len(item.Fields))}
	for _, field := range item.Fields {
		metadata.Fields = append(metadata.Fields, fieldMetadata{ID: field.ID, Label: field.Label, Kind: field.Kind, Sensitive: field.Sensitive, AgentPolicy: field.AgentPolicy, OTPCodePolicy: field.OTPCodePolicy})
		secret.Values[field.ID] = field.Value
	}
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return diskItem{}, err
	}
	secretJSON, err := json.Marshal(secret)
	if err != nil {
		return diskItem{}, err
	}
	metadataKey, secretKey, err := deriveKeys(root)
	if err != nil {
		return diskItem{}, err
	}
	metadataEnvelope, err := cryptobox.Seal(metadataKey, context(vault, item.ID, item.Revision, cryptobox.ClassificationMetadata), metadataJSON)
	if err != nil {
		return diskItem{}, err
	}
	secretEnvelope, err := cryptobox.Seal(secretKey, context(vault, item.ID, item.Revision, cryptobox.ClassificationSecret), secretJSON)
	if err != nil {
		return diskItem{}, err
	}
	return diskItem{ID: item.ID, Revision: item.Revision, MetadataEnvelope: base64.RawURLEncoding.EncodeToString(metadataEnvelope), SecretEnvelope: base64.RawURLEncoding.EncodeToString(secretEnvelope)}, nil
}

func openStoredItem(root []byte, vault diskVault, stored diskItem) (Item, error) {
	metadata, err := openMetadata(root, vault, stored)
	if err != nil {
		return Item{}, err
	}
	secretKey, err := deriveKey(root, "c6s.vault.secret-key.v1\x00")
	if err != nil {
		return Item{}, err
	}
	secretEnvelope, err := base64.RawURLEncoding.DecodeString(stored.SecretEnvelope)
	if err != nil {
		return Item{}, errors.New("decode secret envelope")
	}
	secretJSON, err := cryptobox.Open(secretKey, context(vault, stored.ID, stored.Revision, cryptobox.ClassificationSecret), secretEnvelope)
	if err != nil {
		return Item{}, errors.New("open secret envelope")
	}
	var secret itemSecret
	if err := json.Unmarshal(secretJSON, &secret); err != nil {
		return Item{}, errors.New("decode secret item")
	}
	fields := make([]Field, 0, len(metadata.Fields))
	for _, field := range metadata.Fields {
		value, ok := secret.Values[field.ID]
		if !ok {
			return Item{}, errors.New("secret item is missing a field value")
		}
		fields = append(fields, Field{ID: field.ID, Label: field.Label, Kind: field.Kind, Sensitive: field.Sensitive, AgentPolicy: field.AgentPolicy, OTPCodePolicy: field.OTPCodePolicy, Value: value})
	}
	return Item{ID: stored.ID, Title: metadata.Title, Kind: metadata.Kind, Favorite: metadata.Favorite, Revision: stored.Revision, Fields: fields, UpdatedAt: metadata.UpdatedAt, SyncDisposition: metadata.SyncDisposition, HostedItemID: metadata.HostedItemID, HostedRevision: metadata.HostedRevision, HostedContentDigest: metadata.HostedContentDigest}, nil
}

func openMetadata(root []byte, vault diskVault, stored diskItem) (itemMetadata, error) {
	metadataKey, err := deriveKey(root, "c6s.vault.metadata-key.v1\x00")
	if err != nil {
		return itemMetadata{}, err
	}
	envelope, err := base64.RawURLEncoding.DecodeString(stored.MetadataEnvelope)
	if err != nil {
		return itemMetadata{}, errors.New("decode metadata envelope")
	}
	plaintext, err := cryptobox.Open(metadataKey, context(vault, stored.ID, stored.Revision, cryptobox.ClassificationMetadata), envelope)
	if err != nil {
		return itemMetadata{}, errors.New("open metadata envelope")
	}
	var metadata itemMetadata
	if err := json.Unmarshal(plaintext, &metadata); err != nil {
		return itemMetadata{}, errors.New("decode metadata item")
	}
	return metadata, nil
}

func deriveKeys(root []byte) ([]byte, []byte, error) {
	metadata, err := deriveKey(root, "c6s.vault.metadata-key.v1\x00")
	if err != nil {
		return nil, nil, err
	}
	secret, err := deriveKey(root, "c6s.vault.secret-key.v1\x00")
	return metadata, secret, err
}

func deriveKey(root []byte, info string) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, root, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("derive vault key: %w", err)
	}
	return key, nil
}

func context(vault diskVault, itemID string, revision uint64, classification cryptobox.Classification) cryptobox.ItemContext {
	return cryptobox.ItemContext{OrganizationID: vault.OrganizationID, VaultID: vault.VaultID, ItemID: itemID, Revision: revision, Classification: classification}
}

func findDiskItem(vault diskVault, id string) (int, diskItem, error) {
	for index, item := range vault.Items {
		if item.ID == id && !item.Deleted {
			return index, item, nil
		}
	}
	return 0, diskItem{}, ErrItemNotFound
}

func randomID(source io.Reader, prefix string) (string, error) {
	value := make([]byte, 12)
	if _, err := io.ReadFull(source, value); err != nil {
		return "", fmt.Errorf("generate identifier: %w", err)
	}
	return prefix + hex.EncodeToString(value), nil
}

// ValidateCreateInput checks metadata and fields without opening a vault.
func ValidateCreateInput(input CreateInput) error { return validateCreate(input) }

func validateCreate(input CreateInput) error {
	if strings.TrimSpace(input.Title) == "" || len([]byte(input.Title)) > 256 {
		return errors.New("title must be 1..256 UTF-8 bytes")
	}
	if !validItemKind(input.Kind) {
		return errors.New("unsupported item kind")
	}
	if len(input.Fields) > 64 {
		return errors.New("an item may contain at most 64 fields")
	}
	for _, field := range input.Fields {
		if err := validateField(field); err != nil {
			return err
		}
	}
	return nil
}

func validItemKind(kind string) bool {
	validKinds := map[string]bool{"login": true, "api_credential": true, "secure_note": true, "identity": true, "certificate": true, "ssh_key": true, "database": true, "custom": true}
	return validKinds[kind]
}

// ValidateFieldInput checks the shared field kind, value and agent-policy rules
// without accessing a vault or decrypting data.
func ValidateFieldInput(input FieldInput) error { return validateField(input) }

func validateField(input FieldInput) error {
	if strings.TrimSpace(input.Label) == "" || len([]byte(input.Label)) > 128 {
		return errors.New("field label must be 1..128 UTF-8 bytes")
	}
	if len([]byte(input.Value)) > 1<<20 {
		return errors.New("field value exceeds 1 MiB")
	}
	validKinds := map[string]bool{
		"text": true, "concealed": true, "multiline": true, "url": true,
		"email": true, "phone": true, "date": true, "boolean": true,
		"public_key": true, "private_key": true, "totp_seed": true,
	}
	if !validKinds[input.Kind] {
		return errors.New("unsupported field kind")
	}
	if input.AgentPolicy != "" && !validAgentPolicy(input.AgentPolicy) {
		return errors.New("unsupported agent policy")
	}
	if input.Kind == "totp_seed" {
		if !input.Sensitive || input.AgentPolicy != "never_agent" {
			return errors.New("TOTP seeds must be secret and never_agent")
		}
		if _, err := totp.ParseValue(input.Value); err != nil {
			return errors.New("TOTP seed is invalid")
		}
	}
	return nil
}

func validAgentPolicy(policy string) bool {
	return policy == "reference_only" || policy == "approved_injection" || policy == "never_agent"
}

func summary(item Item) ItemSummary {
	return ItemSummary{ID: item.ID, Title: item.Title, Kind: item.Kind, Favorite: item.Favorite, Revision: item.Revision, FieldCount: len(item.Fields), UpdatedAt: item.UpdatedAt, SyncDisposition: item.SyncDisposition, HostedItemID: item.HostedItemID, HostedRevision: item.HostedRevision}
}
