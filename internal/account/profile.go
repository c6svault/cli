package account

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/endpointpolicy"
	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/releasechannel"
)

const profileVersion = 3

var ErrNoAccount = errors.New("no account is configured")
var ErrAccountNotFound = errors.New("account profile was not found")
var ErrAmbiguousProfile = errors.New("multiple profiles are configured and no default profile is set")
var ErrSessionRefreshExpired = errors.New("session refresh expired")
var ErrSessionMetadataUnavailable = errors.New("session metadata update unavailable")

type Profile struct {
	ID             string    `json:"id"`
	Alias          string    `json:"alias"`
	Server         string    `json:"server"`
	ServiceID      string    `json:"serviceId,omitempty"`
	Provider       string    `json:"provider"`
	UserID         string    `json:"userId"`
	OrganizationID string    `json:"organizationId"`
	ExpiresAt      time.Time `json:"expiresAt"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

type Document struct {
	Version          int       `json:"version"`
	DefaultProfileID string    `json:"defaultProfileId,omitempty"`
	Profiles         []Profile `json:"profiles"`
}

type FileStore struct {
	path      string
	random    io.Reader
	selection string
	replace   func(string, string) error
}

func DefaultPath(channel releasechannel.Channel) (string, error) {
	directory, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, channel.StateDirectory(), "accounts.json"), nil
}

func NewFileStore(path string) *FileStore { return &FileStore{path: path, random: rand.Reader} }

// Select pins profile resolution for this process without changing the persisted default.
func (s *FileStore) Select(selector string) { s.selection = strings.TrimSpace(selector) }

// Load is read-only for current documents. Legacy migration re-reads under the
// session lock so it cannot overwrite a concurrent profile mutation.
func (s *FileStore) Load() (Document, error) {
	document, legacy, err := s.readDocument()
	if (err == nil && !legacy) || (err != nil && !errors.Is(err, privatefile.ErrUnsafe)) {
		return document, err
	}
	// A bounded file read can overlap another process's atomic replacement.
	// Repeat it under the writer lock before treating an unsafe read as final;
	// an actually unsafe source is still rejected without repair.
	unlock, err := s.lockSession()
	if err != nil {
		return Document{}, err
	}
	defer unlock()
	return s.loadUnlocked()
}

// The *Unlocked helpers require the caller to hold lockSession. They let login,
// refresh, logout, and metadata-only changes share one non-reentrant transaction.
func (s *FileStore) loadUnlocked() (Document, error) {
	document, legacy, err := s.readDocument()
	if err != nil {
		return Document{}, err
	}
	if legacy {
		if err := s.saveUnlocked(document); err != nil {
			return Document{}, err
		}
	}
	return document, nil
}

func (s *FileStore) readDocument() (Document, bool, error) {
	data, err := readProfileDocument(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return Document{Version: profileVersion, Profiles: []Profile{}}, false, nil
	}
	if err != nil {
		return Document{}, false, fmt.Errorf("read account profiles: %w", err)
	}
	if profileJSON(data) != nil {
		return Document{}, false, errors.New("account profile file is invalid")
	}
	var document Document
	legacyVersion := false
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil || (document.Version != profileVersion && document.Version != 2) {
		// Version 1 existed only in prerelease builds. Preserve its profiles while
		// renaming the active-account marker to the explicit default-profile model.
		var legacy struct {
			Version   int       `json:"version"`
			CurrentID string    `json:"currentId,omitempty"`
			Profiles  []Profile `json:"profiles"`
		}
		legacyDecoder := json.NewDecoder(strings.NewReader(string(data)))
		legacyDecoder.DisallowUnknownFields()
		if legacyDecoder.Decode(&legacy) != nil || legacy.Version != 1 {
			return Document{}, false, errors.New("account profile file is invalid")
		}
		document = Document{Version: profileVersion, DefaultProfileID: legacy.CurrentID, Profiles: legacy.Profiles}
		legacyVersion = true
	}
	if document.Version == 2 {
		legacyVersion = true
		document.Version = profileVersion
	}
	if legacyVersion {
		for i := range document.Profiles {
			profile := &document.Profiles[i]
			server, err := validateServer(profile.Server)
			if err != nil || (server != profile.Server && profile.Server != endpointpolicy.LegacyIdentity) {
				return Document{}, false, errors.New("account profile file is invalid")
			}
			profile.Server = server
			profile.ServiceID = endpointpolicy.ServiceID(server)
		}
	}
	if err := validateDocument(document); err != nil {
		return Document{}, false, err
	}
	sort.Slice(document.Profiles, func(i, j int) bool { return document.Profiles[i].Alias < document.Profiles[j].Alias })
	return document, legacyVersion, nil
}

func validateDocument(document Document) error {
	if document.Version != profileVersion {
		return errors.New("account profile file is invalid")
	}
	ids := map[string]bool{}
	aliases := map[string]bool{}
	accounts := map[string]bool{}
	for _, profile := range document.Profiles {
		logical, e := validateServer(profile.Server)
		key := serviceSelector(profile.Server) + "\x00" + profile.UserID
		if e != nil || logical != profile.Server || profile.ServiceID != endpointpolicy.ServiceID(profile.Server) || accounts[key] {
			return errors.New("account profile file is invalid")
		}
		accounts[key] = true
		alias := strings.ToLower(profile.Alias)
		if profile.ID == "" || profile.Alias == "" || profile.Server == "" || profile.UserID == "" ||
			profile.OrganizationID == "" || profile.ExpiresAt.IsZero() || ids[profile.ID] || aliases[alias] {
			return errors.New("account profile file is invalid")
		}
		ids[profile.ID], aliases[alias] = true, true
	}
	if document.DefaultProfileID != "" && !ids[document.DefaultProfileID] {
		return errors.New("account profile file is invalid")
	}
	return nil
}

// Save replaces the complete document. Read-modify-write operations must use
// the mutation methods below, which also hold the lock while reading.
func (s *FileStore) Save(document Document) error {
	unlock, err := s.lockSession()
	if err != nil {
		return err
	}
	defer unlock()
	return s.saveUnlocked(document)
}

func (s *FileStore) saveUnlocked(document Document) error {
	if err := validateDocument(document); err != nil {
		return err
	}
	directory := filepath.Dir(s.path)
	if err := privatefile.MkdirAll(directory); err != nil {
		return fmt.Errorf("create account profile directory: %w", err)
	}
	temporary, err := privatefile.CreateTemp(directory, ".accounts-*")
	if err != nil {
		return fmt.Errorf("create account profile update: %w", err)
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("protect account profile update: %w", err)
	}
	encoder := json.NewEncoder(temporary)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(document); err != nil {
		return fmt.Errorf("encode account profiles: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync account profile update: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close account profile update: %w", err)
	}
	replace := s.replace
	if replace == nil {
		replace = privatefile.Replace
	}
	if err := replace(temporaryPath, s.path); err != nil {
		return fmt.Errorf("commit account profile update: %w", err)
	}
	committed = true
	return nil
}

func (s *FileStore) Upsert(server, provider, alias, userID, organizationID string, expiresAt, now time.Time) (Profile, error) {
	unlock, err := s.lockSession()
	if err != nil {
		return Profile{}, err
	}
	defer unlock()
	return s.upsertUnlocked("", server, provider, alias, userID, organizationID, expiresAt, now)
}

func (s *FileStore) upsertUnlocked(newID, server, provider, alias, userID, organizationID string, expiresAt, now time.Time) (Profile, error) {
	server, err := validateServer(server)
	if err != nil {
		return Profile{}, err
	}
	document, err := s.loadUnlocked()
	if err != nil {
		return Profile{}, err
	}
	alias = strings.TrimSpace(alias)
	if alias == "" {
		alias = defaultAlias(userID)
	}
	if !validAlias(alias) {
		return Profile{}, errors.New("account alias must contain 1-40 letters, numbers, '.', '_' or '-'")
	}
	var profile *Profile
	for index := range document.Profiles {
		candidate := &document.Profiles[index]
		sameService := serviceSelector(candidate.Server) == serviceSelector(server)
		if strings.EqualFold(candidate.Alias, alias) && (!sameService || candidate.UserID != userID) {
			return Profile{}, errors.New("account alias is already used by another account")
		}
		if sameService && candidate.UserID == userID {
			profile = candidate
		}
	}
	if profile == nil {
		if newID == "" {
			newID, err = randomProfileID(s.random)
			if err != nil {
				return Profile{}, err
			}
		}
		document.Profiles = append(document.Profiles, Profile{ID: newID, CreatedAt: now.UTC()})
		profile = &document.Profiles[len(document.Profiles)-1]
	}
	profile.Alias = alias
	profile.Server = server
	profile.ServiceID = endpointpolicy.ServiceID(server)
	profile.Provider = provider
	profile.UserID = userID
	profile.OrganizationID = organizationID
	profile.ExpiresAt = expiresAt.UTC()
	profile.UpdatedAt = now.UTC()
	if document.DefaultProfileID == "" {
		document.DefaultProfileID = profile.ID
	}
	if err := s.saveUnlocked(document); err != nil {
		return Profile{}, err
	}
	return *profile, nil
}

func serviceSelector(server string) string {
	if id := endpointpolicy.ServiceID(server); id != "" {
		return id
	}
	return server
}

func (s *FileStore) List() (Document, error) { return s.Load() }

func (s *FileStore) Resolve(selector string) (Profile, error) {
	document, err := s.Load()
	if err != nil {
		return Profile{}, err
	}
	return s.resolveDocument(document, selector)
}

func (s *FileStore) resolveUnlocked(selector string) (Profile, error) {
	document, err := s.loadUnlocked()
	if err != nil {
		return Profile{}, err
	}
	return s.resolveDocument(document, selector)
}

func (s *FileStore) resolveDocument(document Document, selector string) (Profile, error) {
	if selector == "" {
		selector = s.selection
	}
	if selector == "" {
		selector = document.DefaultProfileID
	}
	if selector == "" && len(document.Profiles) == 1 {
		return document.Profiles[0], nil
	}
	// Stable IDs must not be shadowed by another profile's case-insensitive
	// alias, including during authenticated reloads and explicit follow-ups.
	for _, profile := range document.Profiles {
		if profile.ID == selector {
			return profile, nil
		}
	}
	// A saved command may outlive its profile. Canonical generated IDs remain
	// ID-only selectors, so an alias cannot take over a removed profile's ID.
	if strings.HasPrefix(selector, "acc_") {
		encoded := strings.TrimPrefix(selector, "acc_")
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err == nil && len(encoded) == 22 && len(decoded) == 16 {
			return Profile{}, ErrAccountNotFound
		}
	}
	for _, profile := range document.Profiles {
		if strings.EqualFold(profile.Alias, selector) {
			return profile, nil
		}
	}
	if len(document.Profiles) == 0 {
		return Profile{}, ErrNoAccount
	}
	if selector == "" {
		return Profile{}, ErrAmbiguousProfile
	}
	return Profile{}, ErrAccountNotFound
}

func (s *FileStore) SetDefault(selector string) (Profile, error) {
	unlock, err := s.lockSession()
	if err != nil {
		return Profile{}, err
	}
	defer unlock()
	document, err := s.loadUnlocked()
	if err != nil {
		return Profile{}, err
	}
	profile, err := s.resolveDocument(document, selector)
	if err != nil {
		return Profile{}, err
	}
	document.DefaultProfileID = profile.ID
	if err := s.saveUnlocked(document); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

func (s *FileStore) Remove(selector string) (Profile, error) {
	unlock, err := s.lockSession()
	if err != nil {
		return Profile{}, err
	}
	defer unlock()
	return s.removeUnlocked(selector)
}

func (s *FileStore) removeUnlocked(selector string) (Profile, error) {
	document, err := s.loadUnlocked()
	if err != nil {
		return Profile{}, err
	}
	profile, err := s.resolveDocument(document, selector)
	if err != nil {
		return Profile{}, err
	}
	profiles := document.Profiles[:0]
	for _, candidate := range document.Profiles {
		if candidate.ID != profile.ID {
			profiles = append(profiles, candidate)
		}
	}
	document.Profiles = profiles
	if document.DefaultProfileID == profile.ID {
		document.DefaultProfileID = ""
		if len(profiles) > 0 {
			document.DefaultProfileID = profiles[0].ID
		}
	}
	if err := s.saveUnlocked(document); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

func randomProfileID(source io.Reader) (string, error) {
	var value [16]byte
	if _, err := io.ReadFull(source, value[:]); err != nil {
		return "", fmt.Errorf("read account profile entropy: %w", err)
	}
	return "acc_" + base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func defaultAlias(userID string) string {
	value := strings.TrimPrefix(userID, "usr_")
	if len(value) > 8 {
		value = value[:8]
	}
	return "account-" + strings.ToLower(value)
}

func validAlias(value string) bool {
	if len(value) < 1 || len(value) > 40 {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._-", character)) {
			return false
		}
	}
	return true
}

type Manager struct {
	Profiles *FileStore
	Tokens   deviceidentity.Store
}

type rawCredentialReader interface{ RawGet(string) ([]byte, error) }

func readStoredCredential(store deviceidentity.Store, profileID string) ([]byte, error) {
	if raw, ok := store.(rawCredentialReader); ok {
		return raw.RawGet(profileID)
	}
	return store.Get(profileID)
}

type storedCredential struct {
	Version          int       `json:"version"`
	AccessToken      string    `json:"accessToken"`
	RefreshToken     string    `json:"refreshToken"`
	RefreshExpiresAt time.Time `json:"refreshExpiresAt"`
}

func encodeCredential(accessToken, refreshToken string, refreshExpiresAt time.Time) ([]byte, error) {
	if len(accessToken) != 43 || len(refreshToken) != 43 || refreshExpiresAt.IsZero() {
		return nil, errors.New("session credential is invalid")
	}
	return json.Marshal(storedCredential{Version: 1, AccessToken: accessToken,
		RefreshToken: refreshToken, RefreshExpiresAt: refreshExpiresAt.UTC()})
}

func decodeCredential(data []byte) (storedCredential, error) {
	if len(data) == 43 {
		return storedCredential{Version: 0, AccessToken: string(data)}, nil
	}
	var credential storedCredential
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credential); err != nil || credential.Version != 1 ||
		len(credential.AccessToken) != 43 || len(credential.RefreshToken) != 43 || credential.RefreshExpiresAt.IsZero() {
		return storedCredential{}, errors.New("session credential is invalid")
	}
	return credential, nil
}

func (m Manager) StoreSession(server, provider, alias, token, userID, organizationID string, expiresAt, now time.Time) (Profile, error) {
	if len(token) != 43 {
		return Profile{}, errors.New("session token is invalid")
	}
	return m.storeSession(server, provider, alias, []byte(token), userID, organizationID, expiresAt, now)
}

func (m Manager) StoreRefreshableSession(server, provider, alias, accessToken, refreshToken, userID, organizationID string, expiresAt, refreshExpiresAt, now time.Time) (Profile, error) {
	credential, err := encodeCredential(accessToken, refreshToken, refreshExpiresAt)
	if err != nil {
		return Profile{}, err
	}
	return m.storeSession(server, provider, alias, credential, userID, organizationID, expiresAt, now)
}

func (m Manager) storeSession(server, provider, alias string, credential []byte, userID, organizationID string, expiresAt, now time.Time) (Profile, error) {
	// Lock before reading either metadata or credentials, and retain ownership
	// through rollback. Otherwise a failed login can restore a logged-out token.
	unlock, err := m.Profiles.lockSession()
	if err != nil {
		return Profile{}, err
	}
	defer unlock()
	return m.storeSessionUnlocked(server, provider, alias, credential, userID, organizationID, expiresAt, now)
}
func (m Manager) storeSessionUnlocked(server, provider, alias string, credential []byte, userID, organizationID string, expiresAt, now time.Time) (Profile, error) {
	document, err := m.Profiles.loadUnlocked()
	if err != nil {
		return Profile{}, err
	}
	var existing *Profile
	for index := range document.Profiles {
		if document.Profiles[index].Server == server && document.Profiles[index].UserID == userID {
			existing = &document.Profiles[index]
			break
		}
	}
	profileID := ""
	if existing != nil {
		profileID = existing.ID
	} else if profileID, err = randomProfileID(m.Profiles.random); err != nil {
		return Profile{}, err
	}
	previous, previousErr := readStoredCredential(m.Tokens, profileID)
	if previousErr != nil && !errors.Is(previousErr, deviceidentity.ErrNotFound) {
		return Profile{}, fmt.Errorf("read existing account credential: %w", previousErr)
	}
	if err := m.Tokens.Set(profileID, credential); err != nil {
		return Profile{}, fmt.Errorf("store account credential: %w", err)
	}
	profile, err := m.Profiles.upsertUnlocked(profileID, server, provider, alias, userID, organizationID, expiresAt, now)
	if err == nil {
		return profile, nil
	}
	if previousErr == nil {
		_ = m.Tokens.Set(profileID, previous)
	} else {
		_ = m.Tokens.Delete(profileID)
	}
	return Profile{}, err
}

func (s *FileStore) UpdateExpiry(profileID string, expiresAt, now time.Time) (Profile, error) {
	unlock, err := s.lockSession()
	if err != nil {
		return Profile{}, err
	}
	defer unlock()
	return s.updateExpiryUnlocked(profileID, expiresAt, now)
}

func (s *FileStore) updateExpiryUnlocked(profileID string, expiresAt, now time.Time) (Profile, error) {
	document, err := s.loadUnlocked()
	if err != nil {
		return Profile{}, err
	}
	for index := range document.Profiles {
		if document.Profiles[index].ID == profileID {
			document.Profiles[index].ExpiresAt = expiresAt.UTC()
			document.Profiles[index].UpdatedAt = now.UTC()
			if err := s.saveUnlocked(document); err != nil {
				return Profile{}, err
			}
			return document.Profiles[index], nil
		}
	}
	return Profile{}, ErrAccountNotFound
}

// lockSession serializes all profile mutations and session transactions across
// CLI processes. Always acquire it before any credential-store lock; callers
// holding it must use the unlocked helpers and raw credential reads.
// Keep the existing lock path: profile metadata shares one document, and older
// CLI processes already use this lock during refresh.
func (s *FileStore) lockSession() (func(), error) {
	return lockProfileSession(s.path)
}

// LockRegistration shares login/refresh/logout's cross-process transaction.
// With an expected owner it reads current metadata without legacy migration or
// repair. A caller must release it before invoking another session transaction.
// A nil owner permits forgetting registration after profile removal.
func (s *FileStore) LockRegistration(expected *Profile) (func(), error) {
	unlock, err := s.lockSession()
	if err != nil {
		return nil, err
	}
	if expected == nil {
		return unlock, nil
	}
	doc, legacy, err := s.readDocument()
	if err == nil && !legacy {
		for _, p := range doc.Profiles {
			if p.ID == expected.ID && p.Server == expected.Server && p.UserID == expected.UserID && p.OrganizationID == expected.OrganizationID {
				return unlock, nil
			}
		}
	}
	unlock()
	return nil, ErrLoginChanged
}

type RefreshingStore struct {
	Profiles *FileStore
	Base     deviceidentity.Store
	Login    *LoginService
	Now      func() time.Time
	mu       sync.Mutex
}

func NewRefreshingStore(profiles *FileStore, base deviceidentity.Store, login *LoginService) *RefreshingStore {
	return &RefreshingStore{Profiles: profiles, Base: base, Login: login, Now: time.Now}
}

func (s *RefreshingStore) Get(profileID string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.Profiles.lockSession()
	if err != nil {
		return nil, err
	}
	defer unlock()
	data, err := s.Base.Get(profileID)
	if err != nil {
		return nil, err
	}
	credential, err := decodeCredential(data)
	if err != nil {
		return nil, err
	}
	profile, err := s.Profiles.resolveUnlocked(profileID)
	if err != nil {
		return nil, err
	}
	now := s.Now().UTC()
	if credential.Version == 0 || profile.ExpiresAt.After(now.Add(5*time.Minute)) {
		return []byte(credential.AccessToken), nil
	}
	if !credential.RefreshExpiresAt.After(now) {
		return nil, ErrSessionRefreshExpired
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	refreshed, err := s.Login.Refresh(ctx, profile.Server, credential.RefreshToken)
	if err != nil {
		return nil, err
	}
	if refreshed.UserID != profile.UserID || refreshed.OrganizationID != profile.OrganizationID {
		return nil, ErrSessionRefreshRejected
	}
	encoded, err := encodeCredential(refreshed.AccessToken, refreshed.RefreshToken, refreshed.RefreshExpiresAt)
	if err != nil {
		return nil, err
	}
	if err := s.Base.Set(profileID, encoded); err != nil {
		return nil, err
	}
	if _, err := s.Profiles.updateExpiryUnlocked(profileID, refreshed.ExpiresAt, now); err != nil {
		// The server has consumed the old refresh token. Rolling back the
		// Keychain value would replay that token and revoke a healthy family.
		// Keep the newly issued pair even when non-secret metadata cannot save.
		return nil, ErrSessionMetadataUnavailable
	}
	return []byte(refreshed.AccessToken), nil
}

func (s *RefreshingStore) Set(key string, value []byte) error { return s.Base.Set(key, value) }
func (s *RefreshingStore) Delete(key string) error            { return s.Base.Delete(key) }
func (s *RefreshingStore) RawGet(key string) ([]byte, error)  { return s.Base.Get(key) }
func (s *RefreshingStore) Protection() string                 { return s.Base.Protection() }
