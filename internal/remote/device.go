// Package remote coordinates authenticated CLI devices without handling vault plaintext.
package remote

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/endpointpolicy"
)

const maximumResponse = 64 << 10

// A device page contains up to 100 records, each with a 64-scalar name, two
// 87-character public keys, identifiers and timestamps, plus a 512-scalar cursor.
// Allow 4 KiB per record for JSON escaping (up to 12 bytes per name scalar) and
// round up for the page envelope and cursor. Single-device responses retain the
// smaller control-plane limit.
const maximumDeviceListResponse = 512 << 10

var (
	ErrNotRegistered   = errors.New("CLI device is not registered")
	ErrSessionExpired  = errors.New("account session is expired")
	ErrRemoteRejected  = errors.New("remote device request was rejected")
	ErrInvalidResponse = errors.New("remote device response is invalid")
)

type Rejection struct {
	StatusCode int
	Code       string
	RetryAfter time.Duration
}

func (r *Rejection) Error() string {
	return fmt.Sprintf("remote request rejected with HTTP %d", r.StatusCode)
}
func (r *Rejection) Unwrap() error { return ErrRemoteRejected }

type Device struct {
	ID             string     `json:"id"`
	OrganizationID string     `json:"organizationId"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`
	TrustState     string     `json:"trustState"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastSeenAt     *time.Time `json:"lastSeenAt"`
}

type receivedDevice struct {
	Device
	EncryptionPublicKey []byte
	SigningPublicKey    []byte
}

type deviceResponse struct {
	ID                  string     `json:"id"`
	OrganizationID      string     `json:"organizationId"`
	Name                string     `json:"name"`
	Kind                string     `json:"kind"`
	TrustState          string     `json:"trustState"`
	EncryptionPublicKey string     `json:"encryptionPublicKey"`
	SigningPublicKey    string     `json:"signingPublicKey"`
	CreatedAt           time.Time  `json:"createdAt"`
	LastSeenAt          *time.Time `json:"lastSeenAt"`
}

type Registration struct {
	Version                  int       `json:"version"`
	ProfileID                string    `json:"profileId"`
	DeviceID                 string    `json:"deviceId"`
	IdempotencyKey           string    `json:"idempotencyKey"`
	RevocationIdempotencyKey string    `json:"revocationIdempotencyKey,omitempty"`
	RegisteredAt             time.Time `json:"registeredAt"`
}

type HTTPClient interface {
	Do(*http.Request) (*http.Response, error)
}

type Service struct {
	http             HTTPClient
	state            deviceidentity.Store
	random           io.Reader
	now              func() time.Time
	lockRegistration func(*account.Profile) (func(), error)
}

func NewService(profiles *account.FileStore, state deviceidentity.Store) *Service {
	return &Service{
		http: endpointpolicy.Guard(&http.Client{Timeout: 20 * time.Second}), state: state,
		random: rand.Reader, now: time.Now,
		lockRegistration: profiles.LockRegistration,
	}
}

func NewServiceForTest(httpClient HTTPClient, state deviceidentity.Store, random io.Reader, now func() time.Time) *Service {
	var mu sync.Mutex
	return &Service{http: endpointpolicy.Guard(httpClient), state: state, random: random, now: now,
		lockRegistration: func(*account.Profile) (func(), error) { mu.Lock(); return mu.Unlock, nil }}
}

// Rebind attaches a fresh native session to an already enrolled local device.
// OAuth sessions are intentionally issued without a device binding; the existing
// capability is required; this path never invokes registration or mutates it.
func (s *Service) Rebind(ctx context.Context, profile account.Profile, accessToken string, identity deviceidentity.PublicIdentity) (Device, error) {
	unlock, err := s.lockRegistration(&profile)
	if err != nil {
		return Device{}, err
	}
	defer unlock()
	owner, err := s.CaptureRebind(profile, identity)
	if err != nil {
		return Device{}, err
	}
	return s.RebindCaptured(ctx, profile, accessToken, owner)
}

func (s *Service) Register(ctx context.Context, profile account.Profile, accessToken string, identity deviceidentity.PublicIdentity, name string) (Device, error) {
	unlock, err := s.lockRegistration(&profile)
	if err != nil {
		return Device{}, err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return Device{}, err
	}
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return Device{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 64 || len(identity.EncryptionPublicKey) != 65 || len(identity.SigningPublicKey) != 65 {
		return Device{}, ErrRemoteRejected
	}
	registration, err := s.loadRegistration(profile.ID)
	if errors.Is(err, ErrNotRegistered) {
		registration = Registration{Version: 1, ProfileID: profile.ID}
		registration.IdempotencyKey, err = randomToken(s.random)
	}
	if err != nil && !errors.Is(err, ErrNotRegistered) {
		return Device{}, err
	}
	body, err := json.Marshal(map[string]string{
		"name": name, "kind": "cli",
		"encryptionPublicKey": base64.RawURLEncoding.EncodeToString(identity.EncryptionPublicKey),
		"signingPublicKey":    base64.RawURLEncoding.EncodeToString(identity.SigningPublicKey),
	})
	if err != nil {
		return Device{}, ErrRemoteRejected
	}
	endpoint, err := endpoint(profile.Server, "/v1/organizations/"+profile.OrganizationID+"/devices")
	if err != nil {
		return Device{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return Device{}, ErrRemoteRejected
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", registration.IdempotencyKey)
	setClientPlatform(request, runtime.GOOS)
	received, err := s.send(request)
	if err != nil {
		return Device{}, err
	}
	device := received.Device
	if device.OrganizationID != profile.OrganizationID || device.Kind != "cli" {
		return Device{}, ErrInvalidResponse
	}
	if !bytes.Equal(received.EncryptionPublicKey, identity.EncryptionPublicKey) ||
		!bytes.Equal(received.SigningPublicKey, identity.SigningPublicKey) {
		return Device{}, ErrInvalidResponse
	}
	registration.DeviceID = device.ID
	registration.RegisteredAt = s.now().UTC()
	encoded, err := json.Marshal(registration)
	if err != nil || s.state.Set(stateAccount(profile.ID), encoded) != nil {
		return Device{}, errors.New("store remote device registration")
	}
	return device, nil
}

// setClientPlatform tells the service which operating system this CLI runs on, so
// the owner's apps can show it. Servers that don't know the header ignore it.
func setClientPlatform(request *http.Request, goos string) {
	switch goos {
	case "darwin":
		request.Header.Set("C6S-Client-Platform", "macos")
	case "linux", "windows":
		request.Header.Set("C6S-Client-Platform", goos)
	}
}

func (s *Service) List(ctx context.Context, profile account.Profile, accessToken string) ([]Device, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return nil, err
	}
	var result []Device
	cursor := ""
	for page := 0; page < 10; page++ {
		path := "/v1/organizations/" + profile.OrganizationID + "/devices"
		endpointValue, err := endpoint(profile.Server, path)
		if err != nil {
			return nil, err
		}
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpointValue, nil)
		query := request.URL.Query()
		query.Set("page_size", "100")
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request.URL.RawQuery = query.Encode()
		request.Header.Set("Authorization", "Bearer "+accessToken)
		request.Header.Set("Accept", "application/json")
		response, err := s.http.Do(request)
		if err != nil {
			return nil, fmt.Errorf("remote device request: %w", err)
		}
		var body struct {
			Items      []deviceResponse `json:"items"`
			NextCursor *string          `json:"nextCursor"`
		}
		maximumBytes := maximumDeviceListResponse
		if response.StatusCode < 200 || response.StatusCode > 299 {
			maximumBytes = maximumResponse
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, int64(maximumBytes)+1))
		response.Body.Close()
		if response.StatusCode == http.StatusUnauthorized {
			return nil, ErrSessionExpired
		}
		if response.StatusCode < 200 || response.StatusCode > 299 {
			return nil, &Rejection{StatusCode: response.StatusCode}
		}
		if readErr != nil || len(data) > maximumBytes || json.Unmarshal(data, &body) != nil || len(body.Items) > 100 {
			return nil, ErrInvalidResponse
		}
		for _, value := range body.Items {
			device := Device{ID: value.ID, OrganizationID: value.OrganizationID, Name: value.Name, Kind: value.Kind, TrustState: value.TrustState, CreatedAt: value.CreatedAt, LastSeenAt: value.LastSeenAt}
			_, encryptionValid := decodeP256PublicKey(value.EncryptionPublicKey)
			_, signingValid := decodeP256PublicKey(value.SigningPublicKey)
			if !validListedDevice(device, profile.OrganizationID) || !encryptionValid || !signingValid {
				return nil, ErrInvalidResponse
			}
			result = append(result, device)
		}
		if body.NextCursor == nil {
			return result, nil
		}
		cursor = *body.NextCursor
		if cursor == "" {
			return nil, ErrInvalidResponse
		}
	}
	return nil, ErrInvalidResponse
}

func (s *Service) Rename(ctx context.Context, profile account.Profile, accessToken, deviceID, name string) (Device, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return Device{}, err
	}
	name = strings.TrimSpace(name)
	if !validIdentifier(deviceID, "dev_") || name == "" || len([]rune(name)) > 64 {
		return Device{}, ErrRemoteRejected
	}
	body, _ := json.Marshal(map[string]string{"name": name})
	endpointValue, err := endpoint(profile.Server, "/v1/organizations/"+profile.OrganizationID+"/devices/"+deviceID)
	if err != nil {
		return Device{}, err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodPatch, endpointValue, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	received, err := s.send(request)
	if err != nil {
		return Device{}, err
	}
	device := received.Device
	if device.ID != deviceID || device.OrganizationID != profile.OrganizationID || device.Name != name || !validListedDevice(device, profile.OrganizationID) {
		return Device{}, ErrInvalidResponse
	}
	return device, nil
}

// A kind that this version does not know is listed as it is. It gives the device no right here.
var listedDeviceKind = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func validListedDevice(device Device, organizationID string) bool {
	return validIdentifier(device.ID, "dev_") && device.OrganizationID == organizationID && device.Name != "" && len([]rune(device.Name)) <= 64 &&
		listedDeviceKind.MatchString(device.Kind) &&
		(device.TrustState == "pending" || device.TrustState == "trusted" || device.TrustState == "revoked") && !device.CreatedAt.IsZero()
}

func (s *Service) Status(ctx context.Context, profile account.Profile, accessToken string) (Device, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return Device{}, err
	}
	registration, err := s.loadRegistration(profile.ID)
	if err != nil {
		return Device{}, err
	}
	endpoint, err := endpoint(profile.Server, "/v1/organizations/"+profile.OrganizationID+"/devices/"+registration.DeviceID)
	if err != nil {
		return Device{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Device{}, ErrRemoteRejected
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Accept", "application/json")
	received, err := s.send(request)
	if err != nil {
		return Device{}, err
	}
	device := received.Device
	if device.ID != registration.DeviceID || device.OrganizationID != profile.OrganizationID || device.Kind != "cli" {
		return Device{}, ErrInvalidResponse
	}
	return device, nil
}

// Revoke invalidates the enrolled CLI device remotely. Its idempotency key is
// persisted before the request so a retry after an ambiguous network failure is
// the same logical mutation.
func (s *Service) Revoke(ctx context.Context, profile account.Profile, accessToken string) (string, error) {
	unlock, err := s.lockRegistration(&profile)
	if err != nil {
		return "", err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return "", err
	}
	registration, err := s.loadRegistration(profile.ID)
	if err != nil {
		return "", err
	}
	if registration.DeviceID == "" {
		return "", ErrNotRegistered
	}
	if registration.RevocationIdempotencyKey == "" {
		registration.RevocationIdempotencyKey, err = randomToken(s.random)
		if err != nil {
			return "", err
		}
		encoded, encodeErr := json.Marshal(registration)
		if encodeErr != nil || s.state.Set(stateAccount(profile.ID), encoded) != nil {
			return "", errors.New("store remote device revocation")
		}
	}
	endpointValue, err := endpoint(profile.Server, "/v1/organizations/"+profile.OrganizationID+"/devices/"+registration.DeviceID)
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpointValue, nil)
	if err != nil {
		return "", ErrRemoteRejected
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Idempotency-Key", registration.RevocationIdempotencyKey)
	response, err := s.http.Do(request)
	if err != nil {
		return "", fmt.Errorf("remote device request: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maximumResponse))
	if response.StatusCode == http.StatusUnauthorized {
		return "", ErrSessionExpired
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return "", &Rejection{StatusCode: response.StatusCode}
	}
	return registration.DeviceID, nil
}

// Forget removes only the selected profile's remote-device registration.
func (s *Service) Forget(profileID string) error {
	if strings.TrimSpace(profileID) == "" {
		return errors.New("remote device profile is invalid")
	}
	unlock, err := s.lockRegistration(nil)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.state.Delete(stateAccount(profileID)); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
		return errors.New("remove remote device registration")
	}
	return nil
}

func (s *Service) send(request *http.Request) (receivedDevice, error) {
	return s.sendExact(request, 0)
}
func (s *Service) sendExact(request *http.Request, want int) (receivedDevice, error) {
	response, err := s.http.Do(request)
	if err != nil {
		return receivedDevice{}, fmt.Errorf("remote device request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		return receivedDevice{}, ErrSessionExpired
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maximumResponse))
		return receivedDevice{}, &Rejection{StatusCode: response.StatusCode}
	}
	if want != 0 {
		media, _, e := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if response.StatusCode != want || e != nil || media != "application/json" {
			return receivedDevice{}, ErrInvalidResponse
		}
	}
	var responseDevice deviceResponse
	var reader io.Reader = io.LimitReader(response.Body, maximumResponse+1)
	if want != 0 {
		raw, e := io.ReadAll(reader)
		if e != nil || len(raw) > maximumResponse {
			return receivedDevice{}, ErrInvalidResponse
		}
		reader = bytes.NewReader(raw)
	}
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&responseDevice); err != nil {
		return receivedDevice{}, ErrInvalidResponse
	}
	if want != 0 {
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return receivedDevice{}, ErrInvalidResponse
		}
	}
	device := Device{
		ID: responseDevice.ID, OrganizationID: responseDevice.OrganizationID, Name: responseDevice.Name,
		Kind: responseDevice.Kind, TrustState: responseDevice.TrustState,
		CreatedAt: responseDevice.CreatedAt, LastSeenAt: responseDevice.LastSeenAt,
	}
	encryptionKey, encryptionValid := decodeP256PublicKey(responseDevice.EncryptionPublicKey)
	signingKey, signingValid := decodeP256PublicKey(responseDevice.SigningPublicKey)
	if !validListedDevice(device, device.OrganizationID) || !encryptionValid || !signingValid {
		return receivedDevice{}, ErrInvalidResponse
	}
	return receivedDevice{Device: device, EncryptionPublicKey: encryptionKey, SigningPublicKey: signingKey}, nil
}

func decodeP256PublicKey(value string) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 65 || decoded[0] != 4 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, false
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), decoded)
	return decoded, x != nil && y != nil
}

func (s *Service) loadRegistration(profileID string) (Registration, error) {
	value, err := s.state.Get(stateAccount(profileID))
	if errors.Is(err, deviceidentity.ErrNotFound) {
		return Registration{}, ErrNotRegistered
	}
	if err != nil {
		return Registration{}, errors.New("read remote device registration")
	}
	var registration Registration
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&registration) != nil || registration.Version != 1 || registration.ProfileID != profileID ||
		(registration.DeviceID != "" && !validIdentifier(registration.DeviceID, "dev_")) || registration.IdempotencyKey == "" {
		return Registration{}, errors.New("remote device registration is invalid")
	}
	return registration, nil
}

func validateInputs(profile account.Profile, accessToken string, now time.Time) error {
	if profile.ID == "" || !validIdentifier(profile.OrganizationID, "org_") || len(accessToken) != 43 || now.After(profile.ExpiresAt) {
		return ErrSessionExpired
	}
	return nil
}

func endpoint(origin, path string) (string, error) {
	transport, transportErr := endpointpolicy.Transport(origin)
	if transportErr != nil {
		return "", ErrRemoteRejected
	}
	origin = transport
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", ErrRemoteRejected
	}
	parsed.Path = path
	return parsed.String(), nil
}

func validIdentifier(value, prefix string) bool {
	if len(value) != len(prefix)+26 || !strings.HasPrefix(value, prefix) {
		return false
	}
	for _, character := range value[len(prefix):] {
		if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", character) {
			return false
		}
	}
	return true
}

func stateAccount(profileID string) string { return "remote-device-v1:" + profileID }

func randomToken(random io.Reader) (string, error) {
	value := make([]byte, 32)
	if _, err := io.ReadFull(random, value); err != nil {
		return "", errors.New("generate remote device idempotency key")
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
