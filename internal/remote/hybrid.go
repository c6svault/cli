package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/hybriddevice"
	"github.com/c6svault/cli/internal/sealedresult"
)

const (
	formatOriginal = 1
	// formatSealedFields is RFC 0025: a new vault root and one post-quantum key for all values.
	formatSealedFields = 2

	hybridCheckInterval = 24 * time.Hour
)

// ErrHybridKeysLost means that the server knows other post-quantum keys for this CLI.
var ErrHybridKeysLost = errors.New("this CLI lost its post-quantum keys; run `c6s device revoke --yes`, sign in and enroll it again")

// HybridIdentity keeps the private keys inside the device identity service.
type HybridIdentity interface {
	PublicIdentity() (deviceidentity.PublicIdentity, error)
	Sign([]byte) ([]byte, error)
	SetupHybrid() (deviceidentity.HybridPublicIdentity, error)
	SignHybridEnrolment([]byte) ([]byte, error)
	OpenHybridBundle(hybriddevice.Delivery, hybriddevice.Recipient, hybriddevice.Approver, []byte) ([]byte, bool, error)
}

// WithIdentity lets the service enroll post-quantum keys and follow a conversion of the vault.
// Both do nothing while the server has them off.
func (s *VaultService) WithIdentity(identity HybridIdentity) *VaultService {
	s.identity = identity
	return s
}

// hybridState is stored beside the bundle. It belongs to one device registration.
type hybridState struct {
	DeviceID  string    `json:"deviceId"`
	Enrolled  bool      `json:"enrolled,omitempty"`
	CheckedAt time.Time `json:"checkedAt,omitzero"`
	// Format is that of the vault whose keys this CLI holds.
	Format int `json:"format"`
	// Conversion recognizes the bundle that follows a conversion. It opens nothing.
	Conversion []byte `json:"conversion,omitempty"`
	// Generation is that of the keys in the bundle (RFC 0039), and absent for the first.
	Generation int `json:"generation,omitempty"`
}

func hybridStateAccount(profileID string) string { return "remote-hybrid-v1:" + profileID }

func (s *VaultService) loadHybridState(profileID, deviceID string) (hybridState, error) {
	return loadHybridState(s.rootKeys, profileID, deviceID)
}

func loadHybridState(store deviceidentity.Store, profileID, deviceID string) (hybridState, error) {
	fresh := hybridState{DeviceID: deviceID, Format: formatOriginal, Generation: 1}
	raw, err := store.Get(hybridStateAccount(profileID))
	if errors.Is(err, deviceidentity.ErrNotFound) {
		return fresh, nil
	}
	if err != nil {
		return hybridState{}, err
	}
	var state hybridState
	if json.Unmarshal(raw, &state) != nil || (state.Format != formatOriginal && state.Format != formatSealedFields) || state.Generation < 0 {
		return hybridState{}, errors.New("read post-quantum vault state")
	}
	if state.DeviceID != deviceID {
		return fresh, nil
	}
	state.Generation = max(state.Generation, 1)
	return state, nil
}

func (s *VaultService) saveHybridState(profileID string, state hybridState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return s.rootKeys.Set(hybridStateAccount(profileID), raw)
}

// Converted reports whether this CLI holds the keys of a converted vault.
func (s *VaultService) Converted(profileID string) (bool, error) {
	connection, err := s.Status(profileID)
	if err != nil || !connection.Connected {
		return false, err
	}
	state, err := s.loadHybridState(profileID, connection.DeviceID)
	return state.Format == formatSealedFields, err
}

// rememberConversionValue runs before this CLI enrolls: a conversion includes only enrolled
// devices and deletes everything else that could prove that the new keys are the owner's.
func (s *VaultService) rememberConversionValue(profile account.Profile, vaultID, deviceID string, state *hybridState) error {
	if state.Format != formatOriginal || state.Conversion != nil {
		return nil
	}
	bundle, err := loadBundle(s.rootKeys, profile.ID, profile.OrganizationID, vaultID, deviceID)
	if errors.Is(err, ErrNotRegistered) {
		return nil
	}
	if err != nil {
		return err
	}
	if state.Conversion, err = hybriddevice.ConversionValue(bundle.ChannelKey); err != nil {
		return err
	}
	return s.saveHybridState(profile.ID, *state)
}

type hybridKeysWire struct {
	DeviceID            string    `json:"deviceId,omitempty"`
	Algorithm           string    `json:"algorithm,omitempty"`
	EncryptionPublicKey string    `json:"encryptionPublicKey"`
	MLDSAPublicKey      string    `json:"mldsa65PublicKey"`
	IssuedAt            time.Time `json:"issuedAt"`
	P256Signature       string    `json:"p256Signature"`
	MLDSASignature      string    `json:"mldsa65Signature"`
}

func (w hybridKeysWire) enrolment(deviceID string) (hybriddevice.Enrolment, error) {
	issuedAt, ok := wholeSeconds(w.IssuedAt)
	encryption, e1 := decode(w.EncryptionPublicKey)
	signing, e2 := decode(w.MLDSAPublicKey)
	classical, e3 := decode(w.P256Signature)
	postQuantum, e4 := decode(w.MLDSASignature)
	if errors.Join(e1, e2, e3, e4) != nil || !ok || w.DeviceID != deviceID || w.Algorithm != hybriddevice.Algorithm {
		return hybriddevice.Enrolment{}, ErrInvalidResponse
	}
	return hybriddevice.Enrolment{EncryptionPublicKey: encryption, SigningPublicKey: signing, IssuedAt: issuedAt,
		P256Signature: classical, MLDSASignature: postQuantum}, nil
}

func decode(value string) ([]byte, error) { return base64.RawURLEncoding.Strict().DecodeString(value) }

func encode(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }

// The signed value is a whole second, so a fraction can only be a wrong value.
func wholeSeconds(value time.Time) (uint64, bool) {
	return uint64(value.Unix()), value.Unix() > 0 && value.Nanosecond() == 0
}

// EnrolHybridKeys gives this pending or trusted CLI post-quantum keys. It does nothing when the
// server has them off, which it says with 404.
func (s *VaultService) EnrolHybridKeys(ctx context.Context, profile account.Profile, token, deviceID string) error {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return err
	}
	if s.identity == nil || !validIdentifier(deviceID, "dev_") {
		return nil
	}
	state, err := s.loadHybridState(profile.ID, deviceID)
	if err != nil || state.Enrolled {
		return err
	}
	connection, err := s.Status(profile.ID)
	if err == nil && connection.Connected && connection.DeviceID == deviceID {
		err = s.rememberConversionValue(profile, connection.VaultID, deviceID, &state)
	}
	if err != nil {
		return err
	}
	keys, err := s.identity.SetupHybrid()
	if err != nil {
		return err
	}
	identity, err := s.identity.PublicIdentity()
	if err != nil {
		return err
	}
	path := "/v1/organizations/" + profile.OrganizationID + "/devices/" + deviceID + "/hybrid-keys"
	var stored hybridKeysWire
	found, err := s.hybridCall(ctx, profile, token, http.MethodGet, path, nil, &stored)
	if err != nil {
		return err
	}
	if !found {
		enrolment := hybriddevice.Enrolment{EncryptionPublicKey: keys.EncryptionPublicKey, SigningPublicKey: keys.SigningPublicKey, IssuedAt: uint64(s.now().Unix())}
		statement, err := enrolment.Statement(profile.OrganizationID, deviceID, identity.SigningPublicKey)
		if err != nil {
			return err
		}
		if enrolment.P256Signature, err = s.identity.Sign(statement); err != nil {
			return err
		}
		if enrolment.MLDSASignature, err = s.identity.SignHybridEnrolment(statement); err != nil {
			return err
		}
		if found, err = s.hybridCall(ctx, profile, token, http.MethodPut, path, hybridKeysWire{
			EncryptionPublicKey: encode(enrolment.EncryptionPublicKey), MLDSAPublicKey: encode(enrolment.SigningPublicKey),
			IssuedAt: time.Unix(int64(enrolment.IssuedAt), 0).UTC(), P256Signature: encode(enrolment.P256Signature), MLDSASignature: encode(enrolment.MLDSASignature),
		}, &stored); err != nil {
			return err
		}
	}
	if found {
		enrolment, err := stored.enrolment(deviceID)
		if err != nil {
			return err
		}
		if !bytes.Equal(enrolment.EncryptionPublicKey, keys.EncryptionPublicKey) || !bytes.Equal(enrolment.SigningPublicKey, keys.SigningPublicKey) {
			return ErrHybridKeysLost
		}
		if !enrolment.Valid(profile.OrganizationID, deviceID, identity.SigningPublicKey) {
			return ErrInvalidResponse
		}
		state.Enrolled = true
	}
	state.CheckedAt = s.now().UTC()
	return s.saveHybridState(profile.ID, state)
}

// enrolInBackground lets a connected CLI enroll without a command of the owner, because a
// conversion needs every CLI. A failure must not break the command that runs.
func (s *VaultService) enrolInBackground(ctx context.Context, profile account.Profile, token string, connection VaultConnection) {
	if s.identity == nil {
		return
	}
	state, err := s.loadHybridState(profile.ID, connection.DeviceID)
	if err != nil || state.Enrolled || s.now().Sub(state.CheckedAt) < hybridCheckInterval {
		return
	}
	_ = s.EnrolHybridKeys(ctx, profile, token, connection.DeviceID)
}

// openHybridKeys returns false when no post-quantum wrap exists for this CLI. confirmed means
// that a device with the keys from before the conversion or change made it.
func (s *VaultService) openHybridKeys(ctx context.Context, profile account.Profile, token, vaultID string, state hybridState) (bundle []byte, confirmed, found bool, err error) {
	fail := func(err error) ([]byte, bool, bool, error) { return nil, false, false, err }
	var wire struct {
		VaultID          string    `json:"vaultId"`
		DeviceID         string    `json:"deviceId"`
		ApproverDeviceID string    `json:"approverDeviceId"`
		Algorithm        string    `json:"algorithm"`
		EncapsulatedKey  string    `json:"encapsulatedKey"`
		WrappedVaultKey  string    `json:"wrappedVaultKey"`
		ApprovalNonce    string    `json:"approvalNonce"`
		IssuedAt         time.Time `json:"issuedAt"`
		ExpiresAt        time.Time `json:"expiresAt"`
		P256Signature    string    `json:"p256Signature"`
		MLDSASignature   string    `json:"mldsa65Signature"`
	}
	if found, err := s.hybridCall(ctx, profile, token, http.MethodGet, "/v1/vaults/"+vaultID+"/device-key/hybrid", nil, &wire); err != nil || !found {
		return fail(err)
	}
	issuedAt, ok1 := wholeSeconds(wire.IssuedAt)
	expiresAt, ok2 := wholeSeconds(wire.ExpiresAt)
	delivery := hybriddevice.Delivery{IssuedAt: issuedAt, ExpiresAt: expiresAt}
	for _, field := range []struct {
		target *[]byte
		value  string
	}{{&delivery.EncapsulatedKey, wire.EncapsulatedKey}, {&delivery.WrappedBundle, wire.WrappedVaultKey}, {&delivery.ApprovalNonce, wire.ApprovalNonce},
		{&delivery.P256Signature, wire.P256Signature}, {&delivery.MLDSASignature, wire.MLDSASignature}} {
		if *field.target, err = decode(field.value); err != nil {
			return fail(ErrInvalidResponse)
		}
	}
	if !ok1 || !ok2 || wire.VaultID != vaultID || wire.DeviceID != state.DeviceID || wire.Algorithm != hybriddevice.Algorithm || !validIdentifier(wire.ApproverDeviceID, "dev_") {
		return fail(ErrInvalidResponse)
	}
	devicePath := "/v1/organizations/" + profile.OrganizationID + "/devices/" + wire.ApproverDeviceID
	var device deviceResponse
	var keys hybridKeysWire
	for path, target := range map[string]any{devicePath: &device, devicePath + "/hybrid-keys": &keys} {
		if found, err := s.hybridCall(ctx, profile, token, http.MethodGet, path, nil, target); err != nil || !found {
			return fail(errors.Join(err, ErrInvalidResponse))
		}
	}
	signingKey, ok := decodeP256PublicKey(device.SigningPublicKey)
	enrolment, err := keys.enrolment(wire.ApproverDeviceID)
	if err != nil || !ok || device.ID != wire.ApproverDeviceID || device.OrganizationID != profile.OrganizationID || device.Kind == "cli" {
		return fail(ErrInvalidResponse)
	}
	bundle, confirmed, err = s.identity.OpenHybridBundle(delivery, hybriddevice.Recipient{OrganizationID: profile.OrganizationID, VaultID: vaultID, DeviceID: state.DeviceID},
		hybriddevice.Approver{DeviceID: device.ID, P256SigningKey: signingKey, Enrolment: enrolment}, state.Conversion)
	if err != nil || len(bundle) != sealedresult.BundleBytes {
		return fail(errors.New("open approved vault key"))
	}
	return bundle, confirmed, true, nil
}

// receiveHybridKeys stores the bundle of a post-quantum wrap, if there is one.
func (s *VaultService) receiveHybridKeys(ctx context.Context, profile account.Profile, token, vaultID string, state hybridState) (created string, found bool, err error) {
	// Read first: a conversion in between then looks like the original format, and a
	// confirmed replacement below corrects that.
	format, generation, err := s.serverKeys(ctx, profile, token, vaultID)
	if err != nil {
		return "", false, err
	}
	if generation < state.Generation {
		return "", false, ErrInvalidResponse // A server must not lead this CLI back to older keys.
	}
	if state.Format == formatSealedFields {
		// The next keys prove themselves with the present ones.
		held, err := loadBundle(s.rootKeys, profile.ID, profile.OrganizationID, vaultID, state.DeviceID)
		if err != nil {
			return "", false, err
		}
		if state.Conversion, err = hybriddevice.ConversionValue(held.ChannelKey); err != nil {
			return "", false, err
		}
	}
	bundle, confirmed, found, err := s.openHybridKeys(ctx, profile, token, vaultID, state)
	if err != nil || !found {
		return "", false, err
	}
	created, err = s.storeApprovedKey(profile, vaultID, state.DeviceID, bundle, true)
	if errors.Is(err, ErrVaultKeyMismatch) && confirmed && (state.Format == formatOriginal || generation > state.Generation) {
		// A run that stops after this finds an equal bundle the next time and only stores the state.
		format = formatSealedFields
		if err := s.rootKeys.Set(bundleAccount(profile.ID), bundle); err != nil {
			return "", false, errors.New("store approved vault key")
		}
		if err := s.rootKeys.Delete(rootAccount(profile.ID)); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
			return "", false, errors.New("remove the replaced vault key")
		}
		created, err = "", nil
	}
	if err != nil {
		return "", false, err
	}
	state.Format, state.Generation = max(format, state.Format), generation
	return created, true, s.saveHybridState(profile.ID, state)
}

// followKeys takes the new keys of a vault that was converted or got other keys since this CLI
// last looked. It reports false when nothing changed.
func (s *VaultService) followKeys(ctx context.Context, profile account.Profile, token string, connection VaultConnection) (bool, error) {
	if s.identity == nil {
		return false, nil
	}
	state, err := s.loadHybridState(profile.ID, connection.DeviceID)
	if err != nil {
		return false, err
	}
	if format, generation, err := s.serverKeys(ctx, profile, token, connection.VaultID); err != nil || (format <= state.Format && generation <= state.Generation) {
		return false, err
	}
	_, found, err := s.receiveHybridKeys(ctx, profile, token, connection.VaultID, state)
	return found, err
}

// keysChanged reports the answer of the server to a call with the keys of an earlier generation.
func keysChanged(err error) bool {
	rejected, ok := errors.AsType[*Rejection](err)
	return ok && rejected.Code == "key_generation_changed"
}

// withCurrentKeys repeats a call once when the vault has new keys and this CLI could take them.
func withCurrentKeys[T any](ctx context.Context, s *VaultService, profile account.Profile, token string, call func() (T, error)) (T, error) {
	value, err := call()
	if !keysChanged(err) {
		return value, err
	}
	followed, followErr := s.FollowKeys(ctx, profile, token)
	if followErr != nil {
		return value, followErr
	}
	if !followed {
		return value, err
	}
	return call()
}

// FollowKeys takes the vault's new keys, if it has any.
func (s *VaultService) FollowKeys(ctx context.Context, profile account.Profile, token string) (bool, error) {
	connection, err := s.Status(profile.ID)
	if err != nil || !connection.Connected {
		return false, err
	}
	return s.followKeys(ctx, profile, token, connection)
}

// nameKeys tells the server which keys a call works with. Read the generation before the keys:
// then a change in between makes the server refuse the call.
func nameKeys(request *http.Request, generation int) {
	if generation > 1 {
		request.Header.Set("C6S-Key-Generation", strconv.Itoa(generation))
	}
}

// serverKeys returns the vault's format and the generation of its keys. They are the first ones
// on a server without the route.
func (s *VaultService) serverKeys(ctx context.Context, profile account.Profile, token, vaultID string) (format, generation int, err error) {
	var answer struct {
		Format     int  `json:"format"`
		Generation *int `json:"generation"`
	}
	found, err := s.hybridCall(ctx, profile, token, http.MethodGet, "/v1/vaults/"+vaultID+"/secret-format", nil, &answer)
	if err != nil || !found {
		return formatOriginal, 1, err
	}
	generation = 1
	if answer.Generation != nil {
		generation = *answer.Generation
	}
	if (answer.Format != formatOriginal && answer.Format != formatSealedFields) || generation < 1 || (generation > 1 && answer.Format != formatSealedFields) {
		return 0, 0, ErrInvalidResponse
	}
	return answer.Format, generation, nil
}

// hybridCall reports false for 404, which means both that nothing is stored and that the server
// has these routes off.
func (s *VaultService) hybridCall(ctx context.Context, profile account.Profile, token, method, path string, body, target any) (bool, error) {
	url, err := endpoint(profile.Server, path)
	if err != nil {
		return false, err
	}
	var content bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&content).Encode(body); err != nil {
			return false, ErrRemoteRejected
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, url, &content)
	if err != nil {
		return false, ErrRemoteRejected
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	err = s.sendJSON(request, target)
	var rejected *Rejection
	if errors.As(err, &rejected) && rejected.StatusCode == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}
