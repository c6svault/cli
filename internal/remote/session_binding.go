package remote

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
)

// RetainedBinding is an in-memory read-only ownership snapshot, captured before
// browser login. Its protected capability is deliberately not serializable.
type RetainedBinding struct {
	profile      account.Profile
	identity     deviceidentity.PublicIdentity
	registration Registration
	raw          []byte
}

func (s *Service) CaptureRebind(profile account.Profile, identity deviceidentity.PublicIdentity) (RetainedBinding, error) {
	var empty RetainedBinding
	if !validPublicIdentity(identity) {
		return empty, ErrInvalidResponse
	}
	raw, e := s.state.Get(stateAccount(profile.ID))
	if errors.Is(e, deviceidentity.ErrNotFound) {
		return empty, ErrNotRegistered
	}
	if e != nil {
		return empty, ErrRemoteRejected
	}
	if strictRegistration(raw) != nil {
		return empty, ErrInvalidResponse
	}
	var r Registration
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.Version != 1 || r.ProfileID != profile.ID || !validIdentifier(r.DeviceID, "dev_") {
		return empty, ErrInvalidResponse
	}
	key, e := base64.RawURLEncoding.Strict().DecodeString(r.IdempotencyKey)
	if e != nil || len(key) != 32 || len(r.IdempotencyKey) != 43 || base64.RawURLEncoding.EncodeToString(key) != r.IdempotencyKey {
		return empty, ErrInvalidResponse
	}
	return RetainedBinding{profile: profile, identity: deviceidentity.PublicIdentity{EncryptionPublicKey: append([]byte(nil), identity.EncryptionPublicKey...), SigningPublicKey: append([]byte(nil), identity.SigningPublicKey...)}, registration: r, raw: append([]byte(nil), raw...)}, nil
}
func strictRegistration(raw []byte) error {
	if len(raw) == 0 || len(raw) > maximumResponse {
		return ErrInvalidResponse
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return ErrInvalidResponse
	}
	seen := map[string]bool{}
	allowed := map[string]bool{"version": true, "profileId": true, "deviceId": true, "idempotencyKey": true, "revocationIdempotencyKey": true, "registeredAt": true}
	for d.More() {
		t, e := d.Token()
		k, ok := t.(string)
		if e != nil || !ok || seen[k] || !allowed[k] {
			return ErrInvalidResponse
		}
		seen[k] = true
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return ErrInvalidResponse
		}
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') {
		return ErrInvalidResponse
	}
	if _, e = d.Token(); e != io.EOF {
		return ErrInvalidResponse
	}
	return nil
}
func validPublicIdentity(identity deviceidentity.PublicIdentity) bool {
	for _, b := range [][]byte{identity.EncryptionPublicKey, identity.SigningPublicKey} {
		if len(b) != 65 || b[0] != 4 {
			return false
		}
		x, y := elliptic.Unmarshal(elliptic.P256(), b)
		if x == nil || y == nil {
			return false
		}
	}
	return true
}
func (s *Service) bindingCurrent(owner RetainedBinding) bool {
	raw, e := s.state.Get(stateAccount(owner.profile.ID))
	return e == nil && bytes.Equal(raw, owner.raw)
}

// RebindCaptured runs inside Manager.AdoptLogin's session lock, which remains
// held through token commit. Register/Revoke/Forget acquire that same lock.
// Do not reacquire it here: the transaction is deliberately non-reentrant.
func (s *Service) RebindCaptured(ctx context.Context, profile account.Profile, accessToken string, owner RetainedBinding) (Device, error) {
	if validateInputs(profile, accessToken, s.now()) != nil {
		return Device{}, ErrSessionExpired
	}
	if owner.profile.ID != profile.ID || owner.profile.Server != profile.Server || owner.profile.UserID != profile.UserID || owner.profile.OrganizationID != profile.OrganizationID || len(owner.raw) == 0 || !s.bindingCurrent(owner) {
		return Device{}, ErrInvalidResponse
	}
	current, e := NewAccountServiceForTest(s.http, s.now).Current(ctx, profile, accessToken)
	if e != nil {
		return Device{}, e
	}
	if current.ID != profile.UserID || current.PersonalOrganizationID != profile.OrganizationID {
		return Device{}, ErrInvalidResponse
	}
	path := "/v1/organizations/" + profile.OrganizationID + "/devices/" + owner.registration.DeviceID
	target, e := endpoint(profile.Server, path)
	if e != nil {
		return Device{}, e
	}
	get, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	get.Header.Set("Authorization", "Bearer "+accessToken)
	get.Header.Set("Accept", "application/json")
	before, e := s.sendExact(get, http.StatusOK)
	if e != nil {
		return Device{}, e
	}
	if !matchesBinding(before, profile, owner) || !s.bindingCurrent(owner) {
		return Device{}, ErrInvalidResponse
	}
	body, _ := json.Marshal(map[string]string{"encryptionPublicKey": base64.RawURLEncoding.EncodeToString(owner.identity.EncryptionPublicKey), "signingPublicKey": base64.RawURLEncoding.EncodeToString(owner.identity.SigningPublicKey)})
	target, e = endpoint(profile.Server, path+"/session-binding")
	if e != nil {
		return Device{}, e
	}
	post, _ := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	post.Header.Set("Authorization", "Bearer "+accessToken)
	post.Header.Set("Accept", "application/json")
	post.Header.Set("Content-Type", "application/json")
	post.Header.Set("Idempotency-Key", owner.registration.IdempotencyKey)
	setClientPlatform(post, runtime.GOOS)
	after, e := s.sendExact(post, http.StatusOK)
	if e != nil {
		return Device{}, e
	}
	if ctx.Err() != nil || !matchesBinding(after, profile, owner) || !sameBindingDevice(before.Device, after.Device) || !s.bindingCurrent(owner) {
		return Device{}, ErrInvalidResponse
	}
	return after.Device, nil
}
func matchesBinding(d receivedDevice, p account.Profile, o RetainedBinding) bool {
	return d.ID == o.registration.DeviceID && d.OrganizationID == p.OrganizationID && d.Kind == "cli" && (d.TrustState == "trusted" || d.TrustState == "pending") && bytes.Equal(d.EncryptionPublicKey, o.identity.EncryptionPublicKey) && bytes.Equal(d.SigningPublicKey, o.identity.SigningPublicKey)
}
func sameBindingDevice(a, b Device) bool {
	return a.ID == b.ID && a.OrganizationID == b.OrganizationID && a.Kind == b.Kind && a.Name == b.Name && a.TrustState == b.TrustState && a.CreatedAt.Equal(b.CreatedAt) && sameTime(a.LastSeenAt, b.LastSeenAt)
}
func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}
