package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/c6svault/cli/internal/account"
)

type ApprovalSigner interface {
	Sign([]byte) ([]byte, error)
}

type PendingDevice struct {
	Device
	EncryptionPublicKey []byte `json:"-"`
}

type deviceApprovalBody struct {
	ApproverDeviceID string    `json:"approverDeviceId"`
	VaultID          string    `json:"vaultId"`
	EphemeralKey     string    `json:"ephemeralPublicKey"`
	Nonce            string    `json:"nonce"`
	WrappedVaultKey  string    `json:"wrappedVaultKey"`
	ApprovalNonce    string    `json:"approvalNonce"`
	IssuedAt         time.Time `json:"issuedAt"`
	ExpiresAt        time.Time `json:"expiresAt"`
	Signature        string    `json:"signature"`
}

func (s *VaultService) PendingDevice(ctx context.Context, profile account.Profile, accessToken, targetID string) (PendingDevice, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return PendingDevice{}, err
	}
	if !validIdentifier(targetID, "dev_") {
		return PendingDevice{}, ErrRemoteRejected
	}
	endpointValue, err := endpoint(profile.Server, "/v1/organizations/"+profile.OrganizationID+"/devices/"+targetID)
	if err != nil {
		return PendingDevice{}, err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpointValue, nil)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Accept", "application/json")
	var response deviceResponse
	if err := s.sendJSON(request, &response); err != nil {
		return PendingDevice{}, err
	}
	key, encryptionValid := decodeP256PublicKey(response.EncryptionPublicKey)
	_, signingValid := decodeP256PublicKey(response.SigningPublicKey)
	device := Device{
		ID: response.ID, OrganizationID: response.OrganizationID, Name: response.Name,
		Kind: response.Kind, TrustState: response.TrustState, CreatedAt: response.CreatedAt,
		LastSeenAt: response.LastSeenAt,
	}
	if !encryptionValid || !signingValid || !validNativeDevice(device) || device.ID != targetID || device.OrganizationID != profile.OrganizationID ||
		device.TrustState != "pending" {
		return PendingDevice{}, ErrInvalidResponse
	}
	return PendingDevice{Device: device, EncryptionPublicKey: key}, nil
}

func (s *VaultService) ApproveDevice(ctx context.Context, profile account.Profile, accessToken string, approver Device, target PendingDevice, signer ApprovalSigner) (Device, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return Device{}, err
	}
	connection, err := s.Status(profile.ID)
	if err != nil || !connection.Connected || connection.DeviceID != approver.ID ||
		approver.OrganizationID != profile.OrganizationID || approver.Kind != "cli" || approver.TrustState != "trusted" ||
		target.OrganizationID != profile.OrganizationID || target.TrustState != "pending" ||
		!validNativeDeviceKind(target.Kind) || len(target.EncryptionPublicKey) != 65 || signer == nil {
		return Device{}, ErrApprovalRequired
	}
	root, err := s.ownerRoot(profile.ID)
	if err != nil {
		return Device{}, err
	}
	targetKey, err := ecdh.P256().NewPublicKey(target.EncryptionPublicKey)
	if err != nil {
		return Device{}, ErrInvalidResponse
	}
	ephemeral, err := ecdh.P256().GenerateKey(s.random)
	if err != nil {
		return Device{}, errors.New("generate device wrap")
	}
	shared, err := ephemeral.ECDH(targetKey)
	if err != nil {
		return Device{}, errors.New("create device wrap")
	}
	info := "c6s.vault.device-wrap.v1\x00" + profile.OrganizationID + "\x00" + connection.VaultID + "\x00" + target.ID
	key, err := hkdf.Key(sha256.New, shared, nil, info, 32)
	if err != nil {
		return Device{}, errors.New("derive device wrap")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return Device{}, errors.New("create device wrap")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Device{}, errors.New("create device wrap")
	}
	nonce := make([]byte, gcm.NonceSize())
	approvalNonce := make([]byte, 32)
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return Device{}, errors.New("generate device wrap nonce")
	}
	if _, err := io.ReadFull(s.random, approvalNonce); err != nil {
		return Device{}, errors.New("generate approval nonce")
	}
	wrapped := gcm.Seal(nil, nonce, root, nil)
	issuedAt := time.Unix(s.now().UTC().Unix(), 0).UTC()
	expiresAt := issuedAt.Add(5 * time.Minute)
	transcript := deviceApprovalTranscript(
		profile.OrganizationID, connection.VaultID, approver.ID, target.ID,
		ephemeral.PublicKey().Bytes(), nonce, wrapped, approvalNonce, issuedAt, expiresAt,
	)
	signature, err := signer.Sign(transcript)
	if err != nil || len(signature) != 64 {
		return Device{}, errors.New("sign device approval")
	}
	body, err := json.Marshal(deviceApprovalBody{
		ApproverDeviceID: approver.ID, VaultID: connection.VaultID,
		EphemeralKey: base64.RawURLEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
		Nonce:        base64.RawURLEncoding.EncodeToString(nonce), WrappedVaultKey: base64.RawURLEncoding.EncodeToString(wrapped),
		ApprovalNonce: base64.RawURLEncoding.EncodeToString(approvalNonce), IssuedAt: issuedAt, ExpiresAt: expiresAt,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return Device{}, ErrRemoteRejected
	}
	endpointValue, _ := endpoint(profile.Server, "/v1/organizations/"+profile.OrganizationID+"/devices/"+target.ID+"/approval")
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpointValue, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	idempotencyKey, err := randomToken(s.random)
	if err != nil {
		return Device{}, err
	}
	request.Header.Set("Idempotency-Key", idempotencyKey)
	var response deviceResponse
	if err := s.sendJSON(request, &response); err != nil {
		return Device{}, err
	}
	approved := Device{ID: response.ID, OrganizationID: response.OrganizationID, Name: response.Name, Kind: response.Kind,
		TrustState: response.TrustState, CreatedAt: response.CreatedAt, LastSeenAt: response.LastSeenAt}
	approvedKey, encryptionValid := decodeP256PublicKey(response.EncryptionPublicKey)
	_, signingValid := decodeP256PublicKey(response.SigningPublicKey)
	if !encryptionValid || !signingValid || !validNativeDevice(approved) || approved.ID != target.ID || approved.OrganizationID != profile.OrganizationID ||
		approved.Kind != target.Kind || approved.TrustState != "trusted" || !bytes.Equal(approvedKey, target.EncryptionPublicKey) {
		return Device{}, ErrInvalidResponse
	}
	return approved, nil
}

func validNativeDevice(device Device) bool {
	return validIdentifier(device.ID, "dev_") && validIdentifier(device.OrganizationID, "org_") &&
		device.Name != "" && len([]rune(device.Name)) <= 64 && validNativeDeviceKind(device.Kind) &&
		(device.TrustState == "pending" || device.TrustState == "trusted" || device.TrustState == "revoked") &&
		!device.CreatedAt.IsZero()
}

func validNativeDeviceKind(kind string) bool {
	return kind == "ios" || kind == "android" || kind == "macos" || kind == "windows"
}
