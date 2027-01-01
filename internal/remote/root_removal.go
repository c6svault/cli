package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/sealedresult"
)

const agentWrapAlgorithm = "p256-hkdf-sha256-aes256gcm-agent-v1"

// CLIKeyOwner is this CLI's own device key.
type CLIKeyOwner interface {
	VaultKeyOpener
	PublicIdentity() (deviceidentity.PublicIdentity, error)
}

// GiveUpRoot trades the vault root for the metadata bundle, on the server first
// and then here. The local root is deleted only after the server returned a bundle
// that this CLI can open, so every failure leaves the CLI as it was. It cannot be
// undone: only the owner's app holds the root afterwards.
func (s *VaultService) GiveUpRoot(ctx context.Context, profile account.Profile, accessToken string, device CLIKeyOwner) error {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return err
	}
	state, err := s.loadState(profile.ID)
	if err != nil {
		return err
	}
	if state.VaultID == "" || state.DeviceID == "" {
		return ErrNotRegistered
	}
	root, err := s.rootKeys.Get(rootAccount(profile.ID))
	if err != nil {
		return err
	}
	defer clear(root)
	bundle, err := sealedresult.BundleFromRoot(root, profile.OrganizationID, state.VaultID, state.DeviceID)
	if err != nil {
		return err
	}
	identity, err := device.PublicIdentity()
	if err != nil {
		return err
	}
	ephemeral, nonce, sealed, err := sealBundle(s.random, identity.EncryptionPublicKey, bundle.Bytes(), profile.OrganizationID, state.VaultID, state.DeviceID)
	if err != nil {
		return errors.New("seal the CLI key bundle")
	}
	body, err := json.Marshal(map[string]string{
		"algorithm": agentWrapAlgorithm, "ephemeralPublicKey": base64.RawURLEncoding.EncodeToString(ephemeral),
		"nonce": base64.RawURLEncoding.EncodeToString(nonce), "wrappedVaultKey": base64.RawURLEncoding.EncodeToString(sealed),
	})
	if err != nil {
		return err
	}
	endpointValue, err := endpoint(profile.Server, "/v1/vaults/"+state.VaultID+"/device-key")
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, endpointValue, bytes.NewReader(body))
	if err != nil {
		return ErrRemoteRejected
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	var stored wrappedVaultKey
	if err := s.sendJSON(request, &stored); err != nil {
		return err
	}
	if stored.VaultID != state.VaultID || stored.DeviceID != state.DeviceID {
		return ErrInvalidResponse
	}
	opened, rootless, err := openWrapped(device, stored, profile.OrganizationID)
	if err != nil {
		return err
	}
	defer clear(opened)
	if !rootless {
		return ErrInvalidResponse
	}
	if subtle.ConstantTimeCompare(opened, bundle.Bytes()) != 1 {
		return ErrVaultKeyMismatch
	}
	_, err = s.storeApprovedKey(profile, state.VaultID, state.DeviceID, opened, true)
	return err
}

func openWrapped(opener VaultKeyOpener, wrapped wrappedVaultKey, organizationID string) ([]byte, bool, error) {
	ephemeral, e1 := base64.RawURLEncoding.DecodeString(wrapped.EphemeralPublicKey)
	nonce, e2 := base64.RawURLEncoding.DecodeString(wrapped.Nonce)
	ciphertext, e3 := base64.RawURLEncoding.DecodeString(wrapped.WrappedVaultKey)
	rootless := wrapped.Algorithm == agentWrapAlgorithm
	keyBytes := 32
	if rootless {
		keyBytes = sealedresult.BundleBytes
	}
	if errors.Join(e1, e2, e3) != nil || (!rootless && wrapped.Algorithm != "p256-hkdf-sha256-aes256gcm-v1") || len(ciphertext) != keyBytes+16 {
		return nil, false, ErrInvalidResponse
	}
	opened, err := opener.OpenWrappedVaultKey(ephemeral, nonce, ciphertext, organizationID, wrapped.VaultID, wrapped.DeviceID)
	if err != nil || len(opened) != keyBytes {
		return nil, false, errors.New("open approved vault key")
	}
	return opened, rootless, nil
}

// sealBundle is the sending side of the RFC 0020 agent wrap, addressed to this CLI.
func sealBundle(random io.Reader, recipient, bundle []byte, organizationID, vaultID, deviceID string) (ephemeral, nonce, sealed []byte, err error) {
	peer, err := ecdh.P256().NewPublicKey(recipient)
	if err != nil {
		return nil, nil, nil, err
	}
	private, err := ecdh.P256().GenerateKey(random)
	if err != nil {
		return nil, nil, nil, err
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(shared)
	key, err := hkdf.Key(sha256.New, shared, nil, "c6s.vault.agent-wrap.v1\x00"+organizationID+"\x00"+vaultID+"\x00"+deviceID, 32)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, nil, nil, err
	}
	return private.PublicKey().Bytes(), nonce, gcm.Seal(nil, nonce, bundle, nil), nil
}
