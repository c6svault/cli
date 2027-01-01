package deviceidentity

import (
	"errors"
	"fmt"

	"github.com/c6svault/cli/internal/hybriddevice"
)

const hybridAccount = "device-hybrid-v1"

// HybridPublicIdentity holds this device's post-quantum public keys.
type HybridPublicIdentity struct{ EncryptionPublicKey, SigningPublicKey []byte }

// SetupHybrid returns the post-quantum public keys and creates them once. They must be stored
// before they are enrolled, because the server never accepts others for the same device.
func (s *Service) SetupHybrid() (HybridPublicIdentity, error) {
	if store, ok := s.store.(identityLocker); ok {
		unlock, err := store.LockIdentity()
		if err != nil {
			return HybridPublicIdentity{}, err
		}
		defer unlock()
	}
	keys, err := s.hybridKeys()
	if errors.Is(err, ErrNotFound) {
		if keys, err = hybriddevice.NewKeys(s.random); err != nil {
			return HybridPublicIdentity{}, errors.New("generate post-quantum device keys")
		}
		seed := keys.Bytes()
		defer clear(seed)
		if err := s.store.Set(hybridAccount, seed); err != nil {
			return HybridPublicIdentity{}, fmt.Errorf("store post-quantum device keys: %w", err)
		}
	}
	if err != nil {
		return HybridPublicIdentity{}, err
	}
	return HybridPublicIdentity{EncryptionPublicKey: keys.EncryptionPublicKey(), SigningPublicKey: keys.SigningPublicKey()}, nil
}

// SignHybridEnrolment signs an enrolment statement with the ML-DSA-65 key.
func (s *Service) SignHybridEnrolment(statement []byte) ([]byte, error) {
	keys, err := s.hybridKeys()
	if err != nil {
		return nil, err
	}
	return keys.SignEnrolment(statement)
}

// OpenHybridBundle verifies and opens a bundle that was sealed for this device.
func (s *Service) OpenHybridBundle(delivery hybriddevice.Delivery, recipient hybriddevice.Recipient, approver hybriddevice.Approver, conversionValue []byte) ([]byte, bool, error) {
	keys, err := s.hybridKeys()
	if err != nil {
		return nil, false, err
	}
	return delivery.Open(keys, recipient, approver, conversionValue)
}

func (s *Service) hybridKeys() (hybriddevice.Keys, error) {
	seed, err := s.store.Get(hybridAccount)
	defer clear(seed)
	if errors.Is(err, ErrNotFound) {
		return hybriddevice.Keys{}, ErrNotFound
	}
	if err != nil {
		return hybriddevice.Keys{}, fmt.Errorf("load post-quantum device keys: %w", err)
	}
	return hybriddevice.ParseKeys(seed)
}
