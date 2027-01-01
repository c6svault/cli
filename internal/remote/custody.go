package remote

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/sealedresult"
)

// ErrRootless means this CLI holds no key that can write or open item values.
// It is the intended state of a CLI, not a damaged connection.
var ErrRootless = errors.New("this CLI cannot open or change item values; use the c6s app on a trusted device")

// ErrRequestKeyUnavailable means another CLI created the request, or the
// request has already ended here.
var ErrRequestKeyUnavailable = errors.New("this CLI does not hold the key for this request")

// Credential Manager stores at most 2560 bytes per entry, which bounds the index.
const maximumOpenRequests = 48

func bundleAccount(profileID string) string { return "remote-agent-bundle-v1:" + profileID }
func requestKeyAccount(profileID, requestID string) string {
	return "remote-request-key-v1:" + profileID + ":" + requestID
}
func requestKeyIndexAccount(profileID string) string { return "remote-request-keys-v1:" + profileID }

// loadBundle returns the metadata and channel keys. A CLI connected before the
// rootless release still derives them from its stored root.
func loadBundle(keys deviceidentity.Store, profileID, organizationID, vaultID, deviceID string) (sealedresult.Bundle, error) {
	stored, err := keys.Get(bundleAccount(profileID))
	if err == nil {
		defer clear(stored)
		return sealedresult.ParseBundle(stored)
	}
	if !errors.Is(err, deviceidentity.ErrNotFound) {
		return sealedresult.Bundle{}, err
	}
	root, err := keys.Get(rootAccount(profileID))
	if errors.Is(err, deviceidentity.ErrNotFound) {
		return sealedresult.Bundle{}, ErrNotRegistered
	}
	if err != nil {
		return sealedresult.Bundle{}, err
	}
	defer clear(root)
	return sealedresult.BundleFromRoot(root, organizationID, vaultID, deviceID)
}

// ownerRoot is only for commands that write or export item values.
func (s *VaultService) ownerRoot(profileID string) ([]byte, error) {
	root, err := s.rootKeys.Get(rootAccount(profileID))
	if errors.Is(err, deviceidentity.ErrNotFound) {
		if _, bundleErr := s.rootKeys.Get(bundleAccount(profileID)); bundleErr == nil {
			return nil, ErrRootless
		}
	}
	if err != nil {
		return nil, err
	}
	if len(root) != 32 {
		return nil, errors.New("approved vault key is unavailable")
	}
	return root, nil
}

// requestKeys keeps one private key per open request. The index exists only so
// that keys of abandoned requests are deleted later.
type requestKeys struct {
	store     deviceidentity.Store
	profileID string
}

func (k requestKeys) add(requestID string, private []byte, expiresAt, now time.Time) error {
	index := k.index()
	for id, expiry := range index {
		if expiry <= now.Unix() {
			_ = k.store.Delete(requestKeyAccount(k.profileID, id))
			delete(index, id)
		}
	}
	if len(index) >= maximumOpenRequests {
		return errors.New("too many open requests on this CLI; end or finish one first")
	}
	index[requestID] = expiresAt.Unix()
	if err := k.save(index); err != nil {
		return err
	}
	if err := k.store.Set(requestKeyAccount(k.profileID, requestID), private); err != nil {
		return err
	}
	return nil
}

func (k requestKeys) get(requestID string) ([]byte, error) {
	private, err := k.store.Get(requestKeyAccount(k.profileID, requestID))
	if errors.Is(err, deviceidentity.ErrNotFound) {
		return nil, ErrRequestKeyUnavailable
	}
	return private, err
}

func (k requestKeys) remove(requestID string) error {
	err := k.store.Delete(requestKeyAccount(k.profileID, requestID))
	if errors.Is(err, deviceidentity.ErrNotFound) {
		err = nil
	}
	if index := k.index(); err == nil {
		if _, ok := index[requestID]; ok {
			delete(index, requestID)
			err = k.save(index)
		}
	}
	return err
}

func (k requestKeys) removeAll() error {
	var failures []error
	for id := range k.index() {
		if err := k.store.Delete(requestKeyAccount(k.profileID, id)); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
			failures = append(failures, err)
		}
	}
	if err := k.store.Delete(requestKeyIndexAccount(k.profileID)); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

func (k requestKeys) index() map[string]int64 {
	index := map[string]int64{}
	if value, err := k.store.Get(requestKeyIndexAccount(k.profileID)); err == nil {
		_ = json.Unmarshal(value, &index)
	}
	if index == nil {
		index = map[string]int64{}
	}
	return index
}

func (k requestKeys) save(index map[string]int64) error {
	encoded, err := json.Marshal(index)
	if err != nil {
		return err
	}
	return k.store.Set(requestKeyIndexAccount(k.profileID), encoded)
}
