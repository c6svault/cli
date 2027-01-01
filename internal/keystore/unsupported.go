//go:build (!darwin || !cgo) && !windows && !linux

package keystore

import "github.com/c6svault/cli/internal/deviceidentity"

type platformStore struct {
	service string
}

func (platformStore) Get(string) ([]byte, error) {
	return nil, accessError("read", 0, "unsupported")
}

func (platformStore) Set(string, []byte) error {
	return accessError("write", 0, "unsupported")
}

func (platformStore) Delete(string) error {
	return accessError("delete", 0, "unsupported")
}

func Diagnose() Diagnostic { return Diagnostic{Backend: "unavailable", State: "unsupported"} }

func (platformStore) Protection() string { return "unavailable" }

var _ deviceidentity.Store = platformStore{}
