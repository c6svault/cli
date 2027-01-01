package account

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/c6svault/cli/internal/endpointpolicy"
)

// Duplicate fields, including inside profiles, cannot select an ambiguous
// retained identity. This check is read-only and never repairs a document.
func profileJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var scan func(int) error
	invalid := errors.New("account profile file is invalid")
	rootKeys := map[string]bool{"version": true, "defaultProfileId": true, "currentId": true, "profiles": true}
	var header struct {
		Version  int                          `json:"version"`
		Profiles []map[string]json.RawMessage `json:"profiles"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return invalid
	}
	for _, profile := range header.Profiles {
		if _, present := profile["serviceId"]; present {
			var server string
			if json.Unmarshal(profile["server"], &server) != nil || endpointpolicy.ServiceID(server) == "" {
				return invalid
			}
		}
	}
	profileKeys := map[string]bool{"id": true, "alias": true, "server": true, "provider": true, "userId": true, "organizationId": true, "expiresAt": true, "createdAt": true, "updatedAt": true}
	if header.Version == profileVersion {
		profileKeys["serviceId"] = true
	}
	scan = func(depth int) error {
		if depth > 16 {
			return invalid
		}
		t, e := d.Token()
		if e != nil {
			return invalid
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			allowed := profileKeys
			if depth == 0 {
				allowed = rootKeys
			}
			for d.More() {
				t, e := d.Token()
				k, ok := t.(string)
				if e != nil || !ok || seen[k] || !allowed[k] {
					return invalid
				}
				seen[k] = true
				if scan(depth+1) != nil {
					return invalid
				}
			}
			if t, e := d.Token(); e != nil || t != json.Delim('}') {
				return invalid
			}
		case json.Delim('['):
			for d.More() {
				if scan(depth+1) != nil {
					return invalid
				}
			}
			if t, e := d.Token(); e != nil || t != json.Delim(']') {
				return invalid
			}
		}
		return nil
	}
	if scan(0) != nil {
		return invalid
	}
	if _, e := d.Token(); e != io.EOF {
		return invalid
	}
	return nil
}
