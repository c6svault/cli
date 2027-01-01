package keystore

import "fmt"

// Diagnostic contains only OS store/session metadata. It neither reads an item
// nor establishes that a profile, device, or vault can be accessed.
type Diagnostic struct {
	Backend         string `json:"backend"`
	State           string `json:"state"`
	OSStatus        int32  `json:"osStatus"`
	SessionKnown    bool   `json:"sessionKnown"`
	GraphicalAccess bool   `json:"graphicalAccess"`
	TerminalAccess  bool   `json:"terminalAccess"`
}

// AccessError intentionally contains no service/account identifier or raw error.
type AccessError struct {
	Operation string `json:"operation"`
	Code      string `json:"code"`
	OSStatus  int32  `json:"osStatus"`
}

func (e *AccessError) Error() string {
	return fmt.Sprintf("credential store %s failed: %s (OSStatus %d)", e.Operation, e.Code, e.OSStatus)
}

// Interaction control is process-wide on macOS. The caller serializes the entire
// operation and restores the prior setting, including on failures. It changes no
// Keychain password, item ACL, automatic-lock setting or security session.
type interactionControl struct {
	get func() (bool, int32)
	set func(bool) int32
}

func prepareStoreAccess(operation string, d Diagnostic, ui interactionControl) (func() error, error) {
	noop := func() error { return nil }
	// A status snapshot is neither an item authorization check nor the result of
	// a SecItem operation. Let macOS decide access without permitting invisible
	// UI, even when the advisory store status says locked. Never manufacture a
	// credential failure with OSStatus zero from a successful metadata query.
	if d.SessionKnown && d.GraphicalAccess {
		return noop, nil
	}
	allowed, status := ui.get()
	if status != 0 {
		return noop, accessError(operation, status, d.State)
	}
	if !allowed {
		return noop, nil
	}
	if status := ui.set(false); status != 0 {
		return noop, accessError(operation, status, d.State)
	}
	return func() error {
		if status := ui.set(allowed); status != 0 {
			return accessError(operation, status, d.State)
		}
		return nil
	}, nil
}

func accessError(operation string, status int32, state string) *AccessError {
	code := "credential_store_unavailable"
	switch status {
	case -25294, -25307:
		code = "keychain_missing"
	case -25295, -26275:
		code = "keychain_invalid"
	case -128:
		code = "keychain_cancelled"
	case -25293, -34018:
		code = "keychain_access_denied"
	case -25308, -25315, -25300:
		code = "keychain_interaction_required"
		if state == "locked" {
			code = "keychain_locked"
		}
	}
	return &AccessError{Operation: operation, Code: code, OSStatus: status}
}
