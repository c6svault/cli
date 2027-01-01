package keystore

import "testing"

func TestAccessErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		status      int32
		state, code string
	}{
		{-25308, "locked", "keychain_locked"},
		{-25308, "unlocked", "keychain_interaction_required"},
		{-25308, "unknown", "keychain_interaction_required"},
		{-25300, "locked", "keychain_locked"},
		{-25315, "unlocked", "keychain_interaction_required"},
		{-25293, "locked", "keychain_access_denied"},
		{-34018, "unlocked", "keychain_access_denied"},
		{-128, "locked", "keychain_cancelled"},
		{-25294, "unknown", "keychain_missing"},
		{-25307, "unknown", "keychain_missing"},
		{-25295, "unknown", "keychain_invalid"},
		{-26275, "unknown", "keychain_invalid"},
		{-25291, "unknown", "credential_store_unavailable"},
	} {
		err := accessError("read", tc.status, tc.state)
		if err.Code != tc.code || err.Operation != "read" || err.OSStatus != tc.status {
			t.Fatalf("status %d state %s: %+v", tc.status, tc.state, err)
		}
	}
}
