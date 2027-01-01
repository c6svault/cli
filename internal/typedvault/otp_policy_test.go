package typedvault

import (
	"crypto/rand"
	"reflect"
	"testing"
)

func TestOTPCodePolicyEncryptedRoundTrip(t *testing.T) {
	for _, policy := range []string{"", "approval_required", "allow_read", "future_policy"} {
		item := Item{ID: "itm_synthetic", Title: "Synthetic OTP", Kind: "one_time_password", Revision: 1, Sections: []Section{{ID: "sec_main", Fields: []Field{{ID: "fld_otp", Kind: "totp_seed", Sensitivity: "secret", AgentPolicy: "never_agent", OTPCodePolicy: policy, Value: "synthetic-value"}}}}}
		root := make([]byte, 32)
		metadata, secret, err := Seal(root, "org_test", "vlt_test", item, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := Open(root, "org_test", "vlt_test", item.ID, 1, metadata, secret)
		if err != nil || !reflect.DeepEqual(opened, item) {
			t.Fatal("encrypted code policy round trip failed", err)
		}
	}
}
