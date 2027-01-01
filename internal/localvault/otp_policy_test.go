package localvault

import "testing"

func TestLocalOTPCodePolicySurvivesEncryptedStorage(t *testing.T) {
	item := Item{ID: "itm_test", Title: "Synthetic OTP", Kind: "login", Revision: 1, Fields: []Field{{ID: "fld_otp", Kind: "totp_seed", Sensitive: true, AgentPolicy: "never_agent", OTPCodePolicy: "allow_read", Value: "synthetic-value"}}}
	vault := diskVault{Version: 1, OrganizationID: "org_local", VaultID: "vlt_local"}
	stored, err := sealItem(make([]byte, 32), vault, item)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openStoredItem(make([]byte, 32), vault, stored)
	if err != nil || opened.Fields[0].OTPCodePolicy != "allow_read" || opened.Fields[0].AgentPolicy != "never_agent" || opened.Fields[0].Value != item.Fields[0].Value {
		t.Fatal("local encryption lost code policy", err)
	}
}
