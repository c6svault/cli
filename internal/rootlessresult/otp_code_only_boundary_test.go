package rootlessresult

import "testing"

// The existing ordinary-field recipient and result parser must not be reused
// for a proposed OTP code, seed, lease or legacy fallback. This checks the
// actual current dormant constructor against modified public proposal frames,
// not an alternate runtime path and not a new OTP wire format.
func TestDormantReceiverRejectsOTPCodeOnlyPurpose(t *testing.T) {
	f := loadFixture(t)
	r, _, _, _ := f.review(t)
	if !validOrdinaryReview(r) {
		t.Fatal("ordinary public fixture control")
	}
	for _, purpose := range []string{"otp_code_read", "otp_code_injection", "otp_only_session", "raw_otp_seed", "legacy_otp_get", "otp-code-env"} {
		fields, ok := parseFields(r.intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
		if !ok {
			t.Fatal("public fixture shape")
		}
		fields[1] = []byte(purpose)
		foreign := r
		foreign.intent = frame("intent", fields...)
		if validOrdinaryReview(foreign) {
			t.Fatal("OTP accepted as ordinary")
		}
		if got, err := newReceiver(foreign, f.key(t)); err == nil || got != nil {
			t.Fatal("dormant ordinary receiver admitted OTP")
		}
	}
}
