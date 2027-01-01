package totp

import "testing"

func FuzzParseURI(f *testing.F) {
	f.Add("otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
	f.Add("otpauth://hotp/invalid?secret=JBSWY3DPEHPK3PXP")
	f.Add("not-a-uri")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 128<<10 {
			t.Skip()
		}
		profile, err := ParseURI(raw)
		if err != nil {
			return
		}
		if err := profile.Validate(); err != nil {
			t.Fatalf("accepted invalid profile: %v", err)
		}
		canonical, err := profile.URI()
		if err != nil {
			t.Fatalf("canonical export failed: %v", err)
		}
		reparsed, err := ParseURI(canonical)
		if err != nil {
			t.Fatalf("canonical URI was rejected: %v", err)
		}
		if reparsed.Issuer != profile.Issuer || reparsed.Account != profile.Account ||
			reparsed.Algorithm != profile.Algorithm || reparsed.Digits != profile.Digits ||
			reparsed.Period != profile.Period || string(reparsed.Secret) != string(profile.Secret) {
			t.Fatal("canonical round trip changed the accepted profile")
		}
	})
}
