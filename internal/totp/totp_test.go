package totp

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type fixture struct {
	Period  int64 `json:"period"`
	Digits  int   `json:"digits"`
	Vectors []struct {
		UnixTime    int64     `json:"unixTime"`
		Algorithm   Algorithm `json:"algorithm"`
		SecretASCII string    `json:"secretASCII"`
		Code        string    `json:"code"`
	} `json:"vectors"`
}

func TestRFC6238Fixture(t *testing.T) {
	payload, err := os.ReadFile("testdata/totp-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors fixture
	if err := json.Unmarshal(payload, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors.Vectors {
		profile := Profile{Issuer: "Synthetic", Account: "fixture", Secret: []byte(vector.SecretASCII), Algorithm: vector.Algorithm, Digits: vectors.Digits, Period: vectors.Period}
		got, err := profile.Code(vector.UnixTime)
		if err != nil || got != vector.Code {
			t.Fatalf("%s at %d: got %q, %v; want %q", vector.Algorithm, vector.UnixTime, got, err, vector.Code)
		}
	}
}

func TestParseURIAndCanonicalExport(t *testing.T) {
	profile, err := ParseURI("otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
	if err != nil {
		t.Fatal(err)
	}
	if profile.Issuer != "Example" || profile.Account != "alice@example.com" || profile.Algorithm != SHA1 || profile.Digits != 6 || profile.Period != 30 {
		t.Fatalf("unexpected profile: %#v", profile)
	}
	uri, err := profile.URI()
	if err != nil {
		t.Fatal(err)
	}
	if uri != "otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30" {
		t.Fatalf("unexpected canonical URI: %s", uri)
	}
}

func TestParseURIKeepsLabelIssuerWhenIssuerParameterDiffers(t *testing.T) {
	profile, err := ParseURI("otpauth://totp/Slack%20(example-lab):person%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Slack")
	if err != nil {
		t.Fatal(err)
	}
	if profile.Issuer != "Slack (example-lab)" || profile.Account != "person@example.com" {
		t.Fatalf("unexpected profile: %#v", profile)
	}
	uri, err := profile.URI()
	if err != nil {
		t.Fatal(err)
	}
	if uri != "otpauth://totp/Slack%20%28example-lab%29:person%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Slack%20%28example-lab%29&algorithm=SHA1&digits=6&period=30" {
		t.Fatalf("unexpected canonical URI: %s", uri)
	}
}

func TestParseURIRejectsAmbiguity(t *testing.T) {
	invalid := []string{
		"otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1",
		"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
		"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=0",
		"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP#secret",
		"otpauth://totp/Example:alice?secret=too-short",
		"otpAuth://totp/%20?secret=2222222222222222&issuer=0000",
		"otpAuth://totp/0?secret=2222222222222222&issuer=/",
		"otpAuth://totp/%200?secret=2222222222222222&issuer=0",
		"otpAuth://totp/0?secret=2222222222222222&issuer=" + strings.Repeat("0", 256),
	}
	for _, raw := range invalid {
		if _, err := ParseURI(raw); err == nil {
			t.Fatalf("accepted invalid URI %q", raw)
		}
	}
}

func TestCodePreservesLeadingZero(t *testing.T) {
	profile := Profile{Issuer: "Synthetic", Account: "fixture", Secret: []byte("12345678901234567890"), Algorithm: SHA1, Digits: 8, Period: 30}
	got, err := profile.Code(1111111109)
	if err != nil || got != "07081804" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestParseValueAcceptsRawAuthenticatorSeed(t *testing.T) {
	profile, err := ParseValue("JBSWY3DPEHPK3PXP")
	if err != nil || profile.Algorithm != SHA1 || profile.Digits != 6 || profile.Period != 30 {
		t.Fatalf("profile = %#v, error = %v", profile, err)
	}
}

func TestCodeUsesOneExactPeriodAndRejectsClockRollback(t *testing.T) {
	profile, err := ParseValue("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	before, err := profile.Code(29)
	if err != nil {
		t.Fatal(err)
	}
	samePeriod, err := profile.Code(0)
	if err != nil || samePeriod != before {
		t.Fatalf("same-period code = %q, %v; want %q", samePeriod, err, before)
	}
	nextPeriod, err := profile.Code(30)
	if err != nil || nextPeriod == before {
		t.Fatalf("next-period code = %q, %v; previous %q", nextPeriod, err, before)
	}
	if _, err := profile.Code(-1); err != ErrInvalid {
		t.Fatalf("negative clock error = %v, want ErrInvalid", err)
	}
}
