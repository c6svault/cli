// Package totp implements c6s TOTP calculation. Callers enforce either exact
// approval-bound injection or the separately owner-opted-in derived-code read
// contract. Seeds are never returned by either product surface.
package totp

import (
	"crypto/hmac"
	"crypto/sha1" // RFC 6238 and Authenticator compatibility require HMAC-SHA-1.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

var ErrInvalid = errors.New("invalid TOTP configuration")

type Algorithm string

const (
	SHA1   Algorithm = "SHA1"
	SHA256 Algorithm = "SHA256"
	SHA512 Algorithm = "SHA512"
)

type Profile struct {
	Issuer    string
	Account   string
	Secret    []byte
	Algorithm Algorithm
	Digits    int
	Period    int64
}

func ParseURI(raw string) (Profile, error) {
	parsed, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(parsed.Scheme, "otpauth") || !strings.EqualFold(parsed.Host, "totp") ||
		parsed.User != nil || parsed.Port() != "" || parsed.Fragment != "" || parsed.RawQuery == "" {
		return Profile{}, ErrInvalid
	}
	label, err := url.PathUnescape(strings.TrimPrefix(parsed.EscapedPath(), "/"))
	if err != nil || label == "" || strings.Contains(label, "/") || invalidText(label, true) {
		return Profile{}, ErrInvalid
	}
	for _, part := range strings.Split(parsed.RawQuery, "&") {
		if part == "" || strings.HasPrefix(part, "=") {
			return Profile{}, ErrInvalid
		}
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return Profile{}, ErrInvalid
	}
	for _, key := range []string{"secret", "issuer", "algorithm", "digits", "period"} {
		if len(query[key]) > 1 {
			return Profile{}, ErrInvalid
		}
	}
	secretText := single(query, "secret")
	if secretText == "" || strings.ContainsAny(secretText, "= -\t\r\n") {
		return Profile{}, ErrInvalid
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secretText))
	if err != nil || len(secret) < 10 || len(secret) > 128 {
		return Profile{}, ErrInvalid
	}

	issuerParam := single(query, "issuer")
	issuer, account := "", label
	if before, after, ok := strings.Cut(label, ":"); ok {
		issuer, account = before, strings.TrimLeft(after, " ")
	}
	if invalidLabel(issuerParam) || invalidLabel(issuer) || invalidLabel(account) || account == "" {
		return Profile{}, ErrInvalid
	}
	// Slack labels its codes "Slack (workspace)" with issuer=Slack. Keep the label,
	// which tells several workspaces apart.
	if issuer == "" {
		issuer = issuerParam
	}

	algorithm := SHA1
	if value := single(query, "algorithm"); value != "" {
		algorithm = Algorithm(strings.ToUpper(value))
	}
	digits, period := 6, int64(30)
	if value := single(query, "digits"); value != "" {
		digits, err = strconv.Atoi(value)
		if err != nil {
			return Profile{}, ErrInvalid
		}
	}
	if value := single(query, "period"); value != "" {
		period, err = strconv.ParseInt(value, 10, 64)
		if err != nil {
			return Profile{}, ErrInvalid
		}
	}
	profile := Profile{Issuer: issuer, Account: account, Secret: secret, Algorithm: algorithm, Digits: digits, Period: period}
	if err := profile.Validate(); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

// ParseValue accepts the two encrypted seed encodings supported by vault fields:
// a complete otpauth URI or an unpadded Base32 seed using compatibility defaults.
func ParseValue(value string) (Profile, error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(strings.ToLower(value), "otpauth://") {
		return ParseURI(value)
	}
	if value == "" || strings.ContainsAny(value, "= -\t\r\n") {
		return Profile{}, ErrInvalid
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(value))
	if err != nil {
		return Profile{}, ErrInvalid
	}
	profile := Profile{Account: "vault-record", Secret: secret, Algorithm: SHA1, Digits: 6, Period: 30}
	if err := profile.Validate(); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

func (profile Profile) Validate() error {
	if invalidLabel(profile.Issuer) || invalidLabel(profile.Account) || strings.TrimSpace(profile.Account) == "" ||
		(profile.Issuer != "" && len(profile.Issuer)+1+len(profile.Account) > 256) ||
		len(profile.Secret) < 10 || len(profile.Secret) > 128 ||
		(profile.Algorithm != SHA1 && profile.Algorithm != SHA256 && profile.Algorithm != SHA512) ||
		(profile.Digits != 6 && profile.Digits != 8) || profile.Period < 15 || profile.Period > 300 {
		return ErrInvalid
	}
	return nil
}

func (profile Profile) Code(unixSeconds int64) (string, error) {
	if err := profile.Validate(); err != nil || unixSeconds < 0 {
		return "", ErrInvalid
	}
	return Generate(profile.Secret, profile.Algorithm, profile.Digits, uint64(unixSeconds/profile.Period))
}

func Generate(secret []byte, algorithm Algorithm, digits int, counter uint64) (string, error) {
	if len(secret) < 10 || len(secret) > 128 || (digits != 6 && digits != 8) {
		return "", ErrInvalid
	}
	var constructor func() hash.Hash
	switch algorithm {
	case SHA1:
		constructor = sha1.New
	case SHA256:
		constructor = sha256.New
	case SHA512:
		constructor = sha512.New
	default:
		return "", ErrInvalid
	}
	message := make([]byte, 8)
	binary.BigEndian.PutUint64(message, counter)
	mac := hmac.New(constructor, secret)
	_, _ = mac.Write(message)
	digest := mac.Sum(nil)
	offset := int(digest[len(digest)-1] & 0x0f)
	value := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	modulus := uint32(1_000_000)
	if digits == 8 {
		modulus = 100_000_000
	}
	return fmt.Sprintf("%0*d", digits, value%modulus), nil
}

func (profile Profile) URI() (string, error) {
	if err := profile.Validate(); err != nil {
		return "", err
	}
	label := profile.Account
	if profile.Issuer != "" {
		label = profile.Issuer + ":" + profile.Account
	}
	parts := []string{"secret=" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(profile.Secret)}
	if profile.Issuer != "" {
		parts = append(parts, "issuer="+queryEscape(profile.Issuer))
	}
	parts = append(parts, "algorithm="+string(profile.Algorithm), "digits="+strconv.Itoa(profile.Digits), "period="+strconv.FormatInt(profile.Period, 10))
	return "otpauth://totp/" + pathEscapeLabel(label) + "?" + strings.Join(parts, "&"), nil
}

func single(values url.Values, key string) string {
	if len(values[key]) == 1 {
		return values[key][0]
	}
	return ""
}

func invalidLabel(value string) bool {
	return value != strings.TrimSpace(value) || invalidText(value, false)
}

func invalidText(value string, allowColon bool) bool {
	if len(value) > 256 {
		return true
	}
	for _, character := range value {
		if unicode.IsControl(character) || character == '/' || (!allowColon && character == ':') {
			return true
		}
	}
	return false
}

func queryEscape(value string) string { return percentEscape(value) }

func pathEscapeLabel(value string) string {
	parts := strings.SplitN(value, ":", 2)
	if len(parts) == 2 {
		return percentEscape(parts[0]) + ":" + percentEscape(parts[1])
	}
	return percentEscape(value)
}

func percentEscape(value string) string {
	const hexadecimal = "0123456789ABCDEF"
	var result strings.Builder
	for _, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("-._~", rune(character)) {
			result.WriteByte(character)
			continue
		}
		result.WriteByte('%')
		result.WriteByte(hexadecimal[character>>4])
		result.WriteByte(hexadecimal[character&0x0f])
	}
	return result.String()
}
