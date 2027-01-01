// Package bitwardenimport converts a Bitwarden JSON stream into c6s local-vault inputs.
package bitwardenimport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/totp"
)

const MaxInputSize = 64 << 20

// ErrUnsupportedItemType is safe to show without exposing source names or values.
var ErrUnsupportedItemType = errors.New("unsupported item type; import only login (type 1) and secure-note (type 2) items, keeping unsupported items in Bitwarden")

// ErrUnsupportedPasskeys is safe to show without exposing credential material.
var ErrUnsupportedPasskeys = errors.New("passkey credentials are not supported; keep passkey-containing items in Bitwarden and import only logins with absent, null, or empty fido2Credentials arrays")

type Result struct {
	Items  []localvault.CreateInput
	Counts map[string]int
	Fields int
}

type document struct {
	Items []item `json:"items"`
}

type item struct {
	Type     int           `json:"type"`
	Name     string        `json:"name"`
	Notes    string        `json:"notes"`
	Favorite bool          `json:"favorite"`
	Login    *login        `json:"login"`
	Fields   []customField `json:"fields"`
}

type login struct {
	Username         string             `json:"username"`
	Password         string             `json:"password"`
	TOTP             string             `json:"totp"`
	URIs             []uri              `json:"uris"`
	FIDO2Credentials passkeyCredentials `json:"fido2Credentials"`
}

type passkeyCredentials struct {
	unsupported bool
}

func (credentials *passkeyCredentials) UnmarshalJSON(data []byte) error {
	// Empty arrays and null carry no passkeys. Remember any unsupported
	// occurrence so a repeated member cannot clear it with a later empty value.
	// Defer the error to convert to retain the value-free item position.
	// encoding/json validates syntax before calling us; no need to decode or
	// retain the contents of a potentially large unsupported credential array.
	data = bytes.TrimSpace(data)
	emptyArray := len(data) >= 2 && data[0] == '[' && data[len(data)-1] == ']' && len(bytes.TrimSpace(data[1:len(data)-1])) == 0
	if !bytes.Equal(data, []byte("null")) && !emptyArray {
		credentials.unsupported = true
	}
	return nil
}

type uri struct {
	URI string `json:"uri"`
}

type customField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int    `json:"type"`
}

func Parse(reader io.Reader) (Result, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxInputSize+1))
	if err != nil || len(data) > MaxInputSize {
		return Result{}, errors.New("Bitwarden input could not be read or exceeds 64 MiB")
	}
	var source []item
	if err := json.Unmarshal(data, &source); err != nil {
		var wrapped document
		if wrappedErr := json.Unmarshal(data, &wrapped); wrappedErr != nil {
			return Result{}, errors.New("Bitwarden input is not a supported JSON export")
		}
		source = wrapped.Items
	}
	if len(source) == 0 {
		return Result{}, errors.New("Bitwarden input contains no items")
	}

	result := Result{Counts: map[string]int{}}
	for index, sourceItem := range source {
		converted, err := convert(sourceItem)
		if err != nil {
			return Result{}, fmt.Errorf("Bitwarden item %d is invalid: %w", index+1, err)
		}
		result.Items = append(result.Items, converted)
		result.Counts[converted.Kind]++
		result.Fields += len(converted.Fields)
	}
	// encoding/json merges or replaces repeated members, which can silently
	// discard items or values. Check the original input before returning any
	// importable result, retaining existing unsupported-item diagnostics above.
	if err := rejectDuplicateMembers(data); err != nil {
		return Result{}, errors.New("Bitwarden input contains ambiguous JSON members")
	}
	return result, nil
}

func convert(source item) (localvault.CreateInput, error) {
	title := strings.TrimSpace(source.Name)
	if title == "" || len([]byte(title)) > 256 {
		return localvault.CreateInput{}, errors.New("name must contain 1..256 UTF-8 bytes")
	}
	output := localvault.CreateInput{Title: title, Favorite: source.Favorite}
	switch source.Type {
	case 1:
		output.Kind = "login"
		if source.Login == nil {
			return localvault.CreateInput{}, errors.New("login data is missing")
		}
		if source.Login.FIDO2Credentials.unsupported {
			// c6s has no passkey import schema; continuing would discard data.
			return localvault.CreateInput{}, ErrUnsupportedPasskeys
		}
		appendField(&output, "Username", source.Login.Username, "text", false, "reference_only")
		appendField(&output, "Password", source.Login.Password, "concealed", true, "reference_only")
		if source.Login.TOTP != "" {
			if _, err := totp.ParseValue(source.Login.TOTP); err != nil {
				return localvault.CreateInput{}, errors.New("one-time password seed is invalid")
			}
			appendField(&output, "One-time password seed", source.Login.TOTP, "totp_seed", true, "never_agent")
		}
		for index, candidate := range source.Login.URIs {
			label := "Website"
			if index > 0 {
				label = fmt.Sprintf("Website %d", index+1)
			}
			appendField(&output, label, candidate.URI, "url", false, "reference_only")
		}
	case 2:
		output.Kind = secureNoteKind(source.Notes)
	default:
		// Cards (type 3) and identities (type 4) contain nested fields we do
		// not map. Reject the entire batch rather than silently losing them.
		return localvault.CreateInput{}, ErrUnsupportedItemType
	}
	appendField(&output, "Notes", source.Notes, "multiline", true, "reference_only")
	for index, field := range source.Fields {
		label := strings.TrimSpace(field.Name)
		if label == "" {
			label = fmt.Sprintf("Custom field %d", index+1)
		}
		kind, sensitive, policy := "text", false, "reference_only"
		switch field.Type {
		case 1:
			kind, sensitive = "concealed", true
		case 2:
			kind = "boolean"
		}
		if strings.Contains(strings.ToLower(label), "private key") {
			kind, sensitive, policy = "private_key", true, "never_agent"
		}
		appendField(&output, label, field.Value, kind, sensitive, policy)
	}
	return output, nil
}

func appendField(item *localvault.CreateInput, label, value, kind string, sensitive bool, policy string) {
	if value == "" {
		return
	}
	item.Fields = append(item.Fields, localvault.FieldInput{
		Label: label, Value: value, Kind: kind, Sensitive: sensitive, AgentPolicy: policy,
	})
}

func secureNoteKind(notes string) string {
	upper := strings.ToUpper(notes)
	switch {
	case strings.Contains(upper, "-----BEGIN CERTIFICATE-----"):
		return "certificate"
	case strings.Contains(upper, "-----BEGIN OPENSSH PRIVATE KEY-----") || strings.Contains(upper, "-----BEGIN RSA PRIVATE KEY-----"):
		return "ssh_key"
	default:
		return "secure_note"
	}
}
