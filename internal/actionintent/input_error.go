package actionintent

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
)

// InputError is a closed, value-free diagnostic. It never contains a field value,
// its length, a title, or child output. The reference is already caller metadata.
type InputError struct {
	Version        int              `json:"version"`
	Code           string           `json:"code"`
	Message        string           `json:"message"`
	Operation      string           `json:"operation"`
	Reference      *SecretReference `json:"reference,omitempty"`
	GrantConsumed  bool             `json:"grantConsumed"`
	ProcessStarted bool             `json:"processStarted"`
}

var inputMessages = map[string]string{
	"request_input_policy_denied":       "The owner blocked this field from requests. They can choose Allow requests for it in the c6s app.",
	"request_input_use_invalid":         "Referenced field does not support this use; raw TOTP seeds cannot be injected.",
	"request_input_empty":               "Referenced field is empty; set the intended value in the c6s app before requesting approval.",
	"request_input_nul":                 "Referenced field contains a NUL byte and cannot be supplied as an environment value.",
	"request_totp_invalid":              "Referenced authenticator configuration is invalid; no code was generated.",
	"request_item_revision_unavailable": "Referenced item or exact revision is unavailable; inspect current metadata before creating a new request.",
	"request_file_changed":              "The program or a script of this request isn't the approved one anymore. Nothing ran. Make a new request.",
	"request_program_unavailable":       "The program of this request doesn't exist or isn't a file.",
	"request_files_unreadable":          "The program and scripts of this request could not be checked, or there are too many of them.",
	"request_field_unavailable":         "Referenced field is absent from the exact item revision; inspect current metadata.",
}

var inputIdentifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func NewInputError(code string, reference SecretReference) *InputError {
	if reference.Use == "" {
		reference.Use = "value"
	}
	result := &InputError{Version: 1, Code: code, Message: inputMessages[code]}
	if safeInputReference(reference) {
		result.Reference = &reference
	}
	return result
}

func (e *InputError) Error() string { return e.Message }

func safeInputReference(r SecretReference) bool {
	return inputIdentifier.MatchString(r.ItemID) && inputIdentifier.MatchString(r.FieldID) &&
		r.Revision > 0 && environmentName.MatchString(r.Environment) && (r.Use == "value" || r.Use == "totp")
}

// ParseInputError is the only failed CLI stderr contract MCP may forward.
// Unknown/missing fields, arbitrary messages and post-consumption errors fail closed.
func ParseInputError(data []byte) (*InputError, bool) {
	if len(data) > 8192 {
		return nil, false
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(data, &keys) != nil {
		return nil, false
	}
	for _, key := range []string{"version", "code", "message", "operation", "grantConsumed", "processStarted"} {
		if _, exists := keys[key]; !exists || bytes.Equal(bytes.TrimSpace(keys[key]), []byte("null")) {
			return nil, false
		}
	}
	var result InputError
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(&struct{}{}) != io.EOF || result.Version != 1 ||
		inputMessages[result.Code] == "" || result.Message != inputMessages[result.Code] ||
		(result.Operation != "create" && result.Operation != "execute") || result.GrantConsumed || result.ProcessStarted ||
		(result.Reference != nil && !safeInputReference(*result.Reference)) {
		return nil, false
	}
	return &result, true
}
