package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	ApprovalVersion  = 1
	domainApprovalV1 = "c6s.approval.v1\x00"
	maxIdentifierLen = 128
)

type Decision string

const (
	DecisionApprove Decision = "approve"
	DecisionReject  Decision = "reject"
)

type ApprovalPayload struct {
	Version              int      `json:"version"`
	RequestID            string   `json:"requestId"`
	OrganizationID       string   `json:"organizationId"`
	RequestPayloadHash   string   `json:"requestPayloadHash"`
	ActionDefinitionHash string   `json:"actionDefinitionHash"`
	InputsHash           string   `json:"inputsHash"`
	Decision             Decision `json:"decision"`
	IssuedAtUnixMillis   int64    `json:"issuedAtUnixMillis"`
	ExpiresAtUnixMillis  int64    `json:"expiresAtUnixMillis"`
	Nonce                string   `json:"nonce"`
}

type ApprovalFixture struct {
	Payload              ApprovalPayload `json:"payload"`
	ExpectedCanonicalHex string          `json:"expectedCanonicalHex"`
	ExpectedDigestHex    string          `json:"expectedDigestHex"`
}

func (p ApprovalPayload) CanonicalBytes() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}

	requestHash, _ := hex.DecodeString(p.RequestPayloadHash)
	actionHash, _ := hex.DecodeString(p.ActionDefinitionHash)
	inputsHash, _ := hex.DecodeString(p.InputsHash)
	nonce, _ := base64.RawURLEncoding.DecodeString(p.Nonce)

	var decision byte
	switch p.Decision {
	case DecisionApprove:
		decision = 1
	case DecisionReject:
		decision = 2
	}

	var buffer bytes.Buffer
	buffer.WriteString(domainApprovalV1)
	writeString(&buffer, p.RequestID)
	writeString(&buffer, p.OrganizationID)
	buffer.Write(requestHash)
	buffer.Write(actionHash)
	buffer.Write(inputsHash)
	buffer.WriteByte(decision)
	_ = binary.Write(&buffer, binary.BigEndian, uint64(p.IssuedAtUnixMillis))
	_ = binary.Write(&buffer, binary.BigEndian, uint64(p.ExpiresAtUnixMillis))
	buffer.Write(nonce)

	return buffer.Bytes(), nil
}

func (p ApprovalPayload) Digest() ([sha256.Size]byte, error) {
	canonical, err := p.CanonicalBytes()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

func (p ApprovalPayload) Validate() error {
	var problems []error
	if p.Version != ApprovalVersion {
		problems = append(problems, fmt.Errorf("version must be %d", ApprovalVersion))
	}
	if err := validateIdentifier("requestId", p.RequestID); err != nil {
		problems = append(problems, err)
	}
	if err := validateIdentifier("organizationId", p.OrganizationID); err != nil {
		problems = append(problems, err)
	}
	for name, value := range map[string]string{
		"requestPayloadHash":   p.RequestPayloadHash,
		"actionDefinitionHash": p.ActionDefinitionHash,
		"inputsHash":           p.InputsHash,
	} {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size || value != strings.ToLower(value) {
			problems = append(problems, fmt.Errorf("%s must be 32 lowercase hex bytes", name))
		}
	}
	if p.Decision != DecisionApprove && p.Decision != DecisionReject {
		problems = append(problems, errors.New("decision must be approve or reject"))
	}
	if p.IssuedAtUnixMillis <= 0 {
		problems = append(problems, errors.New("issuedAtUnixMillis must be positive"))
	}
	if p.ExpiresAtUnixMillis <= p.IssuedAtUnixMillis {
		problems = append(problems, errors.New("expiresAtUnixMillis must be after issuedAtUnixMillis"))
	}
	nonce, err := base64.RawURLEncoding.DecodeString(p.Nonce)
	if err != nil || len(nonce) != 16 || base64.RawURLEncoding.EncodeToString(nonce) != p.Nonce {
		problems = append(problems, errors.New("nonce must be canonical unpadded base64url for 16 bytes"))
	}
	return errors.Join(problems...)
}

func DecodeFixture(data []byte) (ApprovalFixture, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var fixture ApprovalFixture
	if err := decoder.Decode(&fixture); err != nil {
		return ApprovalFixture{}, fmt.Errorf("decode fixture: %w", err)
	}
	if err := fixture.Payload.Validate(); err != nil {
		return ApprovalFixture{}, fmt.Errorf("validate fixture payload: %w", err)
	}
	return fixture, nil
}

func (f ApprovalFixture) Verify() error {
	canonical, err := f.Payload.CanonicalBytes()
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	if hex.EncodeToString(canonical) != f.ExpectedCanonicalHex {
		return errors.New("canonical bytes do not match fixture")
	}
	if hex.EncodeToString(digest[:]) != f.ExpectedDigestHex {
		return errors.New("digest does not match fixture")
	}
	return nil
}

func writeString(buffer *bytes.Buffer, value string) {
	_ = binary.Write(buffer, binary.BigEndian, uint16(len([]byte(value))))
	buffer.WriteString(value)
}

func validateIdentifier(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", name)
	}
	if !utf8.ValidString(value) || strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("%s must be valid UTF-8 without NUL", name)
	}
	if len([]byte(value)) > maxIdentifierLen {
		return fmt.Errorf("%s must be at most %d UTF-8 bytes", name, maxIdentifierLen)
	}
	return nil
}
