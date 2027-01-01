package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	TeamDecisionVersion = 1
	teamDecisionDomain  = "c6s.team-approval.decision.v1\x00"
)

type TeamDecisionPayload struct {
	Version               int      `json:"version"`
	RequestID             string   `json:"requestId"`
	OrganizationID        string   `json:"organizationId"`
	VaultID               string   `json:"vaultId"`
	PolicyID              string   `json:"policyId"`
	PolicyVersion         uint64   `json:"policyVersion"`
	VaultEpoch            uint64   `json:"vaultEpoch"`
	ApproverUserID        string   `json:"approverUserId"`
	ApproverDeviceID      string   `json:"approverDeviceId"`
	ActionIntentDigestHex string   `json:"actionIntentDigestHex"`
	Decision              Decision `json:"decision"`
	IssuedAtUnixMillis    int64    `json:"issuedAtUnixMillis"`
	ExpiresAtUnixMillis   int64    `json:"expiresAtUnixMillis"`
	NonceHex              string   `json:"nonceHex"`
}

func (payload TeamDecisionPayload) CanonicalBytes() ([]byte, error) {
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	intentDigest, _ := hex.DecodeString(payload.ActionIntentDigestHex)
	nonce, _ := hex.DecodeString(payload.NonceHex)
	decision := byte(1)
	if payload.Decision == DecisionReject {
		decision = 2
	}
	var result bytes.Buffer
	result.WriteString(teamDecisionDomain)
	for _, identifier := range []string{payload.RequestID, payload.OrganizationID, payload.VaultID, payload.PolicyID} {
		writeString(&result, identifier)
	}
	_ = binary.Write(&result, binary.BigEndian, payload.PolicyVersion)
	_ = binary.Write(&result, binary.BigEndian, payload.VaultEpoch)
	writeString(&result, payload.ApproverUserID)
	writeString(&result, payload.ApproverDeviceID)
	result.Write(intentDigest)
	result.WriteByte(decision)
	_ = binary.Write(&result, binary.BigEndian, uint64(payload.IssuedAtUnixMillis))
	_ = binary.Write(&result, binary.BigEndian, uint64(payload.ExpiresAtUnixMillis))
	result.Write(nonce)
	return result.Bytes(), nil
}

func (payload TeamDecisionPayload) Digest() ([sha256.Size]byte, error) {
	canonical, err := payload.CanonicalBytes()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

func (payload TeamDecisionPayload) Validate() error {
	var problems []error
	if payload.Version != TeamDecisionVersion {
		problems = append(problems, fmt.Errorf("version must be %d", TeamDecisionVersion))
	}
	for name, value := range map[string]string{
		"requestId": payload.RequestID, "organizationId": payload.OrganizationID,
		"vaultId": payload.VaultID, "policyId": payload.PolicyID,
		"approverUserId": payload.ApproverUserID, "approverDeviceId": payload.ApproverDeviceID,
	} {
		if err := validateIdentifier(name, value); err != nil {
			problems = append(problems, err)
		}
	}
	if payload.PolicyVersion == 0 || payload.VaultEpoch == 0 {
		problems = append(problems, errors.New("policy version and vault epoch must be positive"))
	}
	if decoded, err := hex.DecodeString(payload.ActionIntentDigestHex); err != nil || len(decoded) != 32 ||
		payload.ActionIntentDigestHex != strings.ToLower(payload.ActionIntentDigestHex) {
		problems = append(problems, errors.New("action intent digest must be 32 lowercase hex bytes"))
	}
	if payload.Decision != DecisionApprove && payload.Decision != DecisionReject {
		problems = append(problems, errors.New("decision must be approve or reject"))
	}
	if payload.IssuedAtUnixMillis <= 0 || payload.ExpiresAtUnixMillis <= payload.IssuedAtUnixMillis {
		problems = append(problems, errors.New("decision validity window is invalid"))
	}
	if decoded, err := hex.DecodeString(payload.NonceHex); err != nil || len(decoded) != 16 ||
		payload.NonceHex != strings.ToLower(payload.NonceHex) {
		problems = append(problems, errors.New("nonce must be 16 lowercase hex bytes"))
	}
	return errors.Join(problems...)
}
