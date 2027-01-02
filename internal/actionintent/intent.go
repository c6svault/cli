// Package actionintent implements reviewed opaque action-intent envelopes.
package actionintent

import (
	"encoding/binary"
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	maximumJSON = 64 << 10
	// MaximumCheckedFiles bounds the files of one process request (RFC 0040).
	MaximumCheckedFiles = 128
)

var (
	ErrInvalidIntent = errors.New("invalid action intent")
	environmentName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	contentDigest    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Binding struct {
	OrganizationID      string
	RequestID           string
	SourceDeviceID      string
	IssuedAt            time.Time
	ExpiresAt           time.Time
	ExecutionTTLSeconds int64
}

// Without a Vault the item is in the Personal vault (RFC 0031).
type SecretReference struct {
	Vault       *VaultReference `json:"vault,omitempty"`
	ItemID      string          `json:"itemId"`
	FieldID     string          `json:"fieldId"`
	Revision    uint64          `json:"revision"`
	Environment string          `json:"environment"`
	Use         string          `json:"use,omitempty"`
}

type AttachmentReference struct {
	Vault        *VaultReference `json:"vault,omitempty"`
	ItemID       string          `json:"itemId"`
	AttachmentID string          `json:"attachmentId"`
	Revision     uint64          `json:"revision"`
	Environment  string          `json:"environment"`
}

// CheckedFile is the exact content the owner approves for a program or script (RFC 0040).
type CheckedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Files is nil in a request from a CLI that doesn't check files.
type Process struct {
	Executable       string                `json:"executable"`
	Arguments        []string              `json:"arguments"`
	WorkingDirectory string                `json:"workingDirectory,omitempty"`
	Secrets          []SecretReference     `json:"secrets"`
	Attachments      []AttachmentReference `json:"attachments,omitempty"`
	Files            []CheckedFile         `json:"files,omitzero"`
}

// Recipient is one fresh public key the approver may seal the result to.
type Recipient struct {
	KEM       int    `json:"kem"`
	PublicKey string `json:"publicKey"`
}

type Delivery struct {
	Recipients []Recipient `json:"recipients"`
}

// OTPSession asks for repeated reads of one field's current code. It has no
// process: the codes are returned to the requesting CLI until the window ends.
type OTPSession struct {
	Vault    *VaultReference `json:"vault,omitempty"`
	ItemID   string          `json:"itemId"`
	FieldID  string          `json:"fieldId"`
	Revision uint64          `json:"revision"`
}

// Intent version 5 carries Delivery and exactly one of Process and OTPSession.
// Version 6 carries only Changes. Version 7 carries Delivery and Share, and version 8
// Delivery and OrganizationActions.
type Intent struct {
	SchemaVersion       int                  `json:"schemaVersion"`
	Summary             string               `json:"summary"`
	Delivery            *Delivery            `json:"delivery,omitempty"`
	Process             Process              `json:"process,omitzero"`
	OTPSession          *OTPSession          `json:"otpSession,omitempty"`
	Changes             []ItemChange         `json:"changes,omitempty"`
	Share               *Share               `json:"share,omitempty"`
	OrganizationActions []OrganizationAction `json:"organizationActions,omitempty"`
	ApprovalTTLSeconds  int64                `json:"approvalTTLSeconds,omitempty"`
	ExecutionTTLSeconds int64                `json:"executionTTLSeconds,omitempty"`
}

func Validate(intent Intent) error {
	if intent.SchemaVersion < 5 || intent.SchemaVersion > 8 || strings.TrimSpace(intent.Summary) == "" || len([]byte(intent.Summary)) > 256 {
		return ErrInvalidIntent
	}
	if intent.SchemaVersion == 6 {
		return validateItemChanges(intent)
	}
	if intent.Delivery != nil && validateDelivery(*intent.Delivery) != nil {
		return ErrInvalidIntent
	}
	if intent.SchemaVersion == 7 {
		return validateShare(intent)
	}
	if intent.SchemaVersion == 8 {
		return validateOrganizationActions(intent)
	}
	if intent.Changes != nil || intent.Share != nil || intent.OrganizationActions != nil {
		return ErrInvalidIntent
	}
	if intent.OTPSession != nil {
		return validateOTPSession(intent)
	}
	if !IsAbsolutePath(intent.Process.Executable) || len(intent.Process.Executable) > 4096 || len(intent.Process.Arguments) > 128 ||
		intent.Process.Arguments == nil ||
		len(intent.Process.Secrets) > 32 || len(intent.Process.Attachments) > 8 ||
		(len(intent.Process.Secrets) == 0 && len(intent.Process.Attachments) == 0) {
		return ErrInvalidIntent
	}
	if intent.Process.Secrets == nil || intent.ApprovalTTLSeconds < 1 || intent.ApprovalTTLSeconds > 86400 || intent.ExecutionTTLSeconds < 1 || intent.ExecutionTTLSeconds > 86400 {
		return ErrInvalidIntent
	}
	if intent.Process.WorkingDirectory != "" && (!IsAbsolutePath(intent.Process.WorkingDirectory) || len(intent.Process.WorkingDirectory) > 4096) {
		return ErrInvalidIntent
	}
	for _, argument := range intent.Process.Arguments {
		if len(argument) > 8192 || strings.IndexByte(argument, 0) >= 0 {
			return ErrInvalidIntent
		}
	}
	if !validCheckedFiles(intent.Process.Files) {
		return ErrInvalidIntent
	}
	destinations := map[string]bool{}
	for _, reference := range intent.Process.Secrets {
		if reference.ItemID == "" || len(reference.ItemID) > 128 || reference.FieldID == "" || len(reference.FieldID) > 128 ||
			reference.Revision == 0 || !environmentName.MatchString(reference.Environment) || destinations[reference.Environment] {
			return ErrInvalidIntent
		}
		if reference.Use != "value" && reference.Use != "totp" {
			return ErrInvalidIntent
		}
		destinations[reference.Environment] = true
	}
	if !intent.validOrganizationReferences() {
		return ErrInvalidIntent
	}
	for _, reference := range intent.Process.Attachments {
		if !strings.HasPrefix(reference.ItemID, "itm_") || len(reference.ItemID) != 30 ||
			!strings.HasPrefix(reference.AttachmentID, "att_") || len(reference.AttachmentID) != 30 ||
			reference.Revision == 0 || !environmentName.MatchString(reference.Environment) || destinations[reference.Environment] {
			return ErrInvalidIntent
		}
		destinations[reference.Environment] = true
	}
	return nil
}

func validCheckedFiles(files []CheckedFile) bool {
	paths := make(map[string]bool, len(files))
	for _, file := range files {
		if !IsAbsolutePath(file.Path) || len(file.Path) > 4096 || paths[file.Path] || !contentDigest.MatchString(file.SHA256) {
			return false
		}
		paths[file.Path] = true
	}
	return len(files) <= MaximumCheckedFiles
}

func validateTimingBinding(binding Binding, intent Intent) error {
	if binding.IssuedAt.Nanosecond() != 0 || binding.ExpiresAt.Nanosecond() != 0 || binding.ExpiresAt.Sub(binding.IssuedAt) != time.Duration(intent.ApprovalTTLSeconds)*time.Second || binding.ExecutionTTLSeconds != intent.ExecutionTTLSeconds {
		return ErrInvalidIntent
	}
	return nil
}

func validateBinding(binding Binding) error {
	if binding.OrganizationID == "" || binding.RequestID == "" || binding.SourceDeviceID == "" || binding.IssuedAt.IsZero() ||
		!binding.ExpiresAt.After(binding.IssuedAt) {
		return ErrInvalidIntent
	}
	return nil
}

func appendString(target []byte, value string) []byte {
	target = binary.BigEndian.AppendUint32(target, uint32(len(value)))
	return append(target, value...)
}
