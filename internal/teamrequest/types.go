// Package teamrequest implements dormant RFC0016 candidate bytes and cryptography.
// It has no command, transport, persistence, authority-provider or execution caller.
// Every expected value must come from independently admitted, current authority.
// A packet, directory response, signature or successful ECDH is not that authority.
package teamrequest

import "errors"

var ErrInvalid = errors.New("invalid Team request candidate")

const (
	MaxProjectionBytes            = 65536
	MaxIntentBytes                = 131072
	MaxEnvelopeBytes              = 196608
	MaxDistributionBytes          = 524288
	MaxCreationBytes              = 786432
	RoleView                 byte = 1
	RoleEdit                 byte = 2
	RoleManage               byte = 3
	ResourceField            byte = 1
	ResourceAttachment       byte = 2
	UseFieldValue            byte = 1
	UseDerivedTOTP           byte = 2
	UseAttachmentPrivateFile byte = 3
	AuthorRequester          byte = 1
	AuthorCurrentManager     byte = 2
)

// Identity contains candidate data; it does not establish authorization.
type Identity struct {
	UserID                       string `json:"userId"`
	PersonalOrganizationID       string `json:"personalOrganizationId"`
	PersonalVaultID              string `json:"personalVaultId"`
	RecipientKeyID               string `json:"recipientKeyId"`
	RecipientKeyGeneration       uint64 `json:"recipientKeyGeneration,string"`
	RecipientEncryptionPublicKey []byte `json:"recipientEncryptionPublicKey"`
}

// Account contains candidate data; it does not establish authorization.
type Account struct {
	Identity           Identity `json:"identity"`
	SecurityGeneration uint64   `json:"securityGeneration,string"`
	Q1Digest           []byte   `json:"q1Digest"`
	BundleDigest       []byte   `json:"bundleDigest"`
}

// Device contains candidate data; it does not establish authorization.
type Device struct {
	DeviceID            string `json:"deviceId"`
	AdmissionID         string `json:"admissionId"`
	AdmissionGeneration uint64 `json:"admissionGeneration,string"`
	SigningPublicKey    []byte `json:"signingPublicKey"`
}

// Access contains candidate data; it does not establish authorization.
type Access struct {
	MembershipID         string `json:"membershipId"`
	MembershipGeneration uint64 `json:"membershipGeneration,string"`
	AccessID             string `json:"accessId"`
	AccessGeneration     uint64 `json:"accessGeneration,string"`
	Role                 byte   `json:"role"`
}

// Resource contains candidate data; it does not establish authorization.
type Resource struct {
	Kind                 byte   `json:"kind"`
	ItemID               string `json:"itemId"`
	ItemRevision         uint64 `json:"itemRevision,string"`
	ItemKeyWrapRevision  uint64 `json:"itemKeyWrapRevision,string"`
	ItemCiphertextDigest []byte `json:"itemCiphertextDigest"`
	ResourceID           string `json:"resourceId"`
	ResourceRevision     uint64 `json:"resourceRevision,string"`
	ContentDigest        []byte `json:"contentDigest"`
}

// Core contains candidate data; it does not establish authorization.
type Core struct {
	Origin                string     `json:"origin"`
	RequestID             string     `json:"requestId"`
	Requester             Account    `json:"requester"`
	Source                Device     `json:"source"`
	SourceReadinessDigest []byte     `json:"sourceReadinessDigest"`
	TeamOrganizationID    string     `json:"teamOrganizationId"`
	TeamVaultID           string     `json:"teamVaultId"`
	Epoch                 uint64     `json:"epoch,string"`
	VaultStateVersion     uint64     `json:"vaultStateVersion,string"`
	ResourceGeneration    uint64     `json:"resourceGeneration,string"`
	RequesterAccess       Access     `json:"requesterAccess"`
	IssuedAt              uint64     `json:"issuedAt,string"`
	ExpiresAt             uint64     `json:"expiresAt,string"`
	ApprovalTTLSeconds    uint64     `json:"approvalTTLSeconds,string"`
	ExecutionTTLSeconds   uint64     `json:"executionTTLSeconds,string"`
	Resources             []Resource `json:"resources"`
}

// Projection contains candidate data; it does not establish authorization.
type Projection struct {
	Core
	IntentCommitment []byte `json:"intentCommitment"`
}

// Use contains candidate data; it does not establish authorization.
type Use struct {
	ResourceIndex uint64 `json:"resourceIndex,string"`
	Environment   string `json:"environment"`
	Use           byte   `json:"use"`
}

// Intent contains candidate data; it does not establish authorization.
type Intent struct {
	Binding          Core     `json:"binding"`
	CommitmentSalt   []byte   `json:"commitmentSalt"`
	Summary          string   `json:"summary"`
	Executable       string   `json:"executable"`
	Arguments        []string `json:"arguments"`
	WorkingDirectory string   `json:"workingDirectory"`
	Uses             []Use    `json:"uses"`
}

// Envelope contains candidate data; it does not establish authorization.
type Envelope struct {
	Projection []byte `json:"projection"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Recipient contains candidate data; it does not establish authorization.
type Recipient struct {
	Account Account `json:"account"`
	Access  Access  `json:"access"`
}

// Audience contains candidate data; it does not establish authorization.
type Audience struct {
	Origin             string      `json:"origin"`
	RequestID          string      `json:"requestId"`
	EnvelopeDigest     []byte      `json:"envelopeDigest"`
	TeamOrganizationID string      `json:"teamOrganizationId"`
	TeamVaultID        string      `json:"teamVaultId"`
	Sequence           uint64      `json:"sequence,string"`
	PredecessorDigest  []byte      `json:"predecessorDigest"`
	AudienceGeneration uint64      `json:"audienceGeneration,string"`
	AuthorKind         byte        `json:"authorKind"`
	Author             Account     `json:"author"`
	Device             Device      `json:"device"`
	Recipients         []Recipient `json:"recipients"`
}

// Wrap contains candidate data; it does not establish authorization.
type Wrap struct {
	EphemeralPublicKey []byte `json:"ephemeralPublicKey"`
	Nonce              []byte `json:"nonce"`
	Ciphertext         []byte `json:"ciphertext"`
}

// Distribution contains candidate data; it does not establish authorization.
type Distribution struct {
	Audience Audience `json:"audience"`
	Wraps    []Wrap   `json:"wraps"`
}

// Creation contains candidate data; it does not establish authorization.
type Creation struct {
	Envelope     []byte `json:"envelope"`
	Distribution []byte `json:"distribution"`
}
