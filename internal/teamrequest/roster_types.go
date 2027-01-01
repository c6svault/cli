package teamrequest

// RFC0017 remains an offline, public-source candidate. These types are evidence
// bindings, not native admission, management authority, freshness or persistence.
const (
	MaxRosterHeadBytes              = 262144
	MaxRosterCompanionBytes         = 8192
	MaxRosterReceiptBytes           = 2048
	MaxRosterManagers               = 128
	MaxRosterSignersPerManager      = 16
	MaxRosterSigners                = 256
	MaxRosterSuccessors             = 32
	MaxRosterChainBytes             = 1048576
	RosterBootstrap            byte = 1
	RosterOwnDevice            byte = 2
	RosterJoin                 byte = 1
	RosterExplicitUpgrade      byte = 2
	RosterAdmissionReceipt     byte = 1
	RosterTransitionReceipt    byte = 2
	RosterConsent              byte = 1
)

type RosterScope struct {
	Origin             string `json:"origin"`
	TeamOrganizationID string `json:"teamOrganizationId"`
	TeamVaultID        string `json:"teamVaultId"`
}

// RosterAdmittedDevice binds original Personal admission; it never creates it.
type RosterAdmittedDevice struct {
	Device
	AntecedentKind   byte   `json:"antecedentKind"`
	AntecedentDigest []byte `json:"antecedentDigest"`
}

// RosterSigner additionally binds a separately admitted vault-purpose permission.
// A fresh permission cannot revive a tombstoned Access/Personal-admission pair.
type RosterSigner struct {
	RosterAdmittedDevice
	RosterPermissionID         string `json:"rosterPermissionId"`
	RosterPermissionGeneration uint64 `json:"rosterPermissionGeneration,string"`
}

type RosterReceiver struct {
	Account Account              `json:"account"`
	Access  Access               `json:"access"`
	Device  RosterAdmittedDevice `json:"device"`
}

type RosterActor struct {
	Account Account      `json:"account"`
	Access  Access       `json:"access"`
	Device  RosterSigner `json:"device"`
}

type RosterManager struct {
	Account Account        `json:"account"`
	Access  Access         `json:"access"`
	Signers []RosterSigner `json:"signers"`
}

type RosterHeadReference struct {
	Sequence         uint64 `json:"sequence,string"`
	RosterGeneration uint64 `json:"rosterGeneration,string"`
	HeadDigest       []byte `json:"headDigest"`
}

type RosterHead struct {
	RosterScope
	Sequence                   uint64          `json:"sequence,string"`
	PredecessorDigest          []byte          `json:"predecessorDigest"`
	RosterGeneration           uint64          `json:"rosterGeneration,string"`
	OperationID                string          `json:"operationId"`
	PreAuthorityDigest         []byte          `json:"preAuthorityDigest"`
	IntroductionEvidenceDigest []byte          `json:"introductionEvidenceDigest"`
	Author                     RosterActor     `json:"author"`
	Managers                   []RosterManager `json:"managers"`
}

type RosterCompanion struct {
	RosterScope
	Kind                    byte                `json:"kind"`
	OperationID             string              `json:"operationId"`
	ChallengeID             string              `json:"challengeId"`
	Challenge               []byte              `json:"challenge"`
	OperationEvidenceDigest []byte              `json:"operationEvidenceDigest"`
	ChannelBindingDigest    []byte              `json:"channelBindingDigest"`
	Receiver                RosterReceiver      `json:"receiver"`
	Grantor                 RosterActor         `json:"grantor"`
	Head                    RosterHeadReference `json:"head"`
	Consent                 byte                `json:"consent"`
}

// RosterReceipt is unsigned original-operation framing, not a server credential.
type RosterReceipt struct {
	RosterScope
	Kind                     byte                `json:"kind"`
	OperationID              string              `json:"operationId"`
	RecordCommitment         []byte              `json:"recordCommitment"`
	Head                     RosterHeadReference `json:"head"`
	ReceiptID                string              `json:"receiptId"`
	OperationEvidenceDigest  []byte              `json:"operationEvidenceDigest"`
	CommittedAuthorityDigest []byte              `json:"committedAuthorityDigest"`
}

type RosterAdmissionBundle struct {
	Head, HeadSignature, Companion, GrantorSignature, ReceiverSignature, Receipt []byte
}

// ExpectedRosterAdmission MUST be loaded from independently qualified ceremony,
// current receiver/grantor, complete head and original committed receipt sources.
// Never populate it by decoding the bundle. In particular the historical head
// author may be retired, while the companion grantor must still be current.
type ExpectedRosterAdmission struct {
	Head            RosterHead
	Companion       RosterCompanion
	CurrentReceiver RosterReceiver
	CurrentGrantor  RosterActor
	Receipt         RosterReceipt
}

type RosterAdmissionEvidence struct {
	Head      RosterHead
	Companion RosterCompanion
	Receipt   RosterReceipt
}

type RosterTransitionBundle struct{ Head, Signature, Receipt []byte }

// ExpectedRosterTransition binds independently qualified historical pre/post
// authority and receipt at THIS commit. Catch-up cannot substitute final-current
// author evidence for an intermediate commit. Fresh authority at use is separate.
type ExpectedRosterTransition struct {
	Head           RosterHead
	AuthorAtCommit RosterActor
	Receipt        RosterReceipt
}

type RosterTransitionEvidence struct {
	Head    RosterHead
	Receipt RosterReceipt
}
