package application

import (
	"encoding/hex"

	"github.com/c6svault/cli/internal/protocol"
)

type ProtocolInspection struct {
	CanonicalHex string `json:"canonicalHex"`
	DigestHex    string `json:"digestHex"`
}

func VerifyProtocolFixture() error {
	fixture, err := protocol.BuiltinApprovalFixture()
	if err != nil {
		return err
	}
	return fixture.Verify()
}

func InspectProtocolFixture() (ProtocolInspection, error) {
	fixture, err := protocol.BuiltinApprovalFixture()
	if err != nil {
		return ProtocolInspection{}, err
	}
	canonical, err := fixture.Payload.CanonicalBytes()
	if err != nil {
		return ProtocolInspection{}, err
	}
	digest, err := fixture.Payload.Digest()
	if err != nil {
		return ProtocolInspection{}, err
	}
	return ProtocolInspection{
		CanonicalHex: hex.EncodeToString(canonical),
		DigestHex:    hex.EncodeToString(digest[:]),
	}, nil
}
