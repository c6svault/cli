package protocol

import _ "embed"

//go:embed testdata/approval-v1.json
var approvalV1Fixture []byte

func BuiltinApprovalFixture() (ApprovalFixture, error) {
	return DecodeFixture(approvalV1Fixture)
}
