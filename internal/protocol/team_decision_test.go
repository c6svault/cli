package protocol

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestTeamApprovalDecisionFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/team-approval-decision-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Payload              TeamDecisionPayload `json:"payload"`
		ExpectedCanonicalHex string              `json:"expectedCanonicalHex"`
		ExpectedDigestHex    string              `json:"expectedDigestHex"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	canonical, err := fixture.Payload.CanonicalBytes()
	if err != nil || hex.EncodeToString(canonical) != fixture.ExpectedCanonicalHex {
		t.Fatalf("canonical Team decision mismatch: %v", err)
	}
	digest, err := fixture.Payload.Digest()
	if err != nil || hex.EncodeToString(digest[:]) != fixture.ExpectedDigestHex {
		t.Fatalf("Team decision digest mismatch: %v", err)
	}
	mutated := fixture.Payload
	mutated.ApproverUserID = "usr_01K4C6S0000000000000000002"
	mutatedDigest, err := mutated.Digest()
	if err != nil || mutatedDigest == digest {
		t.Fatal("mutating the approver user did not change the digest")
	}
}
