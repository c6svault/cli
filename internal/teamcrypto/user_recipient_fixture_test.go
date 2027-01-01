package teamcrypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// The unchanged canonical C6S150 fixture is PUBLIC SYNTHETIC NON-PRODUCTION
// data, independently produced with Node/OpenSSL. It never initializes state.
func TestUserRecipientIndependentCandidateFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/user-recipient-key-v1-candidate.json")
	if err != nil {
		t.Fatal("candidate fixture unavailable")
	}
	var fixture struct {
		Classification  string
		CandidateSha256 string
		Identity        map[string]string
		Context         map[string]json.RawMessage
		Inputs          map[string]string
		Expected        map[string]string
	}
	if json.Unmarshal(data, &fixture) != nil || fixture.Classification != "PUBLIC SYNTHETIC NON-PRODUCTION VALUES" || fixture.CandidateSha256 != "8993a65a7e51324451dde0642b803bc07224b48f0711668d8743d146679baf35" {
		t.Fatal("invalid candidate fixture")
	}
	decode := func(value string) []byte {
		t.Helper()
		out, err := hex.DecodeString(value)
		if err != nil || hex.EncodeToString(out) != value {
			t.Fatal("invalid public fixture hex")
		}
		return out
	}
	numeric := func(value string) uint64 {
		t.Helper()
		out, err := strconv.ParseUint(value, 10, 64)
		if err != nil || strconv.FormatUint(out, 10) != value {
			t.Fatal("invalid public fixture integer")
		}
		return out
	}
	text := func(name string) string {
		t.Helper()
		var value string
		if json.Unmarshal(fixture.Context[name], &value) != nil {
			t.Fatal("invalid public fixture text")
		}
		return value
	}
	number := func(name string) uint64 { return numeric(text(name)) }
	code := func(name string) byte {
		t.Helper()
		var value byte
		if json.Unmarshal(fixture.Context[name], &value) != nil {
			t.Fatal("invalid public fixture code")
		}
		return value
	}
	expected := func(name string) []byte {
		t.Helper()
		value, ok := fixture.Expected[name]
		if !ok {
			t.Fatal("missing expected fixture bytes")
		}
		return decode(value)
	}
	input := func(name string) []byte {
		t.Helper()
		value, ok := fixture.Inputs[name]
		if !ok {
			t.Fatal("missing input fixture bytes")
		}
		return decode(value)
	}
	check := func(name string, value []byte, err error) {
		t.Helper()
		if err != nil || !bytes.Equal(value, expected(name)) {
			t.Fatalf("candidate fixture mismatch: %s", name)
		}
	}
	id := fixture.Identity
	identity := UserRecipientIdentity{Version: 1, Suite: 1, UserID: id["userId"], PersonalOrganizationID: id["personalOrganizationId"], PersonalVaultID: id["personalVaultId"], RecipientKeyID: id["recipientKeyId"], RecipientKeyGeneration: numeric(id["recipientKeyGeneration"]), EncryptionPublicKey: decode(id["recipientEncryptionPublicKey"])}
	b, err := identity.CanonicalBytes()
	check("B", b, err)
	parsed, err := ParseUserRecipientIdentity(expected("B"))
	if err != nil {
		t.Fatal("B parse failed")
	}
	roundtrip, err := parsed.CanonicalBytes()
	check("B", roundtrip, err)
	fingerprint, err := identity.Fingerprint()
	check("fingerprint", fingerprint, err)
	check("bundleKdfInfo", append([]byte(userPrivateDomain), b...), nil)
	bundleKey, err := userKDF(input("root"), userPrivateDomain, b)
	check("bundleKey", bundleKey, err)
	check("bundleAad", append([]byte(userPrivateAADDomain), b...), nil)
	bundle, err := SealUserRecipientBundle(input("root"), input("recipientScalar"), input("bundleNonce"), identity)
	check("bundle", bundle, err)
	check("bundleCiphertext", bundle[len(bundle)-48:], nil)
	digest, err := UserRecipientBundleDigest(bundle)
	check("bundleDigest", digest, err)
	scalar, err := OpenUserRecipientBundle(input("root"), expected("bundle"), identity)
	if err != nil || !bytes.Equal(scalar, input("recipientScalar")) {
		t.Fatal("canonical root-protected scalar failed")
	}
	private, err := userScalar(scalar)
	if err != nil || !bytes.Equal(private.PublicKey().Bytes(), identity.EncryptionPublicKey) {
		t.Fatal("fixture scalar/public mismatch")
	}
	c := TeamUserWrapContext{Version: 1, Operation: code("operation"), Suite: 1, TeamOrganizationID: text("teamOrganizationId"), TeamVaultID: text("teamVaultId"), BaseEpoch: number("baseEpoch"), TargetEpoch: number("targetEpoch"), VaultStateVersion: number("vaultStateVersion"), ManagerUserID: text("managerUserId"), ManagerPersonalOrganizationID: text("managerPersonalOrganizationId"), ManagerDeviceID: text("managerDeviceId"), ManagerMembershipID: text("managerMembershipId"), ManagerMembershipGeneration: number("managerMembershipGeneration"), ManagerAccessID: text("managerAccessId"), ManagerAccessGeneration: number("managerAccessGeneration"), ManagerRole: code("managerRole"), ManagerSigningPublicKey: decode(text("managerSigningPublicKey")), Recipient: identity, TargetMembershipID: text("targetMembershipId"), TargetMembershipGeneration: number("targetMembershipGeneration"), TargetAccessID: text("targetAccessId"), TargetAccessGeneration: number("targetAccessGeneration"), TargetRole: code("targetRole"), IssuedAtUnixSeconds: number("issuedAtUnixSeconds"), ExpiresAtUnixSeconds: number("expiresAtUnixSeconds"), ApprovalNonce: decode(text("approvalNonce"))}
	encoded, err := c.CanonicalBytes()
	check("C", encoded, err)
	parsedContext, err := ParseTeamUserWrapContext(expected("C"))
	if err != nil {
		t.Fatal("C parse failed")
	}
	roundtrip, err = parsedContext.CanonicalBytes()
	check("C", roundtrip, err)
	ephemeral, err := userScalar(input("ephemeralScalar"))
	if err != nil {
		t.Fatal("invalid public fixture scalar")
	}
	check("ephemeralPublicKey", ephemeral.PublicKey().Bytes(), nil)
	public, err := ecdh.P256().NewPublicKey(identity.EncryptionPublicKey)
	if err != nil {
		t.Fatal("invalid fixture public point")
	}
	shared, err := ephemeral.ECDH(public)
	check("sharedSecret", shared, err)
	check("wrapKdfInfo", append([]byte(teamUserWrapDomain), encoded...), nil)
	key, err := userKDF(shared, teamUserWrapDomain, encoded)
	check("wrapKey", key, err)
	check("wrapAad", append(append([]byte(teamUserWrapAADDomain), encoded...), ephemeral.PublicKey().Bytes()...), nil)
	generated, err := SealTeamUserWrap(input("epochKey"), input("ephemeralScalar"), input("wrapNonce"), c, userTestSigner(input("managerScalar")))
	if err != nil {
		t.Fatal("fixture wrap seal failed")
	}
	transcript := generated[:len(generated)-64]
	check("T", transcript, nil)
	check("wrapCiphertext", transcript[len(transcript)-48:], nil)
	h := sha256.Sum256(transcript)
	check("digest", h[:], nil)
	for _, signatureName := range []string{"signature64", "alternateS64"} {
		envelope := append(expected("T"), expected(signatureName)...)
		if VerifyTeamUserWrap(envelope, c, c.ManagerSigningPublicKey) != nil {
			t.Fatal("independent canonical signature failed")
		}
		opened, err := OpenTeamUserWrap(input("recipientScalar"), envelope, c, c.ManagerSigningPublicKey)
		if err != nil || !bytes.Equal(opened, input("epochKey")) {
			t.Fatal("independent canonical envelope failed")
		}
		digest, err := TeamUserWrapDigest(envelope, c, c.ManagerSigningPublicKey)
		check("digest", digest, err)
	}
}
