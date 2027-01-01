package teamcrypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math"
	"math/big"
	"reflect"
	"strings"
	"testing"
)

// All keys and plaintext below are public synthetic non-production test values.
func userTestScalar(n byte) []byte { out := make([]byte, 32); out[31] = n; return out }
func userTestPublic(n byte) []byte {
	key, _ := userScalar(userTestScalar(n))
	return key.PublicKey().Bytes()
}
func userTestIdentity() UserRecipientIdentity {
	return UserRecipientIdentity{1, 1, "usr_recipient", "org_personal", "vlt_personal", "urk_recipient", 1, userTestPublic(1)}
}
func userTestContext() TeamUserWrapContext {
	return TeamUserWrapContext{Version: 1, Operation: TeamUserGrant, Suite: 1,
		TeamOrganizationID: "org_team", TeamVaultID: "vlt_team", BaseEpoch: 2, TargetEpoch: 2, VaultStateVersion: 3,
		ManagerUserID: "usr_manager", ManagerPersonalOrganizationID: "org_manager", ManagerDeviceID: "dev_manager",
		ManagerMembershipID: "mem_manager", ManagerMembershipGeneration: 4, ManagerAccessID: "acc_manager", ManagerAccessGeneration: 5,
		ManagerRole: TeamUserManage, ManagerSigningPublicKey: userTestPublic(2), Recipient: userTestIdentity(),
		TargetMembershipID: "mem_target", TargetMembershipGeneration: 6, TargetAccessID: "acc_target", TargetAccessGeneration: 7,
		TargetRole: TeamUserEdit, IssuedAtUnixSeconds: 1700000000, ExpiresAtUnixSeconds: 1700000300, ApprovalNonce: bytes.Repeat([]byte{8}, 32)}
}
func userTestEnvelope(t *testing.T, context TeamUserWrapContext) []byte {
	t.Helper()
	result, err := SealTeamUserWrap(bytes.Repeat([]byte{9}, 32), userTestScalar(3), bytes.Repeat([]byte{10}, 12), context, userTestSigner(userTestScalar(2)))
	if err != nil {
		t.Fatal("synthetic envelope creation failed")
	}
	return result
}
func userAssertRejected(t *testing.T, output []byte, err error) {
	t.Helper()
	if output != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid input returned material or wrong error")
	}
}

func TestUserRecipientIdentityExactEncoding(t *testing.T) {
	identity := userTestIdentity()
	encoded, err := identity.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseUserRecipientIdentity(encoded)
	if err != nil || !reflect.DeepEqual(parsed, identity) {
		t.Fatal("identity parse mismatch")
	}
	fingerprint, err := identity.Fingerprint()
	want := sha256.Sum256(append([]byte(userIdentityDomain), encoded...))
	if err != nil || !bytes.Equal(fingerprint, want[:]) {
		t.Fatal("fingerprint mismatch")
	}
	// Public parsers copy input and do not expose mutable input-backed key slices.
	encoded[len(encoded)-1] ^= 1
	if !reflect.DeepEqual(parsed, identity) {
		t.Fatal("parser aliases caller bytes")
	}
	for _, text := range []string{"é", "e\u0301", " leading ", strings.Repeat("é", 64)} {
		changed := identity
		changed.UserID = text
		raw, err := changed.CanonicalBytes()
		result, parseErr := ParseUserRecipientIdentity(raw)
		if err != nil || parseErr != nil || result.UserID != text {
			t.Fatal("valid exact UTF-8 changed")
		}
	}
	a, b := identity, identity
	a.UserID = "é"
	b.UserID = "e\u0301"
	aBytes, _ := a.CanonicalBytes()
	bBytes, _ := b.CanonicalBytes()
	if bytes.Equal(aBytes, bBytes) {
		t.Fatal("identity normalized Unicode")
	}
}

func TestUserRecipientMalformedIdentityAndScalars(t *testing.T) {
	for _, mutate := range []func(*UserRecipientIdentity){
		func(v *UserRecipientIdentity) { v.Version = 2 }, func(v *UserRecipientIdentity) { v.Suite = 2 },
		func(v *UserRecipientIdentity) { v.RecipientKeyGeneration = 0 }, func(v *UserRecipientIdentity) { v.RecipientKeyGeneration = math.MaxInt64 + 1 },
		func(v *UserRecipientIdentity) { v.EncryptionPublicKey = make([]byte, 65) },
		func(v *UserRecipientIdentity) { v.EncryptionPublicKey = append([]byte{2}, make([]byte, 32)...) },
		func(v *UserRecipientIdentity) { v.EncryptionPublicKey = append(userTestPublic(1), 0) },
	} {
		value := userTestIdentity()
		mutate(&value)
		data, err := value.CanonicalBytes()
		userAssertRejected(t, data, err)
	}
	for _, invalid := range []string{"", "x\x00y", "\xff", strings.Repeat("x", 129), strings.Repeat("é", 65)} {
		for field := 0; field < 4; field++ {
			value := userTestIdentity()
			fields := []*string{&value.UserID, &value.PersonalOrganizationID, &value.PersonalVaultID, &value.RecipientKeyID}
			*fields[field] = invalid
			data, err := value.CanonicalBytes()
			userAssertRejected(t, data, err)
		}
	}
	for _, scalar := range [][]byte{nil, make([]byte, 32), make([]byte, 31), make([]byte, 33), elliptic.P256().Params().N.FillBytes(make([]byte, 32)), bytes.Repeat([]byte{255}, 32)} {
		if key, err := userScalar(scalar); key != nil || err == nil {
			t.Fatal("invalid private scalar accepted")
		}
	}
	value := userTestIdentity()
	value.RecipientKeyGeneration = math.MaxInt64
	if _, err := value.CanonicalBytes(); err != nil {
		t.Fatal("maximum generation rejected")
	}
	encoded, _ := userTestIdentity().CanonicalBytes()
	for end := 0; end < len(encoded); end++ {
		if _, err := ParseUserRecipientIdentity(encoded[:end]); err == nil {
			t.Fatal("truncated identity accepted")
		}
	}
	for _, malformed := range [][]byte{append(bytes.Clone(encoded), 0), bytes.Repeat([]byte{1}, 4097), {1, 1, 255, 255}} {
		if _, err := ParseUserRecipientIdentity(malformed); err == nil {
			t.Fatal("malformed identity accepted")
		}
	}
}

func TestUserRecipientBundleBindingsAndNoPrivateOutput(t *testing.T) {
	identity := userTestIdentity()
	root := bytes.Repeat([]byte{21}, 32)
	nonce := bytes.Repeat([]byte{22}, 12)
	bundle, err := SealUserRecipientBundle(root, userTestScalar(1), nonce, identity)
	if err != nil {
		t.Fatal(err)
	}
	scalar, err := OpenUserRecipientBundle(root, bundle, identity)
	if err != nil || !bytes.Equal(scalar, userTestScalar(1)) {
		t.Fatal("bundle roundtrip mismatch")
	}
	digest, err := UserRecipientBundleDigest(bundle)
	want := sha256.Sum256(append([]byte(userBundleDomain), bundle...))
	if err != nil || !bytes.Equal(digest, want[:]) {
		t.Fatal("bundle digest mismatch")
	}
	for i := range bundle {
		changed := bytes.Clone(bundle)
		changed[i] ^= 1
		value, err := OpenUserRecipientBundle(root, changed, identity)
		userAssertRejected(t, value, err)
	}
	for _, mutate := range []func(*UserRecipientIdentity){
		func(v *UserRecipientIdentity) { v.UserID += "x" }, func(v *UserRecipientIdentity) { v.PersonalOrganizationID += "x" },
		func(v *UserRecipientIdentity) { v.PersonalVaultID += "x" }, func(v *UserRecipientIdentity) { v.RecipientKeyID += "x" },
		func(v *UserRecipientIdentity) { v.RecipientKeyGeneration++ }, func(v *UserRecipientIdentity) { v.EncryptionPublicKey = userTestPublic(2) },
	} {
		changed := identity
		mutate(&changed)
		value, err := OpenUserRecipientBundle(root, bundle, changed)
		userAssertRejected(t, value, err)
	}
	for _, invalidRoot := range [][]byte{nil, make([]byte, 31), make([]byte, 33), bytes.Repeat([]byte{23}, 32)} {
		value, err := OpenUserRecipientBundle(invalidRoot, bundle, identity)
		userAssertRejected(t, value, err)
	}
	for _, malformed := range [][]byte{nil, bundle[:len(bundle)-1], append(bytes.Clone(bundle), 0), make([]byte, 4097)} {
		value, err := OpenUserRecipientBundle(root, malformed, identity)
		userAssertRejected(t, value, err)
	}
	value, err := SealUserRecipientBundle(root, userTestScalar(2), nonce, identity)
	userAssertRejected(t, value, err)
	value, err = SealUserRecipientBundle(root, userTestScalar(1), make([]byte, 13), identity)
	userAssertRejected(t, value, err)
	// Even an authenticated ciphertext cannot inject another scalar or an invalid
	// scalar under the expected public key. This must fail AFTER AEAD opening.
	encoded, _ := identity.CanonicalBytes()
	key, _ := userKDF(root, userPrivateDomain, encoded)
	aead, _ := userAEAD(key)
	for _, wrongScalar := range [][]byte{userTestScalar(2), make([]byte, 32), bytes.Repeat([]byte{255}, 32)} {
		forged := append(bytes.Clone(encoded), nonce...)
		forged = append(forged, aead.Seal(nil, nonce, wrongScalar, append([]byte(userPrivateAADDomain), encoded...))...)
		value, err := OpenUserRecipientBundle(root, forged, identity)
		userAssertRejected(t, value, err)
	}
	if !bytes.Equal(root, bytes.Repeat([]byte{21}, 32)) {
		t.Fatal("root input changed")
	}
}

func TestTeamUserContextEncodingAndStructuralValidation(t *testing.T) {
	context := userTestContext()
	encoded, err := context.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseTeamUserWrapContext(encoded)
	if err != nil || !reflect.DeepEqual(parsed, context) {
		t.Fatal("context parse mismatch")
	}
	for end := 0; end < len(encoded); end++ {
		if _, err := ParseTeamUserWrapContext(encoded[:end]); err == nil {
			t.Fatal("truncated context accepted")
		}
	}
	for _, malformed := range [][]byte{append(bytes.Clone(encoded), 0), make([]byte, 4097)} {
		if _, err := ParseTeamUserWrapContext(malformed); err == nil {
			t.Fatal("malformed context accepted")
		}
	}
	for _, mutate := range []func(*TeamUserWrapContext){
		func(v *TeamUserWrapContext) { v.Version = 2 }, func(v *TeamUserWrapContext) { v.Suite = 2 }, func(v *TeamUserWrapContext) { v.Operation = 4 },
		func(v *TeamUserWrapContext) { v.ManagerRole = 2 }, func(v *TeamUserWrapContext) { v.TargetRole = 0 }, func(v *TeamUserWrapContext) { v.TargetRole = 4 },
		func(v *TeamUserWrapContext) { v.ApprovalNonce = make([]byte, 31) }, func(v *TeamUserWrapContext) { v.ManagerSigningPublicKey = make([]byte, 65) },
		func(v *TeamUserWrapContext) { v.BaseEpoch = 0 }, func(v *TeamUserWrapContext) { v.TargetEpoch++ },
		func(v *TeamUserWrapContext) { v.ExpiresAtUnixSeconds = v.IssuedAtUnixSeconds }, func(v *TeamUserWrapContext) { v.ExpiresAtUnixSeconds++ },
	} {
		changed := context
		mutate(&changed)
		value, err := changed.CanonicalBytes()
		userAssertRejected(t, value, err)
	}
	// Every positive numeric field rejects zero, overflow, and unsigned wraparound.
	for index := 0; index < 9; index++ {
		for _, invalid := range []uint64{0, math.MaxInt64 + 1, math.MaxUint64} {
			changed := context
			fields := []*uint64{&changed.TargetEpoch, &changed.VaultStateVersion, &changed.ManagerMembershipGeneration, &changed.ManagerAccessGeneration, &changed.TargetMembershipGeneration, &changed.TargetAccessGeneration, &changed.IssuedAtUnixSeconds, &changed.ExpiresAtUnixSeconds, &changed.Recipient.RecipientKeyGeneration}
			*fields[index] = invalid
			value, err := changed.CanonicalBytes()
			userAssertRejected(t, value, err)
		}
	}
	for index := 0; index < 9; index++ {
		for _, invalid := range []string{"", "bad\x00id", "\xff", strings.Repeat("x", 129)} {
			changed := context
			fields := []*string{&changed.TeamOrganizationID, &changed.TeamVaultID, &changed.ManagerUserID, &changed.ManagerPersonalOrganizationID, &changed.ManagerDeviceID, &changed.ManagerMembershipID, &changed.ManagerAccessID, &changed.TargetMembershipID, &changed.TargetAccessID}
			*fields[index] = invalid
			value, err := changed.CanonicalBytes()
			userAssertRejected(t, value, err)
		}
	}
}

func TestTeamUserBootstrapAndRotationBoundaries(t *testing.T) {
	context := userTestContext()
	context.Operation = TeamUserBootstrap
	context.BaseEpoch = 0
	context.TargetEpoch = 1
	context.ManagerUserID = context.Recipient.UserID
	context.ManagerPersonalOrganizationID = context.Recipient.PersonalOrganizationID
	context.TargetMembershipID = context.ManagerMembershipID
	context.TargetMembershipGeneration = context.ManagerMembershipGeneration
	context.TargetAccessID = context.ManagerAccessID
	context.TargetAccessGeneration = context.ManagerAccessGeneration
	context.TargetRole = TeamUserManage
	if _, err := context.CanonicalBytes(); err != nil {
		t.Fatal("valid bootstrap rejected")
	}
	for _, mutate := range []func(*TeamUserWrapContext){
		func(v *TeamUserWrapContext) { v.BaseEpoch = 1 }, func(v *TeamUserWrapContext) { v.TargetEpoch = 2 },
		func(v *TeamUserWrapContext) { v.ManagerUserID += "x" }, func(v *TeamUserWrapContext) { v.ManagerPersonalOrganizationID += "x" },
		func(v *TeamUserWrapContext) { v.TargetMembershipID += "x" }, func(v *TeamUserWrapContext) { v.TargetMembershipGeneration++ },
		func(v *TeamUserWrapContext) { v.TargetAccessID += "x" }, func(v *TeamUserWrapContext) { v.TargetAccessGeneration++ }, func(v *TeamUserWrapContext) { v.TargetRole = TeamUserView },
	} {
		changed := context
		mutate(&changed)
		value, err := changed.CanonicalBytes()
		userAssertRejected(t, value, err)
	}
	context = userTestContext()
	context.Operation = TeamUserRotate
	context.TargetEpoch = context.BaseEpoch + 1
	if _, err := context.CanonicalBytes(); err != nil {
		t.Fatal("valid rotation rejected")
	}
	context.BaseEpoch = math.MaxInt64 - 1
	context.TargetEpoch = math.MaxInt64
	if _, err := context.CanonicalBytes(); err != nil {
		t.Fatal("maximum rotation rejected")
	}
	context.BaseEpoch = math.MaxInt64
	context.TargetEpoch = math.MaxInt64 + 1
	value, err := context.CanonicalBytes()
	userAssertRejected(t, value, err)
	context = userTestContext()
	context.BaseEpoch = math.MaxInt64
	context.TargetEpoch = math.MaxInt64
	if _, err := context.CanonicalBytes(); err != nil {
		t.Fatal("maximum grant epoch rejected")
	}
}

func TestTeamUserAdmissionClockIsSeparateFromOpening(t *testing.T) {
	context := userTestContext()
	for _, now := range []uint64{context.IssuedAtUnixSeconds - 30, context.IssuedAtUnixSeconds, context.ExpiresAtUnixSeconds - 1} {
		if err := context.ValidateAdmissionTime(now); err != nil {
			t.Fatal("valid admission time rejected")
		}
	}
	for _, now := range []uint64{0, context.IssuedAtUnixSeconds - 31, context.ExpiresAtUnixSeconds, context.ExpiresAtUnixSeconds + 1, math.MaxInt64 + 1} {
		if err := context.ValidateAdmissionTime(now); err == nil {
			t.Fatal("invalid admission time accepted")
		}
	}
	envelope := userTestEnvelope(t, context)
	// Synthetic evidence is long expired. Opening immutable admitted evidence is
	// deliberately clock-free; expiry is not key lifetime or signer retirement.
	opened, err := OpenTeamUserWrap(userTestScalar(1), envelope, context, userTestPublic(2))
	if err != nil || !bytes.Equal(opened, bytes.Repeat([]byte{9}, 32)) {
		t.Fatal("committed wrap did not open")
	}
	context.IssuedAtUnixSeconds = math.MaxInt64 - 300
	context.ExpiresAtUnixSeconds = math.MaxInt64
	if err := context.ValidateAdmissionTime(math.MaxInt64 - 1); err != nil {
		t.Fatal("maximum time rejected")
	}
}

func TestTeamUserEverySignedByteAndExpectedFieldBound(t *testing.T) {
	context := userTestContext()
	envelope := userTestEnvelope(t, context)
	for i := range envelope {
		changed := bytes.Clone(envelope)
		changed[i] ^= 1
		value, err := OpenTeamUserWrap(userTestScalar(1), changed, context, userTestPublic(2))
		userAssertRejected(t, value, err)
	}
	for _, mutate := range []func(*TeamUserWrapContext){
		func(v *TeamUserWrapContext) { v.TeamOrganizationID += "x" }, func(v *TeamUserWrapContext) { v.TeamVaultID += "x" },
		func(v *TeamUserWrapContext) { v.BaseEpoch++; v.TargetEpoch++ }, func(v *TeamUserWrapContext) { v.VaultStateVersion++ },
		func(v *TeamUserWrapContext) { v.ManagerUserID += "x" }, func(v *TeamUserWrapContext) { v.ManagerPersonalOrganizationID += "x" }, func(v *TeamUserWrapContext) { v.ManagerDeviceID += "x" },
		func(v *TeamUserWrapContext) { v.ManagerMembershipID += "x" }, func(v *TeamUserWrapContext) { v.ManagerMembershipGeneration++ },
		func(v *TeamUserWrapContext) { v.ManagerAccessID += "x" }, func(v *TeamUserWrapContext) { v.ManagerAccessGeneration++ }, func(v *TeamUserWrapContext) { v.ManagerSigningPublicKey = userTestPublic(3) },
		func(v *TeamUserWrapContext) { v.Recipient.UserID += "x" }, func(v *TeamUserWrapContext) { v.Recipient.PersonalOrganizationID += "x" }, func(v *TeamUserWrapContext) { v.Recipient.PersonalVaultID += "x" },
		func(v *TeamUserWrapContext) { v.Recipient.RecipientKeyID += "x" }, func(v *TeamUserWrapContext) { v.Recipient.RecipientKeyGeneration++ }, func(v *TeamUserWrapContext) { v.Recipient.EncryptionPublicKey = userTestPublic(3) },
		func(v *TeamUserWrapContext) { v.TargetMembershipID += "x" }, func(v *TeamUserWrapContext) { v.TargetMembershipGeneration++ }, func(v *TeamUserWrapContext) { v.TargetAccessID += "x" }, func(v *TeamUserWrapContext) { v.TargetAccessGeneration++ }, func(v *TeamUserWrapContext) { v.TargetRole = TeamUserView },
		func(v *TeamUserWrapContext) { v.IssuedAtUnixSeconds++ }, func(v *TeamUserWrapContext) { v.ExpiresAtUnixSeconds-- }, func(v *TeamUserWrapContext) { v.ApprovalNonce = bytes.Repeat([]byte{7}, 32) },
	} {
		changed := context
		mutate(&changed)
		value, err := OpenTeamUserWrap(userTestScalar(1), envelope, changed, userTestPublic(2))
		userAssertRejected(t, value, err)
	}
	for _, malformed := range [][]byte{nil, envelope[:len(envelope)-1], append(bytes.Clone(envelope), 0), make([]byte, 4161)} {
		value, err := OpenTeamUserWrap(userTestScalar(1), malformed, context, userTestPublic(2))
		userAssertRejected(t, value, err)
	}
	value, err := OpenTeamUserWrap(userTestScalar(2), envelope, context, userTestPublic(2))
	userAssertRejected(t, value, err)
	value, err = OpenTeamUserWrap(userTestScalar(1), envelope, context, userTestPublic(3))
	userAssertRejected(t, value, err)
}

func TestTeamUserSignatureHashOnceRawAndAlternateS(t *testing.T) {
	context := userTestContext()
	envelope := userTestEnvelope(t, context)
	signature := envelope[len(envelope)-64:]
	transcript := envelope[:len(envelope)-64]
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	alternate := bytes.Clone(envelope)
	new(big.Int).Sub(elliptic.P256().Params().N, s).FillBytes(alternate[len(alternate)-32:])
	if err := VerifyTeamUserWrap(alternate, context, userTestPublic(2)); err != nil {
		t.Fatal("valid alternate-S rejected")
	}
	first, err := TeamUserWrapDigest(envelope, context, userTestPublic(2))
	if err != nil {
		t.Fatal(err)
	}
	second, err := TeamUserWrapDigest(alternate, context, userTestPublic(2))
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("signature malleability changed replay identity")
	}
	hash := sha256.Sum256(transcript)
	if !bytes.Equal(first, hash[:]) {
		t.Fatal("transcript hashed incorrectly")
	}
	der, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err := VerifyTeamUserWrap(append(bytes.Clone(transcript), der...), context, userTestPublic(2)); err == nil {
		t.Fatal("DER accepted")
	}
	private, _ := userSigningScalar(userTestScalar(2))
	double := sha256.Sum256(hash[:])
	r, s, err = ecdsa.Sign(rand.Reader, private, double[:])
	if err != nil {
		t.Fatal(err)
	}
	twice := bytes.Clone(envelope)
	r.FillBytes(twice[len(twice)-64 : len(twice)-32])
	s.FillBytes(twice[len(twice)-32:])
	if err := VerifyTeamUserWrap(twice, context, userTestPublic(2)); err == nil {
		t.Fatal("double-hash signature accepted")
	}
	for _, bad := range [][]byte{make([]byte, 32), elliptic.P256().Params().N.FillBytes(make([]byte, 32)), bytes.Repeat([]byte{255}, 32)} {
		for _, offset := range []int{len(envelope) - 64, len(envelope) - 32} {
			invalid := bytes.Clone(envelope)
			copy(invalid[offset:offset+32], bad)
			if err := VerifyTeamUserWrap(invalid, context, userTestPublic(2)); err == nil {
				t.Fatal("invalid signature scalar accepted")
			}
		}
	}
}

func TestTeamUserAuthenticationBeforePlaintext(t *testing.T) {
	context := userTestContext()
	envelope := userTestEnvelope(t, context)
	private, _ := userSigningScalar(userTestScalar(2))
	// A valid manager signature does not prove AEAD correctness. Re-sign mutated
	// ciphertext and nonce, and prove no plaintext is returned after failed AEAD.
	for _, offset := range []int{len(envelope) - 64 - 1, len(envelope) - 64 - 48 - 1} {
		invalid := bytes.Clone(envelope)
		invalid[offset] ^= 1
		digest := sha256.Sum256(invalid[:len(invalid)-64])
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		r.FillBytes(invalid[len(invalid)-64 : len(invalid)-32])
		s.FillBytes(invalid[len(invalid)-32:])
		if err := VerifyTeamUserWrap(invalid, context, userTestPublic(2)); err != nil {
			t.Fatal("synthetic signature rejected")
		}
		value, err := OpenTeamUserWrap(userTestScalar(1), invalid, context, userTestPublic(2))
		userAssertRejected(t, value, err)
	}
}

func TestTeamUserSealValidationAndRedactedSignerFailure(t *testing.T) {
	context := userTestContext()
	for _, test := range []struct{ epoch, ephemeral, nonce, signer []byte }{
		{nil, userTestScalar(3), make([]byte, 12), userTestScalar(2)},
		{make([]byte, 32), make([]byte, 32), make([]byte, 12), userTestScalar(2)},
		{make([]byte, 32), userTestScalar(3), make([]byte, 11), userTestScalar(2)},
		{make([]byte, 32), userTestScalar(3), make([]byte, 12), userTestScalar(3)},
	} {
		value, err := SealTeamUserWrap(test.epoch, test.ephemeral, test.nonce, context, userTestSigner(test.signer))
		userAssertRejected(t, value, err)
	}
	value, err := SealTeamUserWrap(make([]byte, 32), userTestScalar(3), make([]byte, 12), context, nil)
	userAssertRejected(t, value, err)
	value, err = SealTeamUserWrap(make([]byte, 32), userTestScalar(3), make([]byte, 12), context, func([]byte) ([]byte, error) { return nil, errors.New("private diagnostic must not escape") })
	userAssertRejected(t, value, err)
}

func FuzzUserRecipientParsers(f *testing.F) {
	identity, _ := userTestIdentity().CanonicalBytes()
	context, _ := userTestContext().CanonicalBytes()
	f.Add(identity)
	f.Add(context)
	f.Add([]byte{})
	f.Add([]byte{1, 1, 255, 255})
	f.Fuzz(func(t *testing.T, input []byte) {
		if identity, err := ParseUserRecipientIdentity(input); err == nil {
			encoded, err := identity.CanonicalBytes()
			if err != nil || !bytes.Equal(encoded, input) {
				t.Fatal("noncanonical identity accepted")
			}
		}
		if context, err := ParseTeamUserWrapContext(input); err == nil {
			encoded, err := context.CanonicalBytes()
			if err != nil || !bytes.Equal(encoded, input) {
				t.Fatal("noncanonical context accepted")
			}
		}
		_, _ = UserRecipientBundleDigest(input)
		_, _ = OpenUserRecipientBundle(make([]byte, 32), input, userTestIdentity())
		_, _ = OpenTeamUserWrap(userTestScalar(1), input, userTestContext(), userTestPublic(2))
	})
}

func userSigningScalar(value []byte) (*ecdsa.PrivateKey, error) {
	key, err := userScalar(value)
	if err != nil {
		return nil, ErrInvalid
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), key.PublicKey().Bytes())
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: new(big.Int).SetBytes(value)}, nil
}

func userTestSigner(scalar []byte) func([]byte) ([]byte, error) {
	return func(digest []byte) ([]byte, error) {
		private, err := userSigningScalar(scalar)
		if err != nil {
			return nil, err
		}
		r, s, err := ecdsa.Sign(rand.Reader, private, digest)
		if err != nil {
			return nil, err
		}
		signature := make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
		return signature, nil
	}
}

func TestTeamUserRejectBeforeSigningAndRejectMalformedSignerOutput(t *testing.T) {
	context := userTestContext()
	invalid := context
	invalid.Version = 2
	called := false
	value, err := SealTeamUserWrap(make([]byte, 32), userTestScalar(3), make([]byte, 12), invalid, func([]byte) ([]byte, error) { called = true; return make([]byte, 64), nil })
	userAssertRejected(t, value, err)
	if called {
		t.Fatal("invalid context invoked signer")
	}
	for _, length := range []int{0, 32, 63, 64, 65, 72} {
		value, err := SealTeamUserWrap(make([]byte, 32), userTestScalar(3), make([]byte, 12), context, func([]byte) ([]byte, error) { return make([]byte, length), nil })
		userAssertRejected(t, value, err)
	}
}
