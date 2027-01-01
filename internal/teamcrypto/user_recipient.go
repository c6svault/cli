package teamcrypto

// Dormant RFC 0010 candidate primitives only. These functions neither establish
// account/device trust nor admit a grant, persist a nonce, or activate Team access.
// Callers must independently authenticate all expected identities/state. The
// explicit scalar/nonce inputs support public vectors; live callers would have
// to generate fresh independent randomness. There are intentionally no callers.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"math/big"
	"strings"
	"unicode/utf8"
)

const (
	userRecipientVersion    byte = 1
	userRecipientSuite      byte = 1
	userRecipientMaxBytes        = 4096
	userIdentityDomain           = "c6s.user-recipient.identity.v1\x00"
	userPrivateDomain            = "c6s.user-recipient.private-key-wrap.v1\x00"
	userPrivateAADDomain         = "c6s.user-recipient.private-key-wrap.aad.v1\x00"
	userBundleDomain             = "c6s.user-recipient.bundle.v1\x00"
	teamUserWrapDomain           = "c6s.team-vault.user-wrap.v1\x00"
	teamUserWrapAADDomain        = "c6s.team-vault.user-wrap.aad.v1\x00"
	teamUserSignatureDomain      = "c6s.team-vault.user-wrap.signature.v1\x00"
	TeamUserBootstrap       byte = 1
	TeamUserGrant           byte = 2
	TeamUserRotate          byte = 3
	TeamUserView            byte = 1
	TeamUserEdit            byte = 2
	TeamUserManage          byte = 3
)

// UserRecipientIdentity is B from RFC 0010. It is public candidate data, not
// authenticated identity. Typed-ID and account ownership checks are separate.
type UserRecipientIdentity struct {
	Version                byte
	Suite                  byte
	UserID                 string
	PersonalOrganizationID string
	PersonalVaultID        string
	RecipientKeyID         string
	RecipientKeyGeneration uint64
	EncryptionPublicKey    []byte
}

func (identity UserRecipientIdentity) CanonicalBytes() ([]byte, error) {
	if identity.Version != userRecipientVersion || identity.Suite != userRecipientSuite ||
		!userPositive(identity.RecipientKeyGeneration) || !userPoint(identity.EncryptionPublicKey) {
		return nil, ErrInvalid
	}
	out := []byte{identity.Version, identity.Suite}
	for _, value := range []string{identity.UserID, identity.PersonalOrganizationID, identity.PersonalVaultID, identity.RecipientKeyID} {
		if !userText(value) {
			return nil, ErrInvalid
		}
		out = userAppendText(out, value)
	}
	out = userAppendU64(out, identity.RecipientKeyGeneration)
	out = append(out, identity.EncryptionPublicKey...)
	return out, nil
}

func ParseUserRecipientIdentity(encoded []byte) (UserRecipientIdentity, error) {
	if len(encoded) > userRecipientMaxBytes {
		return UserRecipientIdentity{}, ErrInvalid
	}
	parser := userReader{data: encoded}
	identity := parser.identity()
	if parser.failed || parser.offset != len(encoded) {
		return UserRecipientIdentity{}, ErrInvalid
	}
	canonical, err := identity.CanonicalBytes()
	if err != nil || !bytes.Equal(canonical, encoded) {
		return UserRecipientIdentity{}, ErrInvalid
	}
	return identity, nil
}

func (identity UserRecipientIdentity) Fingerprint() ([]byte, error) {
	encoded, err := identity.CanonicalBytes()
	if err != nil {
		return nil, ErrInvalid
	}
	digest := sha256.Sum256(append([]byte(userIdentityDomain), encoded...))
	return digest[:], nil
}

// SealUserRecipientBundle protects a separate recipient scalar under the existing
// Personal root. It never changes the Personal root or legacy envelope formats.
func SealUserRecipientBundle(root, scalar, nonce []byte, identity UserRecipientIdentity) ([]byte, error) {
	encoded, err := identity.CanonicalBytes()
	private, privateErr := userScalar(scalar)
	if err != nil || privateErr != nil || len(root) != 32 || len(nonce) != 12 ||
		!bytes.Equal(private.PublicKey().Bytes(), identity.EncryptionPublicKey) {
		return nil, ErrInvalid
	}
	key, err := userKDF(root, userPrivateDomain, encoded)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	aead, err := userAEAD(key)
	if err != nil {
		return nil, ErrInvalid
	}
	aad := append([]byte(userPrivateAADDomain), encoded...)
	wrapped := aead.Seal(nil, nonce, scalar, aad)
	result := append(encoded, nonce...)
	return append(result, wrapped...), nil
}

// OpenUserRecipientBundle requires B pinned independently of the bundle. It
// authenticates the decrypted scalar/public pair before returning private data.
func OpenUserRecipientBundle(root, bundle []byte, expected UserRecipientIdentity) ([]byte, error) {
	encoded, err := expected.CanonicalBytes()
	if err != nil || len(root) != 32 || len(bundle) > userRecipientMaxBytes || len(bundle) != len(encoded)+60 ||
		!bytes.Equal(bundle[:len(encoded)], encoded) {
		return nil, ErrInvalid
	}
	key, err := userKDF(root, userPrivateDomain, encoded)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	aead, err := userAEAD(key)
	if err != nil {
		return nil, ErrInvalid
	}
	scalar, err := aead.Open(nil, bundle[len(encoded):len(encoded)+12], bundle[len(encoded)+12:], append([]byte(userPrivateAADDomain), encoded...))
	if err != nil {
		return nil, ErrInvalid
	}
	private, err := userScalar(scalar)
	if err != nil || !bytes.Equal(private.PublicKey().Bytes(), expected.EncryptionPublicKey) {
		clear(scalar)
		return nil, ErrInvalid
	}
	return scalar, nil
}

// UserRecipientBundleDigest validates the public framing only; this digest is
// neither registration authority nor proof that the encrypted scalar is valid.
func UserRecipientBundleDigest(bundle []byte) ([]byte, error) {
	if len(bundle) > userRecipientMaxBytes || len(bundle) < 60 {
		return nil, ErrInvalid
	}
	if _, err := ParseUserRecipientIdentity(bundle[:len(bundle)-60]); err != nil {
		return nil, ErrInvalid
	}
	digest := sha256.Sum256(append([]byte(userBundleDomain), bundle...))
	return digest[:], nil
}

// TeamUserWrapContext is the full C binding. None of these caller-supplied fields
// proves current authorization, and a constructor cannot make them trusted.
type TeamUserWrapContext struct {
	Version                       byte
	Operation                     byte
	Suite                         byte
	TeamOrganizationID            string
	TeamVaultID                   string
	BaseEpoch                     uint64
	TargetEpoch                   uint64
	VaultStateVersion             uint64
	ManagerUserID                 string
	ManagerPersonalOrganizationID string
	ManagerDeviceID               string
	ManagerMembershipID           string
	ManagerMembershipGeneration   uint64
	ManagerAccessID               string
	ManagerAccessGeneration       uint64
	ManagerRole                   byte
	ManagerSigningPublicKey       []byte
	Recipient                     UserRecipientIdentity
	TargetMembershipID            string
	TargetMembershipGeneration    uint64
	TargetAccessID                string
	TargetAccessGeneration        uint64
	TargetRole                    byte
	IssuedAtUnixSeconds           uint64
	ExpiresAtUnixSeconds          uint64
	ApprovalNonce                 []byte
}

func (context TeamUserWrapContext) CanonicalBytes() ([]byte, error) {
	recipient, err := context.Recipient.CanonicalBytes()
	if err != nil || context.Version != userRecipientVersion || context.Suite != userRecipientSuite ||
		context.ManagerRole != TeamUserManage || context.TargetRole < TeamUserView || context.TargetRole > TeamUserManage ||
		!userPoint(context.ManagerSigningPublicKey) || len(context.ApprovalNonce) != 32 {
		return nil, ErrInvalid
	}
	for _, n := range []uint64{context.TargetEpoch, context.VaultStateVersion, context.ManagerMembershipGeneration,
		context.ManagerAccessGeneration, context.TargetMembershipGeneration, context.TargetAccessGeneration,
		context.IssuedAtUnixSeconds, context.ExpiresAtUnixSeconds} {
		if !userPositive(n) {
			return nil, ErrInvalid
		}
	}
	if context.ExpiresAtUnixSeconds <= context.IssuedAtUnixSeconds || context.ExpiresAtUnixSeconds-context.IssuedAtUnixSeconds > 300 {
		return nil, ErrInvalid
	}
	switch context.Operation {
	case TeamUserBootstrap:
		if context.BaseEpoch != 0 || context.TargetEpoch != 1 || context.ManagerUserID != context.Recipient.UserID ||
			context.ManagerPersonalOrganizationID != context.Recipient.PersonalOrganizationID ||
			context.ManagerMembershipID != context.TargetMembershipID || context.ManagerMembershipGeneration != context.TargetMembershipGeneration ||
			context.ManagerAccessID != context.TargetAccessID || context.ManagerAccessGeneration != context.TargetAccessGeneration ||
			context.TargetRole != TeamUserManage {
			return nil, ErrInvalid
		}
	case TeamUserGrant:
		if !userPositive(context.BaseEpoch) || context.BaseEpoch != context.TargetEpoch {
			return nil, ErrInvalid
		}
	case TeamUserRotate:
		if !userPositive(context.BaseEpoch) || context.BaseEpoch >= math.MaxInt64 || context.TargetEpoch != context.BaseEpoch+1 {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrInvalid
	}
	for _, value := range []string{context.TeamOrganizationID, context.TeamVaultID, context.ManagerUserID,
		context.ManagerPersonalOrganizationID, context.ManagerDeviceID, context.ManagerMembershipID,
		context.ManagerAccessID, context.TargetMembershipID, context.TargetAccessID} {
		if !userText(value) {
			return nil, ErrInvalid
		}
	}
	out := []byte{context.Version, context.Operation, context.Suite}
	out = userAppendText(out, context.TeamOrganizationID)
	out = userAppendText(out, context.TeamVaultID)
	for _, n := range []uint64{context.BaseEpoch, context.TargetEpoch, context.VaultStateVersion} {
		out = userAppendU64(out, n)
	}
	for _, value := range []string{context.ManagerUserID, context.ManagerPersonalOrganizationID, context.ManagerDeviceID, context.ManagerMembershipID} {
		out = userAppendText(out, value)
	}
	out = userAppendU64(out, context.ManagerMembershipGeneration)
	out = userAppendText(out, context.ManagerAccessID)
	out = userAppendU64(out, context.ManagerAccessGeneration)
	out = append(out, context.ManagerRole)
	out = append(out, context.ManagerSigningPublicKey...)
	out = append(out, recipient...)
	out = userAppendText(out, context.TargetMembershipID)
	out = userAppendU64(out, context.TargetMembershipGeneration)
	out = userAppendText(out, context.TargetAccessID)
	out = userAppendU64(out, context.TargetAccessGeneration)
	out = append(out, context.TargetRole)
	out = userAppendU64(out, context.IssuedAtUnixSeconds)
	out = userAppendU64(out, context.ExpiresAtUnixSeconds)
	out = append(out, context.ApprovalNonce...)
	if len(out) > userRecipientMaxBytes {
		return nil, ErrInvalid
	}
	return out, nil
}

func ParseTeamUserWrapContext(encoded []byte) (TeamUserWrapContext, error) {
	if len(encoded) > userRecipientMaxBytes {
		return TeamUserWrapContext{}, ErrInvalid
	}
	parser := userReader{data: encoded}
	context := parser.context()
	if parser.failed || parser.offset != len(encoded) {
		return TeamUserWrapContext{}, ErrInvalid
	}
	canonical, err := context.CanonicalBytes()
	if err != nil || !bytes.Equal(canonical, encoded) {
		return TeamUserWrapContext{}, ErrInvalid
	}
	return context, nil
}

// ValidateAdmissionTime is only the candidate admission-time check. now must come
// from an independently trusted, rollback-checked clock. Do not apply freshness
// to already committed wraps: ordinary signing-device retirement and issuance
// expiry do not erase historical evidence. Current authorization is separate.
func (context TeamUserWrapContext) ValidateAdmissionTime(now uint64) error {
	if _, err := context.CanonicalBytes(); err != nil || !userPositive(now) {
		return ErrInvalid
	}
	if now >= context.ExpiresAtUnixSeconds ||
		(context.IssuedAtUnixSeconds > now && context.IssuedAtUnixSeconds-now > 30) {
		return ErrInvalid
	}
	return nil
}

// SealTeamUserWrap returns the original signed T followed by raw64 signature.
// Scalar/nonce arguments must be independently fresh outside public-vector tests.
// signDigest receives D (already SHA-256 hashed exactly once), and returns raw64.
// It can use a protected signing key without exporting its scalar. The returned
// signature is checked; a callback does not establish manager authority.
func SealTeamUserWrap(epochKey, ephemeralScalar, nonce []byte, context TeamUserWrapContext, signDigest func([]byte) ([]byte, error)) ([]byte, error) {
	encoded, err := context.CanonicalBytes()
	ephemeral, ephemeralErr := userScalar(ephemeralScalar)
	if err != nil || ephemeralErr != nil || len(epochKey) != 32 || len(nonce) != 12 || signDigest == nil {
		return nil, ErrInvalid
	}
	recipient, err := ecdh.P256().NewPublicKey(context.Recipient.EncryptionPublicKey)
	if err != nil {
		return nil, ErrInvalid
	}
	shared, err := ephemeral.ECDH(recipient)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(shared)
	key, err := userKDF(shared, teamUserWrapDomain, encoded)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	aead, err := userAEAD(key)
	if err != nil {
		return nil, ErrInvalid
	}
	ephemeralPublic := ephemeral.PublicKey().Bytes()
	aad := append(append([]byte(teamUserWrapAADDomain), encoded...), ephemeralPublic...)
	wrapped := aead.Seal(nil, nonce, epochKey, aad)
	transcript := append([]byte(teamUserSignatureDomain), encoded...)
	transcript = append(transcript, ephemeralPublic...)
	transcript = append(transcript, nonce...)
	transcript = append(transcript, wrapped...)
	if len(transcript) > userRecipientMaxBytes {
		return nil, ErrInvalid
	}
	digest := sha256.Sum256(transcript)
	signature, err := signDigest(digest[:])
	if err != nil || len(signature) != 64 {
		return nil, ErrInvalid
	}
	envelope := append(transcript, signature...)
	if VerifyTeamUserWrap(envelope, context, context.ManagerSigningPublicKey) != nil {
		return nil, ErrInvalid
	}
	return envelope, nil
}

// VerifyTeamUserWrap verifies syntax, exact expected context and a signature with
// an independently authenticated manager key (or retained admission evidence for
// a committed wrap). It does not validate current access, nonce or state fences.
func VerifyTeamUserWrap(envelope []byte, expected TeamUserWrapContext, trustedManagerPublic []byte) error {
	_, _, _, err := userVerifiedEnvelope(envelope, expected, trustedManagerPublic)
	return err
}

// OpenTeamUserWrap performs no admission freshness check. The caller supplies
// independently authenticated immutable admitted C, pinned recipient and
// historical signer evidence, then separately enforces CURRENT authorization.
// An admitted C retains its original vaultStateVersion; it is not rewritten to
// the latest state. This primitive does not prove that the old C is still usable.
func OpenTeamUserWrap(recipientScalar, envelope []byte, expected TeamUserWrapContext, trustedManagerPublic []byte) ([]byte, error) {
	encoded, tail, _, err := userVerifiedEnvelope(envelope, expected, trustedManagerPublic)
	if err != nil {
		return nil, ErrInvalid
	}
	private, err := userScalar(recipientScalar)
	if err != nil || !bytes.Equal(private.PublicKey().Bytes(), expected.Recipient.EncryptionPublicKey) {
		return nil, ErrInvalid
	}
	ephemeral, err := ecdh.P256().NewPublicKey(tail[:65])
	if err != nil {
		return nil, ErrInvalid
	}
	shared, err := private.ECDH(ephemeral)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(shared)
	key, err := userKDF(shared, teamUserWrapDomain, encoded)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	aead, err := userAEAD(key)
	if err != nil {
		return nil, ErrInvalid
	}
	aad := append(append([]byte(teamUserWrapAADDomain), encoded...), tail[:65]...)
	plaintext, err := aead.Open(nil, tail[65:77], tail[77:125], aad)
	if err != nil || len(plaintext) != 32 {
		clear(plaintext)
		return nil, ErrInvalid
	}
	return plaintext, nil
}

// TeamUserWrapDigest identifies the original transcript rather than malleable
// ECDSA signature bytes. It first verifies against independently trusted inputs.
func TeamUserWrapDigest(envelope []byte, expected TeamUserWrapContext, trustedManagerPublic []byte) ([]byte, error) {
	_, _, digest, err := userVerifiedEnvelope(envelope, expected, trustedManagerPublic)
	if err != nil {
		return nil, ErrInvalid
	}
	return digest, nil
}

func userVerifiedEnvelope(envelope []byte, expected TeamUserWrapContext, trustedManagerPublic []byte) ([]byte, []byte, []byte, error) {
	if len(envelope) > userRecipientMaxBytes+64 {
		return nil, nil, nil, ErrInvalid
	}
	encoded, err := expected.CanonicalBytes()
	if err != nil || !userPoint(trustedManagerPublic) || !bytes.Equal(trustedManagerPublic, expected.ManagerSigningPublicKey) {
		return nil, nil, nil, ErrInvalid
	}
	header := append([]byte(teamUserSignatureDomain), encoded...)
	if len(envelope) != len(header)+125+64 || !bytes.Equal(envelope[:len(header)], header) {
		return nil, nil, nil, ErrInvalid
	}
	tail := envelope[len(header) : len(envelope)-64]
	if !userPoint(tail[:65]) {
		return nil, nil, nil, ErrInvalid
	}
	signature := envelope[len(envelope)-64:]
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	n := elliptic.P256().Params().N
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return nil, nil, nil, ErrInvalid
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), trustedManagerPublic)
	digest := sha256.Sum256(envelope[:len(envelope)-64])
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], r, s) {
		return nil, nil, nil, ErrInvalid
	}
	return encoded, tail, digest[:], nil
}

func userPositive(value uint64) bool { return value > 0 && value <= math.MaxInt64 }
func userText(value string) bool {
	return len(value) > 0 && len(value) <= 128 && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}
func userPoint(value []byte) bool {
	if len(value) != 65 || value[0] != 4 {
		return false
	}
	_, err := ecdh.P256().NewPublicKey(value)
	return err == nil
}
func userScalar(value []byte) (*ecdh.PrivateKey, error) {
	if len(value) != 32 {
		return nil, ErrInvalid
	}
	key, err := ecdh.P256().NewPrivateKey(value)
	if err != nil {
		return nil, ErrInvalid
	}
	return key, nil
}
func userKDF(secret []byte, domain string, context []byte) ([]byte, error) {
	if len(secret) != 32 {
		return nil, ErrInvalid
	}
	return hkdf.Key(sha256.New, secret, nil, domain+string(context), 32)
}
func userAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalid
	}
	return cipher.NewGCM(block)
}
func userAppendText(out []byte, value string) []byte {
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}
func userAppendU64(out []byte, value uint64) []byte { return binary.BigEndian.AppendUint64(out, value) }

// The outer input is bounded before constructing a reader. Every take checks
// remaining bytes before allocation; returned public slices are owned copies.
type userReader struct {
	data   []byte
	offset int
	failed bool
}

func (reader *userReader) take(size int) []byte {
	if reader.failed || size < 0 || size > len(reader.data)-reader.offset {
		reader.failed = true
		return nil
	}
	value := bytes.Clone(reader.data[reader.offset : reader.offset+size])
	reader.offset += size
	return value
}
func (reader *userReader) u8() byte {
	value := reader.take(1)
	if value == nil {
		return 0
	}
	return value[0]
}
func (reader *userReader) u64() uint64 {
	value := reader.take(8)
	if value == nil {
		return 0
	}
	return binary.BigEndian.Uint64(value)
}
func (reader *userReader) text() string {
	length := reader.take(2)
	if length == nil {
		return ""
	}
	size := int(binary.BigEndian.Uint16(length))
	if size < 1 || size > 128 {
		reader.failed = true
		return ""
	}
	return string(reader.take(size))
}
func (reader *userReader) identity() UserRecipientIdentity {
	return UserRecipientIdentity{Version: reader.u8(), Suite: reader.u8(), UserID: reader.text(),
		PersonalOrganizationID: reader.text(), PersonalVaultID: reader.text(), RecipientKeyID: reader.text(),
		RecipientKeyGeneration: reader.u64(), EncryptionPublicKey: reader.take(65)}
}
func (reader *userReader) context() TeamUserWrapContext {
	return TeamUserWrapContext{Version: reader.u8(), Operation: reader.u8(), Suite: reader.u8(),
		TeamOrganizationID: reader.text(), TeamVaultID: reader.text(), BaseEpoch: reader.u64(), TargetEpoch: reader.u64(), VaultStateVersion: reader.u64(),
		ManagerUserID: reader.text(), ManagerPersonalOrganizationID: reader.text(), ManagerDeviceID: reader.text(),
		ManagerMembershipID: reader.text(), ManagerMembershipGeneration: reader.u64(), ManagerAccessID: reader.text(), ManagerAccessGeneration: reader.u64(),
		ManagerRole: reader.u8(), ManagerSigningPublicKey: reader.take(65), Recipient: reader.identity(),
		TargetMembershipID: reader.text(), TargetMembershipGeneration: reader.u64(), TargetAccessID: reader.text(), TargetAccessGeneration: reader.u64(), TargetRole: reader.u8(),
		IssuedAtUnixSeconds: reader.u64(), ExpiresAtUnixSeconds: reader.u64(), ApprovalNonce: reader.take(32)}
}
