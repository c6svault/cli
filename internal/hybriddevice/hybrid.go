// Package hybriddevice implements the CLI side of the device key wrap V2 candidate and the
// CLI bundle of RFC 0025: hybrid device keys, their enrolment, and deliveries of a bundle.
package hybriddevice

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
)

const (
	Algorithm = "mlkem768-p256-hkdf-sha256-aes256gcm-v2"

	EncryptionPublicKeyBytes = 1249
	SigningPublicKeyBytes    = mldsa.MLDSA65PublicKeySize
	// PrivateKeyBytes is the size of the two seeds that a CLI stores.
	PrivateKeyBytes = 64

	encapsulatedBytes = 1153
	wrappedBytes      = 80
	nonceBytes        = 32
	maxWindowSeconds  = 300

	// suite is KEM MLKEM768-P256, KDF HKDF-SHA-256 and AEAD AES-256-GCM.
	suite              = "\x00\x50\x00\x01\x00\x02"
	enrolmentContext   = "c6s.device.hybrid-keys.v1"
	approvalContext    = "c6s.device.approval.v2"
	bundleDomain       = "c6s.vault.agent-wrap.v2\x00"
	confirmationDomain = "c6s.device.approval-confirmation.v1\x00"
	conversionDomain   = "c6s.vault.conversion-confirmation.v1\x00"
)

var ErrInvalid = errors.New("invalid post-quantum device key data")

// Keys are a CLI's software keys: it has no Secure Enclave.
type Keys struct {
	seed       []byte
	encryption hpke.PrivateKey
	signing    *mldsa.PrivateKey
}

func NewKeys(random io.Reader) (Keys, error) {
	seed := make([]byte, PrivateKeyBytes)
	if _, err := io.ReadFull(random, seed); err != nil {
		return Keys{}, ErrInvalid
	}
	return ParseKeys(seed)
}

func ParseKeys(seed []byte) (Keys, error) {
	if len(seed) != PrivateKeyBytes {
		return Keys{}, ErrInvalid
	}
	seed = bytes.Clone(seed)
	encryption, err := hpke.MLKEM768P256().NewPrivateKey(seed[:32])
	if err != nil {
		return Keys{}, ErrInvalid
	}
	signing, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[32:])
	if err != nil {
		return Keys{}, ErrInvalid
	}
	return Keys{seed, encryption, signing}, nil
}

func (k Keys) Bytes() []byte               { return bytes.Clone(k.seed) }
func (k Keys) EncryptionPublicKey() []byte { return k.encryption.PublicKey().Bytes() }
func (k Keys) SigningPublicKey() []byte    { return k.signing.PublicKey().Bytes() }

// SignEnrolment proves possession of the ML-DSA-65 key.
func (k Keys) SignEnrolment(statement []byte) ([]byte, error) {
	return k.signing.Sign(nil, statement, &mldsa.Options{Context: enrolmentContext})
}

// Enrolment binds a device's hybrid keys to the P-256 signing key that it already has.
type Enrolment struct {
	EncryptionPublicKey, SigningPublicKey []byte
	IssuedAt                              uint64
	P256Signature, MLDSASignature         []byte
}

// Statement is what both keys sign. p256SigningKey is the device's existing key.
func (e Enrolment) Statement(organizationID, deviceID string, p256SigningKey []byte) ([]byte, error) {
	if organizationID == "" || deviceID == "" || len(p256SigningKey) != 65 ||
		len(e.EncryptionPublicKey) != EncryptionPublicKeyBytes || len(e.SigningPublicKey) != SigningPublicKeyBytes {
		return nil, ErrInvalid
	}
	statement := appendFields([]byte(enrolmentContext+"\x00"+suite), []byte(organizationID), []byte(deviceID),
		p256SigningKey, e.EncryptionPublicKey, e.SigningPublicKey)
	return binary.BigEndian.AppendUint64(statement, e.IssuedAt), nil
}

// Valid checks both signatures. p256SigningKey comes from the device's own record.
func (e Enrolment) Valid(organizationID, deviceID string, p256SigningKey []byte) bool {
	statement, err := e.Statement(organizationID, deviceID, p256SigningKey)
	return err == nil && signed(statement, enrolmentContext, p256SigningKey, e.P256Signature, e.SigningPublicKey, e.MLDSASignature)
}

// Approver is the device that made a delivery, as the server describes it.
type Approver struct {
	DeviceID       string
	P256SigningKey []byte
	Enrolment      Enrolment
}

// Delivery is a bundle sealed to one CLI, with the approver's two signatures.
type Delivery struct {
	EncapsulatedKey, WrappedBundle, ApprovalNonce []byte
	IssuedAt, ExpiresAt                           uint64
	P256Signature, MLDSASignature                 []byte
}

// Recipient names the CLI and vault that a delivery is for.
type Recipient struct{ OrganizationID, VaultID, DeviceID string }

// Open checks both signatures and opens the bundle. The server relays the approver's keys, so
// this alone does not prove who the approver is: confirmed reports that the approver also held
// what conversionValue was made from, which is the vault root before a conversion.
func (d Delivery) Open(keys Keys, recipient Recipient, approver Approver, conversionValue []byte) (bundle []byte, confirmed bool, err error) {
	fail := func() ([]byte, bool, error) { return nil, false, ErrInvalid }
	if recipient.OrganizationID == "" || recipient.VaultID == "" || recipient.DeviceID == "" || approver.DeviceID == "" ||
		approver.DeviceID == recipient.DeviceID || len(d.EncapsulatedKey) != encapsulatedBytes || len(d.WrappedBundle) != wrappedBytes ||
		len(d.ApprovalNonce) != nonceBytes || d.ExpiresAt <= d.IssuedAt || d.ExpiresAt-d.IssuedAt > maxWindowSeconds {
		return fail()
	}
	target := keys.EncryptionPublicKey()
	if !approver.Enrolment.Valid(recipient.OrganizationID, approver.DeviceID, approver.P256SigningKey) ||
		!signed(d.transcript(recipient, approver.DeviceID, target, d.ApprovalNonce), approvalContext,
			approver.P256SigningKey, d.P256Signature, approver.Enrolment.SigningPublicKey, d.MLDSASignature) {
		return fail()
	}
	info := appendFields([]byte(bundleDomain+suite), []byte(recipient.OrganizationID), []byte(recipient.VaultID), []byte(recipient.DeviceID))
	bundle, err = hpke.Open(keys.encryption, hpke.HKDFSHA256(), hpke.AES256GCM(), info, append(bytes.Clone(d.EncapsulatedKey), d.WrappedBundle...))
	if err != nil {
		return fail()
	}
	return bundle, len(conversionValue) == 32 && hmac.Equal(d.ApprovalNonce, d.confirmation(conversionValue, recipient, approver, target)), nil
}

func (d Delivery) transcript(recipient Recipient, approverID string, target, nonce []byte) []byte {
	transcript := appendFields([]byte(approvalContext+"\x00"+suite), []byte(recipient.OrganizationID), []byte(recipient.VaultID),
		[]byte(approverID), []byte(recipient.DeviceID), target, d.EncapsulatedKey, d.WrappedBundle, nonce)
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(transcript, d.IssuedAt), d.ExpiresAt)
}

func (d Delivery) confirmation(value []byte, recipient Recipient, approver Approver, target []byte) []byte {
	mac := hmac.New(sha256.New, value)
	mac.Write(appendFields([]byte(confirmationDomain), approver.P256SigningKey, approver.Enrolment.SigningPublicKey,
		d.transcript(recipient, approver.DeviceID, target, make([]byte, nonceBytes))))
	return mac.Sum(nil)
}

// ConversionValue lets this CLI recognize the new bundle after a conversion of the vault. Only
// this CLI and devices with the present vault root can compute it.
func ConversionValue(channelKey []byte) ([]byte, error) {
	if len(channelKey) != 32 {
		return nil, ErrInvalid
	}
	return hkdf.Key(sha256.New, channelKey, nil, conversionDomain, 32)
}

func signed(message []byte, context string, p256Key, p256Signature, mldsaKey, mldsaSignature []byte) bool {
	classical, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), p256Key)
	if err != nil || len(p256Signature) != 64 {
		return false
	}
	postQuantum, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mldsaKey)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(message)
	return ecdsa.Verify(classical, digest[:], new(big.Int).SetBytes(p256Signature[:32]), new(big.Int).SetBytes(p256Signature[32:])) &&
		mldsa.Verify(postQuantum, message, mldsaSignature, &mldsa.Options{Context: context}) == nil
}

func appendFields(target []byte, values ...[]byte) []byte {
	for _, value := range values {
		target = append(binary.BigEndian.AppendUint32(target, uint32(len(value))), value...)
	}
	return target
}
