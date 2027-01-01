package sealedresult

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"strings"
	"time"
)

const (
	KEMP256       = 0x0010
	KEMXWing      = 0x647a // ML-KEM-768 with X25519
	kdfHKDFSHA256 = 0x0001
	aeadAES256GCM = 0x0002

	resultDomain = "c6s.request.result.v1\x00"
	otpDomain    = "c6s.request.otp.v1\x00"
)

// Binding is the exact request and approver that a result was sealed for.
type Binding struct {
	OrganizationID   string
	RequestID        string
	SourceDeviceID   string
	ApproverDeviceID string
	IntentDigest     []byte
}

func (b Binding) valid() bool {
	return b.OrganizationID != "" && b.RequestID != "" && b.SourceDeviceID != "" && b.ApproverDeviceID != "" && len(b.IntentDigest) == 32
}

// AttachmentKey opens one approved file and nothing else.
type AttachmentKey struct {
	ContentKey      []byte
	PlaintextLength int
	PlaintextSHA256 string
}

// Result holds only what the approver released, keyed by reviewed binding name.
type Result struct {
	Values      map[string]string
	Attachments map[string]AttachmentKey
	OTPKeys     map[string][]byte
}

type resultDocument struct {
	SchemaVersion int                           `json:"schemaVersion"`
	Values        map[string]string             `json:"values"`
	Attachments   map[string]attachmentDocument `json:"attachments"`
	OTP           map[string]otpDocument        `json:"otp"`
}

type attachmentDocument struct {
	ContentKey      string `json:"contentKey"`
	PlaintextLength *int   `json:"plaintextLength"`
	PlaintextSHA256 string `json:"plaintextSHA256"`
}

type otpDocument struct {
	Key string `json:"key"`
}

var encapsulatedKeyBytes = map[uint16]int{KEMP256: 65, KEMXWing: 1120}

// Open accepts only a suite this CLI offered in its request.
func Open(privateKey []byte, binding Binding, sealed []byte) (Result, error) {
	if !binding.valid() || len(sealed) < 6 ||
		binary.BigEndian.Uint16(sealed[2:]) != kdfHKDFSHA256 ||
		binary.BigEndian.Uint16(sealed[4:]) != aeadAES256GCM {
		return Result{}, ErrInvalid
	}
	enc, rest, ok := cut(sealed[6:])
	kem := binary.BigEndian.Uint16(sealed)
	if !ok || len(enc) == 0 || len(enc) != encapsulatedKeyBytes[kem] {
		return Result{}, ErrInvalid
	}
	ciphertext, rest, ok := cut(rest)
	if !ok || len(rest) != 0 {
		return Result{}, ErrInvalid
	}
	key, err := recipientKey(privateKey, kem)
	if err != nil {
		return Result{}, ErrInvalid
	}
	info := append([]byte(resultDomain), sealed[:6]...)
	info = appendText(info, binding.OrganizationID, binding.RequestID, binding.SourceDeviceID, binding.ApproverDeviceID)
	recipient, err := hpke.NewRecipient(enc, key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return Result{}, ErrInvalid
	}
	plaintext, err := recipient.Open(binding.IntentDigest, ciphertext)
	if err != nil {
		return Result{}, ErrInvalid
	}
	defer clear(plaintext)
	return parseResult(plaintext)
}

func parseResult(plaintext []byte) (Result, error) {
	var document resultDocument
	if json.Unmarshal(plaintext, &document, json.RejectUnknownMembers(true)) != nil || document.SchemaVersion != 1 ||
		document.Values == nil || document.Attachments == nil || document.OTP == nil {
		return Result{}, ErrInvalid
	}
	result := Result{Values: document.Values, Attachments: map[string]AttachmentKey{}, OTPKeys: map[string][]byte{}}
	for _, value := range document.Values {
		if value == "" || strings.IndexByte(value, 0) >= 0 {
			return Result{}, ErrInvalid
		}
	}
	for name, attachment := range document.Attachments {
		key, err := base64.RawURLEncoding.Strict().DecodeString(attachment.ContentKey)
		digest, digestErr := hex.DecodeString(attachment.PlaintextSHA256)
		if err != nil || digestErr != nil || len(key) != 32 || len(digest) != 32 || attachment.PlaintextLength == nil || *attachment.PlaintextLength < 0 {
			return Result{}, ErrInvalid
		}
		result.Attachments[name] = AttachmentKey{ContentKey: key, PlaintextLength: *attachment.PlaintextLength, PlaintextSHA256: strings.ToLower(attachment.PlaintextSHA256)}
	}
	for name, stream := range document.OTP {
		key, err := base64.RawURLEncoding.Strict().DecodeString(stream.Key)
		if err != nil || len(key) != 32 {
			return Result{}, ErrInvalid
		}
		result.OTPKeys[name] = key
	}
	return result, nil
}

// Packet is the single current code the server released for one stream.
type Packet struct {
	Binding    string
	SlotStart  time.Time
	SlotEnd    time.Time
	Ciphertext []byte
}

func OpenPacket(streamKey []byte, binding Binding, packet Packet) (string, error) {
	start, end := packet.SlotStart.Unix(), packet.SlotEnd.Unix()
	period := end - start
	if len(streamKey) != 32 || !binding.valid() || packet.Binding == "" || start < 0 || period < 15 || period > 300 || start%period != 0 ||
		packet.SlotStart.Nanosecond() != 0 || packet.SlotEnd.Nanosecond() != 0 {
		return "", ErrInvalid
	}
	block, err := aes.NewCipher(streamKey)
	if err != nil {
		return "", ErrInvalid
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", ErrInvalid
	}
	nonce := binary.BigEndian.AppendUint64(make([]byte, 4, 12), uint64(start))
	aad := appendText([]byte(otpDomain), binding.OrganizationID, binding.RequestID, binding.SourceDeviceID, binding.ApproverDeviceID)
	aad = append(aad, binding.IntentDigest...)
	aad = appendText(aad, packet.Binding)
	aad = binary.BigEndian.AppendUint64(aad, uint64(start))
	aad = binary.BigEndian.AppendUint64(aad, uint64(end))
	code, err := gcm.Open(nil, nonce, packet.Ciphertext, aad)
	if err != nil || len(code) < 6 || len(code) > 8 || strings.Trim(string(code), "0123456789") != "" {
		return "", ErrInvalid
	}
	return string(code), nil
}

func cut(value []byte) (part, rest []byte, ok bool) {
	if len(value) < 4 {
		return nil, nil, false
	}
	length := binary.BigEndian.Uint32(value)
	if uint64(length) > uint64(len(value)-4) {
		return nil, nil, false
	}
	return value[4 : 4+length], value[4+length:], true
}
