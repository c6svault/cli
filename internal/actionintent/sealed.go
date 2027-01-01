package actionintent

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"io"
	"reflect"
	"strings"
)

const (
	sealedEnvelopeDomain = "c6s.request.intent.v2\x00"
	sealedAADDomain      = "c6s.request.intent-aad.v2\x00"
	kemP256              = 0x0010
	kemXWing             = 0x647a
)

// SealForChannel authenticates a version 5 intent, including the one-request
// recipient key, a version 6 item change, a version 7 share request or a version 8
// organization request with the requesting device's channel key.
func SealForChannel(channelKey []byte, binding Binding, intent Intent, random io.Reader) ([]byte, error) {
	if !channelVersion(intent) || random == nil || validateBinding(binding) != nil ||
		Validate(intent) != nil || validateTimingBinding(binding, intent) != nil {
		return nil, ErrInvalidIntent
	}
	gcm, err := channelCipher(channelKey)
	if err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(intent)
	if err != nil || len(plaintext) > maximumJSON {
		return nil, ErrInvalidIntent
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, errors.New("generate action intent nonce")
	}
	result := append([]byte(sealedEnvelopeDomain), nonce...)
	return gcm.Seal(result, nonce, plaintext, sealedAssociatedData(binding)), nil
}

func OpenForChannel(channelKey []byte, binding Binding, envelope []byte) (Intent, error) {
	if validateBinding(binding) != nil || !strings.HasPrefix(string(envelope), sealedEnvelopeDomain) || len(envelope) < len(sealedEnvelopeDomain)+28 ||
		len(envelope) > maximumJSON+len(sealedEnvelopeDomain)+28 {
		return Intent{}, ErrInvalidIntent
	}
	gcm, err := channelCipher(channelKey)
	if err != nil {
		return Intent{}, err
	}
	payload := envelope[len(sealedEnvelopeDomain):]
	plaintext, err := gcm.Open(nil, payload[:12], payload[12:], sealedAssociatedData(binding))
	if err != nil {
		return Intent{}, ErrInvalidIntent
	}
	var intent Intent
	if json.Unmarshal(plaintext, &intent, json.RejectUnknownMembers(true)) != nil || !channelVersion(intent) || containsNull(plaintext) ||
		Validate(intent) != nil || validateTimingBinding(binding, intent) != nil {
		return Intent{}, ErrInvalidIntent
	}
	return intent, nil
}

func channelVersion(intent Intent) bool {
	return (intent.SchemaVersion != 6) == (intent.Delivery != nil)
}

func channelCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalidIntent
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalidIntent
	}
	return cipher.NewGCM(block)
}

func sealedAssociatedData(binding Binding) []byte {
	result := []byte(sealedAADDomain)
	result = appendString(result, binding.OrganizationID)
	result = appendString(result, binding.RequestID)
	result = appendString(result, binding.SourceDeviceID)
	result = binary.BigEndian.AppendUint64(result, uint64(binding.IssuedAt.Unix()))
	result = binary.BigEndian.AppendUint64(result, uint64(binding.ExpiresAt.Unix()))
	return binary.BigEndian.AppendUint64(result, uint64(binding.ExecutionTTLSeconds))
}

// ResultBindings returns the exact names an approver may release: values, one-time
// codes and private files.
func (intent Intent) ResultBindings() (values, codes, files map[string]bool) {
	values, codes, files = map[string]bool{}, map[string]bool{}, map[string]bool{}
	if intent.OTPSession != nil {
		codes[intent.OTPSession.FieldID] = true
		return values, codes, files
	}
	if intent.Share != nil {
		values[ShareLinkName] = true
		return values, codes, files
	}
	if intent.OrganizationActions != nil {
		values[OrganizationResultName] = true
		return values, codes, files
	}
	for _, reference := range intent.Process.Secrets {
		if reference.Use == "totp" {
			codes[reference.Environment] = true
		} else {
			values[reference.Environment] = true
		}
	}
	for _, reference := range intent.Process.Attachments {
		files[reference.Environment] = true
	}
	return values, codes, files
}

func validateDelivery(delivery Delivery) error {
	if len(delivery.Recipients) < 1 || len(delivery.Recipients) > 4 {
		return ErrInvalidIntent
	}
	previous, supported := 0, false
	for _, recipient := range delivery.Recipients {
		if recipient.KEM <= previous || recipient.KEM > 0xffff {
			return ErrInvalidIntent
		}
		previous = recipient.KEM
		key, err := base64.RawURLEncoding.Strict().DecodeString(recipient.PublicKey)
		if err != nil || len(key) == 0 {
			return ErrInvalidIntent
		}
		if recipient.KEM == kemP256 {
			if _, err := ecdh.P256().NewPublicKey(key); err != nil {
				return ErrInvalidIntent
			}
			supported = true
		}
		if recipient.KEM == kemXWing {
			if _, err := hpke.MLKEM768X25519().NewPublicKey(key); err != nil {
				return ErrInvalidIntent
			}
			supported = true
		}
	}
	if !supported {
		return ErrInvalidIntent
	}
	return nil
}

func validateOTPSession(intent Intent) error {
	session := intent.OTPSession
	if !reflect.ValueOf(intent.Process).IsZero() || session.ItemID == "" || len(session.ItemID) > 128 || session.FieldID == "" ||
		len(session.FieldID) > 128 || session.Revision == 0 ||
		intent.ApprovalTTLSeconds < 1 || intent.ApprovalTTLSeconds > 86400 || intent.ExecutionTTLSeconds < 1 || intent.ExecutionTTLSeconds > 86400 ||
		!intent.validOrganizationReferences() {
		return ErrInvalidIntent
	}
	return nil
}
