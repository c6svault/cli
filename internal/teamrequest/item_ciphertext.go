package teamrequest

import "bytes"

const (
	// These bounds match RFC0016 candidate revision 3 and SQL0042 storage rows.
	MinItemEnvelopeBytes       = 50
	MaxItemEnvelopeBytes       = 65536
	MaxItemCiphertextPairBytes = 131118
	itemEnvelopeDomain         = "c6s.item.envelope.v1\x00"
)

// ItemCiphertextPair contains the exact persisted raw RFC0002 metadata and secret
// envelopes from the same current item row and revision. This type does not prove
// those origins, current fenced authority, GCM authentication or plaintext policy.
// Do not pass JSON/base64/hex transport text, decrypted or re-encrypted content.
type ItemCiphertextPair struct {
	MetadataEnvelope []byte
	SecretEnvelope   []byte
}

func validItemEnvelope(envelope []byte, classification byte) bool {
	return len(envelope) >= MinItemEnvelopeBytes && len(envelope) <= MaxItemEnvelopeBytes &&
		bytes.HasPrefix(envelope, []byte(itemEnvelopeDomain)) && envelope[len(itemEnvelopeDomain)] == classification
}

// EncodeItemCiphertextPair returns the purpose-tagged length-framed metadata then
// secret preimage. It validates visible RFC0002 domain/class/size framing only;
// the ciphertext nonce, content and GCM tag remain exact uninterpreted bytes.
func EncodeItemCiphertextPair(pair ItemCiphertextPair) ([]byte, error) {
	if !validItemEnvelope(pair.MetadataEnvelope, 1) || !validItemEnvelope(pair.SecretEnvelope, 2) {
		return nil, ErrInvalid
	}
	w := newWriter(MaxItemCiphertextPairBytes)
	w.raw(prefix("item-ciphertext"))
	w.blob(pair.MetadataEnvelope, MaxItemEnvelopeBytes)
	w.blob(pair.SecretEnvelope, MaxItemEnvelopeBytes)
	return w.result()
}

// ParseItemCiphertextPair rejects wrong domains/version/suite/classes, malformed
// lengths, missing columns and suffix bytes. Returned envelopes are owned copies.
func ParseItemCiphertextPair(data []byte) (ItemCiphertextPair, error) {
	var zero ItemCiphertextPair
	r := newReader(data, MaxItemCiphertextPairBytes)
	r.prefix(prefix("item-ciphertext"))
	pair := ItemCiphertextPair{MetadataEnvelope: r.blob(MaxItemEnvelopeBytes), SecretEnvelope: r.blob(MaxItemEnvelopeBytes)}
	if r.failed || r.offset != len(data) {
		return zero, ErrInvalid
	}
	canonical, err := EncodeItemCiphertextPair(pair)
	if err != nil || !bytes.Equal(canonical, data) {
		return zero, ErrInvalid
	}
	return pair, nil
}

// ItemCiphertextDigest binds BOTH complete envelopes with domain and lengths.
// It does not establish resource eligibility or authenticate either envelope. A
// future authority adapter must select both columns from the same currently
// authorized, non-deleted row inside its fenced transaction, and compare the
// result with every corresponding Resource. ItemKeyWrapRevision independently
// binds the wrapped Item Key; key nonce/wrap bytes are not part of this preimage.
func ItemCiphertextDigest(pair ItemCiphertextPair) ([]byte, error) {
	preimage, err := EncodeItemCiphertextPair(pair)
	if err != nil {
		return nil, ErrInvalid
	}
	return digest(preimage), nil
}
