package rootlessresult

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Proposal domain only. Current servers/commands MUST reject it; this dormant
// package has no production transport or exported entry points.
const proposalDomain = "c6s.proposal.rootless.one-shot.v1/"
const maxFrame = 32 * 1024
const maxIntent = 8192
const maxPayload = 16 * 1024
const maxValue = 4096

var errDenied = errors.New("rootless result unavailable")

func hashBytes(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// Parse exactly one known frame/tag with bounded fields and exact EOF. Variable
// fields are -1, never unbounded; zero is permitted only when explicitly
// requested by the caller (not used for result fields).
func parseFields(raw []byte, tag string, lengths ...int) ([][]byte, bool) {
	if len(raw) > maxFrame || len(lengths) > 32 {
		return nil, false
	}
	prefix := append([]byte(proposalDomain+tag), 0)
	if !bytes.HasPrefix(raw, prefix) {
		return nil, false
	}
	b := raw[len(prefix):]
	out := make([][]byte, 0, len(lengths))
	for _, expected := range lengths {
		if len(b) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(b)
		b = b[4:]
		if n > maxPayload || uint64(n) > uint64(len(b)) || (expected >= 0 && uint32(expected) != n) || (n == 0 && expected != 0) {
			return nil, false
		}
		out = append(out, b[:int(n)])
		b = b[int(n):]
	}
	return out, len(b) == 0
}

func frame(tag string, fs ...[]byte) []byte {
	b := append([]byte(proposalDomain+tag), 0)
	for _, f := range fs {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

type resultReview struct {
	permit lpReview
	// Locally reviewed old intent and D are exact bytes admitted through a
	// separate future authority/transport boundary, not caller JSON.
	intent, decisionHeader, consumeFrame, consumeSignature []byte
	agentSigner                                            lp65
	agentSession                                           lp16
	proof, requestHeaderDigest                             lp32
	destinationQualified                                   bool
}

// Snapshot exact local admission facts separately from mutable retained data.
// Signature-byte pins intentionally reject mathematically equivalent ECDSA
// encodings; mathematical signature validity is not exact receipt identity.
type reviewPins struct {
	frames                     [4][32]byte
	permit                     lpReview
	agentSigner                lp65
	agentSession               lp16
	proof, requestHeaderDigest lp32
	destinationQualified       bool
}

func (r resultReview) pins() reviewPins {
	return reviewPins{
		frames: [4][32]byte{sha256.Sum256(r.intent), sha256.Sum256(r.decisionHeader), sha256.Sum256(r.consumeFrame), sha256.Sum256(r.consumeSignature)},
		permit: r.permit, agentSigner: r.agentSigner, agentSession: r.agentSession, proof: r.proof, requestHeaderDigest: r.requestHeaderDigest, destinationQualified: r.destinationQualified,
	}
}
func recipientMatches(key hpke.PrivateKey, expected lp65) bool {
	return key != nil && key.KEM().ID() == 0x0010 && bytes.Equal(key.PublicKey().Bytes(), expected[:])
}

type resultEnvelope struct {
	unsigned, signature, ciphertext []byte
}

func (e resultEnvelope) clone() resultEnvelope {
	return resultEnvelope{bytes.Clone(e.unsigned), bytes.Clone(e.signature), bytes.Clone(e.ciphertext)}
}
func (e resultEnvelope) pins() [3][32]byte {
	return [3][32]byte{sha256.Sum256(e.unsigned), sha256.Sum256(e.signature), sha256.Sum256(e.ciphertext)}
}

type consumeOutcome uint8

const (
	consumeUnknown consumeOutcome = iota
	consumeConfirmedWinner
	consumeDenied
)

type receiverState uint8

const (
	waiting receiverState = iota
	accepted
	terminal
)

// The handle is copyable, but ownership is not. All handles copied from one
// handoff share a single lock, ephemeral key reference and terminal fence.
// This is process-local; no cross-process/restart or physical erasure claim.
type receiver struct {
	*receiverCustody
}

type receiverCustody struct {
	withActivePair func(func() error) error
	mu             sync.Mutex
	review         resultReview
	admissionPins  reviewPins
	// Only the dedicated ephemeral recipient key reference. No raw private
	// key export, owner-store access, recovery or alternate key fallback.
	key                                 hpke.PrivateKey
	state                               receiverState
	result                              resultEnvelope
	permit                              lpEnvelope
	resultPins                          [3][32]byte
	permitPins                          [2][32]byte
	committedAt, utcUpper, elapsedUpper uint64
	opens                               uint64 // local process state; no diagnostic/output surface
}

func validOrdinaryReview(r resultReview) bool {
	p := r.permit
	if !r.destinationQualified || !nonzeroLP(r.proof[:]) || !nonzeroLP(r.requestHeaderDigest[:]) ||
		len(r.intent) > maxIntent || len(r.decisionHeader) > maxFrame ||
		!nonzeroLP(r.agentSession[:]) || r.agentSigner == p.recipient || r.agentSigner == p.nativeSigner ||
		!positiveLPTime(p.decisionIssued) || !positiveLPTime(p.decisionExpiry) || !positiveLPTime(p.sessionExpiry) ||
		p.decisionIssued >= p.decisionExpiry || p.decisionExpiry-p.decisionIssued > 120 || p.decisionExpiry > p.sessionExpiry {
		return false
	}
	i, okI := parseFields(r.intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
	d, okD := parseFields(r.decisionHeader, "decision-approve", 32, 32, 32, 65, 32, 8, 8, 16, 16, 8, 8, 8)
	cn, okCN := parseFields(r.consumeFrame, "sign-consume", 32, 32, 32, 16, 65, 32, 8)
	if !okI || !okD || !okCN || len(r.consumeSignature) != 64 || sha256.Sum256(r.consumeFrame) != p.consume ||
		!bytes.Equal(cn[0], p.context[:]) || !bytes.Equal(cn[1], p.request[:]) || !bytes.Equal(cn[2], p.decision[:]) ||
		!bytes.Equal(cn[3], r.agentSession[:]) || !bytes.Equal(cn[4], p.recipient[:]) || !nonzeroLP(cn[5]) ||
		!positiveLPTime(binary.BigEndian.Uint64(cn[6])) || binary.BigEndian.Uint64(cn[6]) < p.decisionIssued ||
		binary.BigEndian.Uint64(cn[6]) > p.challengeIssued || binary.BigEndian.Uint64(cn[6]) >= p.decisionExpiry {
		return false
	}
	agent, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), r.agentSigner[:])
	if err != nil || !ecdsa.Verify(agent, hashBytes(r.consumeFrame), new(big.Int).SetBytes(r.consumeSignature[:32]), new(big.Int).SetBytes(r.consumeSignature[32:])) {
		return false
	}
	for _, id := range [][]byte{i[2], i[3], i[4], i[7], d[4]} {
		if !nonzeroLP(id) {
			return false
		}
	}
	// Destination is already explicitly qualified and immutable; no path or
	// loader policy is admitted here, no OS launch. The bounded text/list
	// grammar is verified before any decrypt.
	if !bytes.Equal(i[0], r.requestHeaderDigest[:]) || !bytes.Equal(i[1], []byte("ordinary-env")) ||
		!validText(i[6], 1024) || !validText(i[8], 1024) || !validArgv(i[9]) || !validEnv(i[10]) {
		return false
	}
	return bytes.Equal(d[0], p.context[:]) && bytes.Equal(d[1], p.request[:]) && bytes.Equal(d[2], r.proof[:]) && bytes.Equal(d[3], p.recipient[:]) &&
		binary.BigEndian.Uint64(d[5]) == p.decisionIssued && binary.BigEndian.Uint64(d[6]) == p.decisionExpiry &&
		bytes.Equal(d[7], i[2]) && bytes.Equal(d[8], i[3]) && bytes.Equal(d[9], i[5]) &&
		positiveLPTime(binary.BigEndian.Uint64(d[9])) && binary.BigEndian.Uint64(d[10]) == p.ownerEpoch &&
		binary.BigEndian.Uint64(d[11]) == p.policyEpoch
}
func validText(b []byte, max int) bool {
	if len(b) == 0 || len(b) > max || !utf8.Valid(b) {
		return false
	}
	for _, c := range string(b) {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}
func validArgv(b []byte) bool {
	if len(b) < 2 || len(b) > 4096 {
		return false
	}
	n := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if n > 16 {
		return false
	}
	for range n {
		if len(b) < 4 {
			return false
		}
		l := binary.BigEndian.Uint32(b)
		b = b[4:]
		if l > 1024 || uint64(l) > uint64(len(b)) {
			return false
		}
		if l > 0 && !validText(b[:int(l)], 1024) {
			return false
		}
		b = b[int(l):]
	}
	return len(b) == 0
}
func validEnv(b []byte) bool {
	if len(b) == 0 || len(b) > 64 {
		return false
	}
	for i, c := range b {
		if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	// Lexical grammar only; actual loader/shell deny policy belongs to the
	// future immutable destination adapter. This package cannot launch.
	return true
}

func newPairedReceiver(review resultReview, key hpke.PrivateKey, withActivePair func(func() error) error) (*receiver, error) {
	if withActivePair == nil || !recipientMatches(key, review.permit.recipient) ||
		!validOrdinaryReview(review) {
		return nil, errDenied
	}
	review.intent = bytes.Clone(review.intent)
	review.decisionHeader = bytes.Clone(review.decisionHeader)
	review.consumeFrame = bytes.Clone(review.consumeFrame)
	review.consumeSignature = bytes.Clone(review.consumeSignature)
	return &receiver{receiverCustody: &receiverCustody{withActivePair: withActivePair, review: review, admissionPins: review.pins(), key: key}}, nil
}

func verifyResult(r resultReview, e resultEnvelope) bool {
	if len(e.signature) != 64 || len(e.ciphertext) < 16 || len(e.ciphertext) > maxPayload+16 || sha256.Sum256(e.unsigned) != r.permit.decision {
		return false
	}
	f, ok := parseFields(e.unsigned, "sign-approved-result", -1, 65, 4, 32)
	if !ok || !bytes.Equal(f[0], r.decisionHeader) || bytes.Equal(f[1], r.permit.recipient[:]) ||
		binary.BigEndian.Uint32(f[2]) != uint32(len(e.ciphertext)) || !bytes.Equal(f[3], hashBytes(e.ciphertext)) {
		return false
	}
	if f[1][0] != 4 {
		return false
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), f[1]); err != nil {
		return false
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), r.permit.nativeSigner[:])
	return err == nil && ecdsa.Verify(key, hashBytes(e.unsigned), new(big.Int).SetBytes(e.signature[:32]), new(big.Int).SetBytes(e.signature[32:]))
}
func (r *receiverCustody) retire() {
	r.state = terminal
	r.withActivePair = nil
	r.key = nil
	r.result = resultEnvelope{}
	r.permit = lpEnvelope{}
	r.resultPins = [3][32]byte{}
	r.permitPins = [2][32]byte{}
	r.admissionPins = reviewPins{}
	// Dropping and clearing references does not establish physical erasure.
	clear(r.review.intent)
	clear(r.review.decisionHeader)
	r.review.intent = nil
	r.review.decisionHeader = nil
	clear(r.review.consumeFrame)
	clear(r.review.consumeSignature)
	r.review.consumeFrame = nil
	r.review.consumeSignature = nil
}
func (r *receiver) accept(outcome consumeOutcome, e resultEnvelope, p lpEnvelope, o lpObservation) error {
	if r == nil || r.receiverCustody == nil {
		return errDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == terminal {
		return errDenied
	}
	if r.state != waiting || outcome != consumeConfirmedWinner {
		r.retire()
		return errDenied
	}
	// Enforce bounds before cloning any untrusted bytes. Caller must not
	// concurrently mutate input buffers; verifier retains no caller aliases.
	if len(e.unsigned) > maxFrame || len(e.signature) != 64 || len(e.ciphertext) > maxPayload+16 || len(p.frame) > maxFrame || len(p.signature) != 64 {
		r.retire()
		return errDenied
	}
	result, permit := e.clone(), p.clone()
	if r.review.pins() != r.admissionPins || !recipientMatches(r.key, r.admissionPins.permit.recipient) || !validOrdinaryReview(r.review) || !verifyDeliveryPermit(r.review.permit, o, permit) || !verifyResult(r.review, result) {
		r.retire()
		return errDenied
	}
	r.result, r.permit = result, permit
	r.resultPins, r.permitPins = result.pins(), permit.pins()
	r.committedAt, r.utcUpper, r.elapsedUpper = o.committedAt, o.utcUpper, o.elapsedUpper
	r.state = accepted
	return nil
}
func (r *receiver) openOnce(o lpObservation) ([]byte, error) {
	if r == nil || r.receiverCustody == nil {
		return nil, errDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == terminal {
		return nil, errDenied
	}
	if r.state != accepted || r.withActivePair == nil {
		r.retire()
		return nil, errDenied
	}
	// Serialize the final checks and Open with local retirement. A failed
	// lock or read never enters the callback and must also burn this attempt.
	openLocked := func() ([]byte, error) {
		if r.review.pins() != r.admissionPins || !recipientMatches(r.key, r.admissionPins.permit.recipient) || r.result.pins() != r.resultPins || r.permit.pins() != r.permitPins ||
			o.committedAt != r.committedAt || o.utcUpper < r.utcUpper || o.elapsedUpper < r.elapsedUpper ||
			!validOrdinaryReview(r.review) || !verifyDeliveryPermit(r.review.permit, o, r.permit) || !verifyResult(r.review, r.result) {
			r.retire()
			return nil, errDenied
		}
		// Retire eligibility and owned key reference before the one Open. Keep
		// the immutable reviewed bytes only for this call, then clear references.
		e := r.result
		review := r.review
		review.intent = bytes.Clone(review.intent)
		review.decisionHeader = bytes.Clone(review.decisionHeader)
		key := r.key
		r.retire()
		r.opens++
		defer clear(review.intent)
		defer clear(review.decisionHeader)
		ds, ok := parseFields(e.unsigned, "sign-approved-result", -1, 65, 4, 32)
		if !ok {
			return nil, errDenied
		}
		info := frame("info-result", review.permit.context[:], review.permit.request[:])
		recipient, err := hpke.NewRecipient(ds[1], key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
		if err != nil {
			return nil, errDenied
		}
		plain, err := recipient.Open(review.decisionHeader, e.ciphertext)
		if err != nil {
			return nil, errDenied
		}
		defer clear(plain)
		if len(plain) > maxPayload {
			return nil, errDenied
		}
		f, ok := parseFields(plain, "result-payload", 32, 32, -1, -1)
		if !ok || !bytes.Equal(f[0], hashBytes(review.decisionHeader)) || !bytes.Equal(f[1], hashBytes(review.intent)) || !bytes.Equal(f[2], review.intent) ||
			len(f[3]) == 0 || len(f[3]) > maxValue || !utf8.Valid(f[3]) || bytes.IndexByte(f[3], 0) >= 0 {
			return nil, errDenied
		}
		// Unexported future adapter boundary only; no command/executor/output.
		// Any actual adapter must recheck authority/deadline at launch and own
		// cleanup; this package is not linked or enabled in current CLI.
		return bytes.Clone(f[3]), nil
	}
	var value []byte
	err := r.withActivePair(func() error {
		var err error
		value, err = openLocked()
		return err
	})
	if err != nil || value == nil {
		if r.state != terminal {
			r.retire()
		}
		clear(value)
		return nil, errDenied
	}
	return value, nil
}
