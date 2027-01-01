// Package rootlessresult is dormant proposal-only code. No command, transport,
// vault/recovery store, enrollment or executor imports it. Unexported candidate-
// domain primitives cannot grant runtime authority. No accepted protocol yet.
package rootlessresult

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"math/big"
)

const deliveryPermitTag = "delivery-permit-candidate"

type lp32 [32]byte
type lp16 [16]byte
type lp65 [65]byte

// lpReview pins locally retained context/request/DS/CN/recipient and paired
// signer/device. The native session, actual challenge reservation and current
// generation facts are admitted through a *future independently admitted relay-authority
// boundary*, not inferred from the untrusted LP or claimed independently
// knowable by a real CLI. Actual secure transport/journal/current-authority
// integration remains HOLD. No production adapter or accepted wire exists.
type lpReview struct {
	context, request, decision, consume           lp32
	challenge, nativeDevice, nativeSession        lp16
	nonce                                         lp32
	recipient, nativeSigner                       lp65
	ownerEpoch, policyEpoch, pairGeneration       uint64
	deviceEligibilityGeneration, restoreEpoch     uint64
	challengeIssued, challengeDeadline            uint64
	decisionIssued, decisionExpiry, sessionExpiry uint64
}
type lpObservation struct {
	// The conforming server has positively committed the single original
	// waiting request. No assertion proves a malicious relay or current native lock.
	// The unlinked boundary requires independently qualified clock/authority.
	originalWaitingTransport, authorityKnown, currentOK, clockKnown, monotonicOK bool
	current                                                                      lpReview
	committedAt, utcUpper, elapsedUpper                                          uint64
}
type lpEnvelope struct {
	frame, signature []byte
}

func (p lpEnvelope) clone() lpEnvelope {
	return lpEnvelope{bytes.Clone(p.frame), bytes.Clone(p.signature)}
}
func (p lpEnvelope) pins() [2][32]byte {
	return [2][32]byte{sha256.Sum256(p.frame), sha256.Sum256(p.signature)}
}

func nonzeroLP(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return true
		}
	}
	return false
}
func positiveLPTime(v uint64) bool { return v > 0 && v <= math.MaxInt64 }
func maxLP(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

func verifyDeliveryPermit(review lpReview, observation lpObservation, e lpEnvelope) bool {
	// Exact fixed-width bounded canonical LP; no fallback or variable decoder.
	f, ok := parseFields(e.frame, deliveryPermitTag, 32, 32, 32, 32, 16, 32, 65, 16, 16, 8, 8, 8, 8, 8, 8, 8)
	if !ok || len(e.signature) != 64 || !observation.originalWaitingTransport || !observation.authorityKnown ||
		!observation.currentOK || !observation.clockKnown || !observation.monotonicOK || observation.current != review {
		return false
	}
	for _, b := range [][]byte{review.context[:], review.request[:], review.decision[:], review.consume[:], review.challenge[:], review.nonce[:], review.nativeDevice[:], review.nativeSession[:]} {
		if !nonzeroLP(b) {
			return false
		}
	}
	bytesExpected := [][]byte{review.context[:], review.request[:], review.decision[:], review.consume[:], review.challenge[:], review.nonce[:], review.recipient[:], review.nativeDevice[:], review.nativeSession[:]}
	for i, b := range bytesExpected {
		if !bytes.Equal(f[i], b) {
			return false
		}
	}
	if review.recipient[0] != 4 || review.nativeSigner[0] != 4 || review.recipient == review.nativeSigner {
		return false
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), review.recipient[:]); err != nil {
		return false
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), review.nativeSigner[:])
	if err != nil || !ecdsa.Verify(key, hashBytes(e.frame), new(big.Int).SetBytes(e.signature[:32]), new(big.Int).SetBytes(e.signature[32:])) {
		return false
	}
	generations := []uint64{review.ownerEpoch, review.policyEpoch, review.pairGeneration, review.deviceEligibilityGeneration, review.restoreEpoch}
	for i, n := range generations {
		if !positiveLPTime(n) || binary.BigEndian.Uint64(f[9+i]) != n {
			return false
		}
	}
	issued, expiry := binary.BigEndian.Uint64(f[14]), binary.BigEndian.Uint64(f[15])
	now := maxLP(observation.utcUpper, observation.elapsedUpper)
	for _, n := range []uint64{issued, expiry, review.decisionIssued, review.decisionExpiry, review.sessionExpiry, review.challengeIssued, review.challengeDeadline, observation.committedAt, observation.utcUpper, observation.elapsedUpper} {
		if !positiveLPTime(n) {
			return false
		}
	}
	// The permit must be valid at original commit, not at later receipt.
	// Independently recheck D and session deadline at local use. Never derive
	// reservation issue/clock/current authority solely from a signed LP.
	return review.decisionIssued < review.decisionExpiry &&
		review.decisionExpiry-review.decisionIssued <= 120 &&
		review.decisionExpiry <= review.sessionExpiry &&
		review.decisionIssued <= review.challengeIssued &&
		review.challengeIssued < review.challengeDeadline &&
		review.challengeDeadline-review.challengeIssued <= 10 &&
		review.challengeDeadline <= review.decisionExpiry &&
		review.challengeIssued <= issued && issued < expiry &&
		expiry <= review.challengeDeadline &&
		issued <= observation.committedAt && observation.committedAt < expiry &&
		observation.committedAt <= now && now < review.decisionExpiry && now < review.sessionExpiry
}
