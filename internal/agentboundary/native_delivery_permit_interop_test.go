// Candidate-domain public LP verification and result consumer: test-only.
// No new production wire, credential, trust, launch or owner-store linkage.
package agentboundary

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	_ "embed"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
)

//go:embed testdata/rootless-delivery-permit-public-proposal.json
var publicDeliveryPermitVector []byte

const publicDeliveryPermitSHA = "b21b0951f1cf853d879aa2bcab1b8f50df273a5ffd9b1448807fee81bba6ce69"
const publicLPTag = "delivery-permit-candidate"

type lp32 [32]byte
type lp16 [16]byte
type lp65 [65]byte

type publicPermitVector struct {
	Schema, BaseVectorSha256, PermitFrame, PermitDigest, PermitSignature                           string
	ContextDigest, RequestDigest, DecisionDigest, ConsumeDigest                                    string
	DeliveryChallenge, DeliveryNonce, RecipientPublic, NativeDevice, NativeSessionBinding          string
	NativeSigningPublic                                                                            string
	OwnerEpoch, PolicyEpoch, PairGeneration, DeviceEligibilityGeneration, RestoreEpoch             uint64
	ChallengeIssuedAt, ChallengeDeadline, PermitIssuedAt, PermitExpiresAt, CommittedAt, ObservedAt uint64
}

func fixedLPHex(t *testing.T, s string, n int) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != n || hex.EncodeToString(b) != s {
		t.Fatal("invalid public LP fixture field")
	}
	return b
}

func publicPermitFixture(t *testing.T) publicPermitVector {
	t.Helper()
	if pin := sha256.Sum256(publicDeliveryPermitVector); hex.EncodeToString(pin[:]) != publicDeliveryPermitSHA {
		t.Fatal("public LP fixture pin changed")
	}
	var v publicPermitVector
	if err := json.Unmarshal(publicDeliveryPermitVector, &v); err != nil ||
		v.Schema != "c6s.proposal.rootless.one-shot.v1.delivery-permit.public-fixture/v1" || v.BaseVectorSha256 != proposalVectorSHA {
		t.Fatal("LP fixture identity")
	}
	return v
}

// lpReview pins locally retained context/request/DS/CN/recipient and paired
// signer/device. The native session, actual challenge reservation and current
// generation facts are admitted through a *synthetic relay-authority test
// boundary*, not inferred from the untrusted LP or claimed independently
// knowable by a real CLI. Actual secure transport/journal/current-authority
// integration remains HOLD. This is a concrete bounded proposal verifier.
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
	// waiting request. No model assertion proves a malicious relay or real
	// DB. All time bounds are independent synthetic observations.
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

func verifyPublicDeliveryPermit(review lpReview, observation lpObservation, e lpEnvelope) bool {
	// Exact fixed-width bounded canonical LP; no fallback or variable decoder.
	f, ok := publicFields(e.frame, publicLPTag, 32, 32, 32, 32, 16, 32, 65, 16, 16, 8, 8, 8, 8, 8, 8, 8)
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
	if err != nil || !ecdsa.Verify(key, publicHash(e.frame), new(big.Int).SetBytes(e.signature[:32]), new(big.Int).SetBytes(e.signature[32:])) {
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

type publicLPConsumer struct {
	mu                               sync.Mutex
	review                           lpReview
	result                           *publicResultConsumer // existing real proposal HPKE verification (test-only)
	accepted, terminal               bool
	permit                           lpEnvelope
	pins                             [2][32]byte
	commitAt, utcUpper, elapsedUpper uint64
}

func (p *publicLPConsumer) finish(reason custodyTerminalReason) {
	p.terminal = true
	p.accepted = false
	p.permit = lpEnvelope{}
	p.pins = [2][32]byte{}
	p.result.consumer.mu.Lock()
	p.result.consumer.terminal(reason)
	p.result.recipient = nil
	p.result.consumer.mu.Unlock()
}
func (p *publicLPConsumer) accept(outcome custodyConsume, envelope custodyEnvelope, permit lpEnvelope, obs lpObservation, current custodyCurrent) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.terminal {
		return false
	}
	if p.accepted {
		p.finish(custodyLocalDiscard)
		return false
	}
	switch outcome {
	case custodyUnknown:
		p.finish(custodyUnknownOutcome)
		return false
	case custodyDefiniteDenial:
		p.finish(custodyDeniedOutcome)
		return false
	case custodyConfirmedWinner:
	default:
		p.finish(custodyLocalDiscard)
		return false
	}
	if current.utcUpper != obs.utcUpper || current.elapsedUpper != obs.elapsedUpper ||
		!verifyPublicDeliveryPermit(p.review, obs, permit) {
		p.finish(custodyLocalDiscard)
		return false
	}
	// Verify LP and exact original DS before any HPKE Open, then defensively
	// pin owned permit bytes separately from unsigned permit identity.
	if sha256.Sum256(envelope.unsigned) != p.review.decision || !p.result.consumer.accept(outcome, envelope, current) {
		p.finish(custodyLocalDiscard)
		return false
	}
	p.permit = permit.clone()
	p.pins = p.permit.pins()
	p.commitAt = obs.committedAt
	p.utcUpper, p.elapsedUpper = obs.utcUpper, obs.elapsedUpper
	p.accepted = true
	return true
}
func (p *publicLPConsumer) openOnce(obs lpObservation, current custodyCurrent) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.terminal {
		return false
	}
	if !p.accepted || p.permit.pins() != p.pins || obs.committedAt != p.commitAt || obs.utcUpper < p.utcUpper || obs.elapsedUpper < p.elapsedUpper ||
		current.utcUpper != obs.utcUpper || current.elapsedUpper != obs.elapsedUpper ||
		!verifyPublicDeliveryPermit(p.review, obs, p.permit) {
		p.finish(custodyLocalDiscard)
		return false
	}
	// Retire the outer one-use gate before calling the existing verifier/open.
	p.terminal = true
	p.accepted = false
	p.permit = lpEnvelope{}
	p.pins = [2][32]byte{}
	return p.result.openVerifiedFixtureOnce(current)
}

func fixtureLPConsumer(t *testing.T) (*publicLPConsumer, custodyEnvelope, lpEnvelope, lpObservation, custodyCurrent) {
	t.Helper()
	v := publicPermitFixture(t)
	base := loadPublicResultVector(t)
	p, e, c := fixturePublicResult(t)
	f, ok := publicFields(base["consumeFrame"], "sign-consume", 32, 32, 32, 16, 65, 32, 8)
	d, okD := publicFields(base["decisionHeader"], "decision-approve", 32, 32, 32, 65, 32, 8, 8, 16, 16, 8, 8, 8)
	ctx, okCtx := publicFields(base["context"], "context", 2, 2, 2, -1, -1, 16, 16, 16, 32, 16, 32, 32, 32, 8)
	r, okR := publicFields(base["requestHeader"], "request", 32, 16, 16, 32, 65, 8, 8, 4)
	if !ok || !okD || !okCtx || !okR || !bytes.Equal(f[0], base["contextDigest"]) || !bytes.Equal(f[1], base["requestDigest"]) ||
		!bytes.Equal(f[2], publicHash(base["decisionSignFrame"])) || !bytes.Equal(f[3], r[2]) || !bytes.Equal(f[4], base["recipientPublic"]) ||
		!bytes.Equal(f[4], d[3]) || !bytes.Equal(ctx[10], publicHash(base["nativeSigningPublic"])) {
		t.Fatal("old exact proposal context/consume/decision binding")
	}
	agent, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), base["agentSigningPublic"])
	sig := base["consumeSignature"]
	if err != nil || len(sig) != 64 || !ecdsa.Verify(agent, publicHash(base["consumeFrame"]), new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("old public CN signature")
	}
	review := lpReview{
		context: sha256.Sum256(base["context"]), request: sha256.Sum256(base["requestSignFrame"]), decision: sha256.Sum256(base["decisionSignFrame"]), consume: sha256.Sum256(base["consumeFrame"]),
		challenge: lp16(fixedLPHex(t, v.DeliveryChallenge, 16)), nonce: lp32(fixedLPHex(t, v.DeliveryNonce, 32)), nativeDevice: lp16(ctx[9]),
		nativeSession: lp16(fixedLPHex(t, v.NativeSessionBinding, 16)), recipient: lp65(base["recipientPublic"]), nativeSigner: lp65(base["nativeSigningPublic"]),
		ownerEpoch: binary.BigEndian.Uint64(d[10]), policyEpoch: binary.BigEndian.Uint64(d[11]), pairGeneration: binary.BigEndian.Uint64(ctx[13]), deviceEligibilityGeneration: v.DeviceEligibilityGeneration, restoreEpoch: v.RestoreEpoch,
		challengeIssued: v.ChallengeIssuedAt, challengeDeadline: v.ChallengeDeadline, decisionIssued: binary.BigEndian.Uint64(d[5]), decisionExpiry: binary.BigEndian.Uint64(d[6]), sessionExpiry: 1800001800,
	}
	if review.context != lp32(fixedLPHex(t, v.ContextDigest, 32)) || review.request != lp32(fixedLPHex(t, v.RequestDigest, 32)) || review.decision != lp32(fixedLPHex(t, v.DecisionDigest, 32)) || review.consume != lp32(fixedLPHex(t, v.ConsumeDigest, 32)) ||
		review.nativeDevice != lp16(fixedLPHex(t, v.NativeDevice, 16)) || review.recipient != lp65(fixedLPHex(t, v.RecipientPublic, 65)) || review.nativeSigner != lp65(fixedLPHex(t, v.NativeSigningPublic, 65)) ||
		review.ownerEpoch != v.OwnerEpoch || review.policyEpoch != v.PolicyEpoch || review.pairGeneration != v.PairGeneration || review.challengeIssued != binary.BigEndian.Uint64(f[6]) {
		t.Fatal("LP vector source fields")
	}
	permit := lpEnvelope{fixedLPHex(t, v.PermitFrame, len(v.PermitFrame)/2), fixedLPHex(t, v.PermitSignature, 64)}
	if sha256.Sum256(permit.frame) != lp32(fixedLPHex(t, v.PermitDigest, 32)) {
		t.Fatal("LP digest")
	}
	rebuild := publicFrame(publicLPTag, review.context[:], review.request[:], review.decision[:], review.consume[:], review.challenge[:], review.nonce[:], review.recipient[:], review.nativeDevice[:], review.nativeSession[:],
		binary.BigEndian.AppendUint64(nil, review.ownerEpoch), binary.BigEndian.AppendUint64(nil, review.policyEpoch), binary.BigEndian.AppendUint64(nil, review.pairGeneration), binary.BigEndian.AppendUint64(nil, review.deviceEligibilityGeneration), binary.BigEndian.AppendUint64(nil, review.restoreEpoch), binary.BigEndian.AppendUint64(nil, v.PermitIssuedAt), binary.BigEndian.AppendUint64(nil, v.PermitExpiresAt))
	if !bytes.Equal(rebuild, permit.frame) || !bytes.Equal(signPublicLP(t, rebuild), permit.signature) {
		t.Fatal("exact RFC6979 public LP fixture")
	}
	obs := lpObservation{true, true, true, true, true, review, v.CommittedAt, v.ObservedAt, v.ObservedAt}
	p.consumer.review.deadline = review.decisionExpiry
	c.utcUpper, c.elapsedUpper = v.ObservedAt, v.ObservedAt
	return &publicLPConsumer{review: review, result: p}, e, permit, obs, c
}
func signPublicLP(t *testing.T, b []byte) []byte {
	t.Helper()
	// Only historical public synthetic scalar; RFC6979 stdlib, never real key.
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), loadPublicResultVector(t)["nativeSigningScalar"])
	if err != nil {
		t.Fatal("public test scalar")
	}
	asn, err := key.Sign(nil, publicHash(b), crypto.SHA256)
	var rs struct{ R, S *big.Int }
	rest, e := asn1.Unmarshal(asn, &rs)
	if err != nil || e != nil || len(rest) != 0 || rs.R == nil || rs.S == nil {
		t.Fatal("public RFC6979 signature")
	}
	return append(rs.R.FillBytes(make([]byte, 32)), rs.S.FillBytes(make([]byte, 32))...)
}

func TestPublicLPExactPermitAndConfirmedWinnerOnly(t *testing.T) {
	p, e, lp, o, c := fixtureLPConsumer(t)
	if !p.accept(custodyConfirmedWinner, e, lp, o, c) {
		t.Fatal("exact permit denied")
	}
	lp.frame[0] ^= 1
	lp.signature[0] ^= 1
	e.opaque[0] ^= 1
	// Receipt can arrive after LP expiry if committed in time; local D expiry
	// still enforced. This does not permit a late new LP or consume.
	o.utcUpper, o.elapsedUpper = 1800000014, 1800000014
	c.utcUpper, c.elapsedUpper = o.utcUpper, o.elapsedUpper
	if !p.openOnce(o, c) || p.result.opens.Load() != 1 || p.openOnce(o, c) || p.accept(custodyConfirmedWinner, e, lp, o, c) {
		t.Fatal("valid LP one use")
	}
	for _, outcome := range []custodyConsume{custodyUnknown, custodyDefiniteDenial} {
		p, e, lp, o, c := fixtureLPConsumer(t)
		if p.accept(outcome, e, lp, o, c) || p.openOnce(o, c) || p.result.opens.Load() != 0 || p.accept(custodyConfirmedWinner, e, lp, o, c) {
			t.Fatal("ambiguous/denied LP reopened")
		}
	}
}
func TestPublicLPResignedChangedFieldsAndTimeRejected(t *testing.T) {
	for i := 0; i < 16; i++ {
		p, e, lp, o, c := fixtureLPConsumer(t)
		f, _ := publicFields(lp.frame, publicLPTag, 32, 32, 32, 32, 16, 32, 65, 16, 16, 8, 8, 8, 8, 8, 8, 8)
		for j := range f {
			f[j] = bytes.Clone(f[j])
		}
		// Valid signature over changed field, not just a corrupted signature.
		if i == 14 {
			f[i] = binary.BigEndian.AppendUint64(nil, p.review.challengeDeadline)
		} else if i == 15 {
			f[i] = binary.BigEndian.AppendUint64(nil, p.review.challengeDeadline+1)
		} else {
			f[i][len(f[i])-1] ^= 1
		}
		lp.frame = publicFrame(publicLPTag, f...)
		lp.signature = signPublicLP(t, lp.frame)
		if p.accept(custodyConfirmedWinner, e, lp, o, c) || p.openOnce(o, c) || p.result.opens.Load() != 0 {
			t.Fatalf("changed LP field %d opened", i)
		}
	}
	for _, mutate := range []func(*lpObservation){
		func(o *lpObservation) { o.originalWaitingTransport = false }, func(o *lpObservation) { o.authorityKnown = false },
		func(o *lpObservation) { o.currentOK = false }, func(o *lpObservation) { o.clockKnown = false }, func(o *lpObservation) { o.monotonicOK = false },
		func(o *lpObservation) { o.current.restoreEpoch++ }, func(o *lpObservation) { o.current.deviceEligibilityGeneration++ }, func(o *lpObservation) { o.current.pairGeneration++ },
		func(o *lpObservation) { o.current.nativeSession[0] ^= 1 }, func(o *lpObservation) { o.committedAt = o.current.challengeDeadline },
		func(o *lpObservation) { o.committedAt = o.current.challengeIssued }, func(o *lpObservation) { o.utcUpper = o.current.decisionExpiry }, func(o *lpObservation) { o.elapsedUpper = o.current.sessionExpiry },
	} {
		p, e, lp, o, c := fixtureLPConsumer(t)
		mutate(&o)
		if p.accept(custodyConfirmedWinner, e, lp, o, c) || p.openOnce(o, c) || p.result.opens.Load() != 0 {
			t.Fatal("changed receipt/fence opened")
		}
	}
}
func TestPublicLPWrongSignatureMalformedAndLateUse(t *testing.T) {
	p, e, lp, o, c := fixtureLPConsumer(t)
	good := lp.clone()
	for _, bad := range [][]byte{nil, good.frame[:len(good.frame)-1], append(bytes.Clone(good.frame), 0), bytes.Repeat([]byte{1}, 8193)} {
		p, e, lp, o, c := fixtureLPConsumer(t)
		lp.frame = bad
		if p.accept(custodyConfirmedWinner, e, lp, o, c) || p.result.opens.Load() != 0 {
			t.Fatal("invalid LP framing")
		}
	}
	for _, mutate := range []func(*lpEnvelope){func(p *lpEnvelope) { p.signature[0] ^= 1 }, func(p *lpEnvelope) { p.signature = p.signature[:63] }, func(p *lpEnvelope) { p.signature = loadPublicResultVector(t)["consumeSignature"] }} {
		p, e, lp, o, c := fixtureLPConsumer(t)
		mutate(&lp)
		if p.accept(custodyConfirmedWinner, e, lp, o, c) || p.result.opens.Load() != 0 {
			t.Fatal("invalid LP signer")
		}
	}
	// Correct signature but different accepted key pin is not authority.
	wrong := p.review
	wrong.nativeSigner = lp65(loadPublicResultVector(t)["agentSigningPublic"])
	o.current = wrong
	if verifyPublicDeliveryPermit(wrong, o, lp) {
		t.Fatal("wrong sender")
	}
	for _, mutate := range []func(*publicLPConsumer, *lpObservation, *custodyCurrent){
		func(p *publicLPConsumer, _ *lpObservation, _ *custodyCurrent) { p.permit.frame[0] ^= 1 },
		func(p *publicLPConsumer, _ *lpObservation, _ *custodyCurrent) { p.permit.signature[0] ^= 1 },
		func(_ *publicLPConsumer, o *lpObservation, _ *custodyCurrent) { o.current.restoreEpoch++ },
		func(_ *publicLPConsumer, o *lpObservation, _ *custodyCurrent) { o.utcUpper-- },
		func(_ *publicLPConsumer, o *lpObservation, _ *custodyCurrent) { o.committedAt++ },
		func(p *publicLPConsumer, o *lpObservation, c *custodyCurrent) {
			o.utcUpper = p.review.decisionExpiry
			c.utcUpper = o.utcUpper
		},
	} {
		p, e, lp, o, c := fixtureLPConsumer(t)
		if !p.accept(custodyConfirmedWinner, e, lp, o, c) {
			t.Fatal("exact LP")
		}
		mutate(p, &o, &c)
		if p.openOnce(o, c) || p.result.opens.Load() != 0 || p.openOnce(o, c) {
			t.Fatal("late LP state opened")
		}
	}
	_ = e
	_ = c
}
func TestPublicLPConcurrentSingleOpenAndNoReplacement(t *testing.T) {
	p, e, lp, o, c := fixtureLPConsumer(t)
	if !p.accept(custodyConfirmedWinner, e, lp, o, c) {
		t.Fatal("exact LP")
	}
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.openOnce(o, c) {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || p.result.opens.Load() != 1 {
		t.Fatal("multiple LP opens")
	}
	p, e, lp, o, c = fixtureLPConsumer(t)
	if !p.accept(custodyConfirmedWinner, e, lp, o, c) || p.accept(custodyConfirmedWinner, e, lp, o, c) || p.openOnce(o, c) || p.result.opens.Load() != 0 {
		t.Fatal("duplicate response replaced LP")
	}
}

func TestPublicLPInvalidRehashedCurrentGenerationAndClockBounds(t *testing.T) {
	for _, n := range []uint64{0, math.MaxUint64} {
		p, _, lp, o, _ := fixtureLPConsumer(t)
		// Independently supplied expected generation and signed LP both invalid.
		// Matching bad values cannot bypass positive storage-width constraints.
		p.review.restoreEpoch = n
		o.current = p.review
		f, _ := publicFields(lp.frame, publicLPTag, 32, 32, 32, 32, 16, 32, 65, 16, 16, 8, 8, 8, 8, 8, 8, 8)
		f[13] = binary.BigEndian.AppendUint64(nil, n)
		lp.frame = publicFrame(publicLPTag, f...)
		lp.signature = signPublicLP(t, lp.frame)
		if verifyPublicDeliveryPermit(p.review, o, lp) {
			t.Fatal("invalid exact generation accepted")
		}
	}
	for _, mutate := range []func(*lpReview, *lpObservation){
		func(r *lpReview, _ *lpObservation) { r.challengeDeadline = r.challengeIssued + 11 },
		func(r *lpReview, _ *lpObservation) { r.challengeIssued = r.decisionIssued - 1 },
		func(r *lpReview, _ *lpObservation) { r.challengeDeadline = r.decisionExpiry + 1 },
		func(r *lpReview, _ *lpObservation) { r.sessionExpiry = r.decisionExpiry - 1 },
		func(r *lpReview, _ *lpObservation) { r.decisionExpiry = r.decisionIssued + 121 },
		func(_ *lpReview, o *lpObservation) { o.utcUpper = math.MaxUint64 },
	} {
		p, _, lp, o, _ := fixtureLPConsumer(t)
		mutate(&p.review, &o)
		o.current = p.review
		if verifyPublicDeliveryPermit(p.review, o, lp) {
			t.Fatal("invalid independent reservation/time bounds")
		}
	}
	// A valid permit is insufficient without exact DS and shared independent clock.
	p, e, lp, o, c := fixtureLPConsumer(t)
	e.opaque[0] ^= 1
	if p.accept(custodyConfirmedWinner, e, lp, o, c) || p.result.opens.Load() != 0 {
		t.Fatal("valid LP bypassed DS integrity")
	}
	p, e, lp, o, c = fixtureLPConsumer(t)
	c.utcUpper++
	if p.accept(custodyConfirmedWinner, e, lp, o, c) || p.result.opens.Load() != 0 {
		t.Fatal("split clock evidence accepted")
	}
	p, e, lp, o, c = fixtureLPConsumer(t)
	if !p.accept(custodyConfirmedWinner, e, lp, o, c) {
		t.Fatal("exact permit")
	}
	c.elapsedUpper++
	if p.openOnce(o, c) || p.result.opens.Load() != 0 {
		t.Fatal("split launch clock evidence accepted")
	}
}
