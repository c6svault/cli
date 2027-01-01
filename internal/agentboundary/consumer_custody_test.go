// This file is a synthetic, test-only consumer state machine. It allocates no
// wire format, credential, signature scheme, TTL, native or subprocess API.
package agentboundary

import (
	"bytes"
	"crypto/sha256"
	"sync"
	"testing"
)

type custodyDigest [sha256.Size]byte

// These are logical fixture identities, not encoded protocol fields. The
// actual request, field and destination comparison must come from a separately
// accepted parser/verifier, never an unsigned response or current UI.
type custodyScope struct {
	request, session, recipient, intent, destination  custodyDigest
	owner, pair, device, credential, revision, policy uint64
}

type custodyEnvelope struct {
	unsigned, signature, opaque []byte
}

type custodyPins struct {
	decision, signature, opaque custodyDigest
}

func (e custodyEnvelope) clone() custodyEnvelope {
	return custodyEnvelope{bytes.Clone(e.unsigned), bytes.Clone(e.signature), bytes.Clone(e.opaque)}
}

func (e custodyEnvelope) pins() custodyPins {
	return custodyPins{sha256.Sum256(e.unsigned), sha256.Sum256(e.signature), sha256.Sum256(e.opaque)}
}

type custodyReview struct {
	scope                    custodyScope
	decision, qualifiedProof custodyDigest
	deadline                 uint64 // arbitrary synthetic clock units, not a proposed duration
}

// The proof must represent an independent verifier's current result. It is a
// synthetic oracle input here, not an implemented authority mechanism.
type custodyCurrent struct {
	scope                    custodyScope
	decision, qualifiedProof custodyDigest
	currentKnown, currentOK  bool
	clockKnown, monotonicOK  bool
	utcUpper, elapsedUpper   uint64 // already bounded trusted time upper bounds
}

type custodyVerifier func(custodyEnvelope, custodyReview) bool

type custodyConsume uint8

const (
	custodyUnknown custodyConsume = iota
	custodyConfirmedWinner
	custodyDefiniteDenial
)

type custodyState uint8

const (
	custodyWaiting custodyState = iota
	custodyAccepted
	custodyTerminal
)

// Terminal dispositions describe this one compliant local consumer only.
// They do not change a relay journal or globally revoke the signed decision.
type custodyTerminalReason uint8

const (
	custodyNoTerminalReason custodyTerminalReason = iota
	custodyUnknownOutcome
	custodyDeniedOutcome
	custodyLocalDiscard
	custodyEligibilityUsed
)

type custodyConsumer struct {
	mu                     sync.Mutex
	review                 custodyReview
	verify                 custodyVerifier
	state                  custodyState
	disposition            custodyTerminalReason
	retained               custodyEnvelope
	pins                   custodyPins
	acceptedPins           custodyPins // independent in-memory acceptance anchor
	utcUpper, elapsedUpper uint64
}

func (c *custodyConsumer) terminal(reason custodyTerminalReason) {
	if c.state == custodyTerminal {
		return
	}
	c.state, c.disposition = custodyTerminal, reason
	c.retained = custodyEnvelope{}
	c.pins = custodyPins{}
	c.acceptedPins = custodyPins{}
}

// Reject invalid current authority or uncertainty. Both upper bounds must be
// admitted, independently trustworthy and monotonic for this interaction; a
// previous bound cannot be undone by a later clock rollback.
func (c *custodyConsumer) current(p custodyCurrent) bool {
	zero := custodyDigest{}
	s := c.review.scope
	if s.request == zero || s.session == zero || s.recipient == zero || s.intent == zero ||
		s.destination == zero || c.review.decision == zero || c.review.qualifiedProof == zero ||
		s.owner == 0 || s.pair == 0 || s.device == 0 || s.credential == 0 || s.revision == 0 || s.policy == 0 {
		return false
	}
	if !p.currentKnown || !p.currentOK || !p.clockKnown || !p.monotonicOK ||
		p.scope != c.review.scope || p.decision != c.review.decision ||
		p.qualifiedProof != c.review.qualifiedProof || p.utcUpper == 0 || p.elapsedUpper == 0 ||
		c.review.deadline == 0 {
		return false
	}
	upper := max(p.utcUpper, p.elapsedUpper)
	if p.utcUpper < c.utcUpper || p.elapsedUpper < c.elapsedUpper || upper >= c.review.deadline {
		return false
	}
	c.utcUpper, c.elapsedUpper = p.utcUpper, p.elapsedUpper
	return true
}

func (c *custodyConsumer) accept(outcome custodyConsume, envelope custodyEnvelope, current custodyCurrent) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A second response cannot replace custody; even a byte-identical replay
	// is terminal. Unknown outcomes never authorize a retry or late response.
	if c.state == custodyTerminal {
		return false
	}
	if c.state != custodyWaiting {
		c.terminal(custodyLocalDiscard)
		return false
	}
	switch outcome {
	case custodyUnknown:
		c.terminal(custodyUnknownOutcome)
		return false
	case custodyDefiniteDenial:
		c.terminal(custodyDeniedOutcome)
		return false
	case custodyConfirmedWinner:
		// Exact current evidence and independent verifier still required.
	default:
		c.terminal(custodyLocalDiscard)
		return false
	}
	if !c.current(current) || c.verify == nil {
		c.terminal(custodyLocalDiscard)
		return false
	}
	owned := envelope.clone()
	pins := owned.pins()
	// Decision identity is the unsigned bytes only. Signature/ciphertext pins
	// separately protect the exact accepted envelope against later substitution.
	if len(owned.unsigned) == 0 || len(owned.signature) == 0 || len(owned.opaque) == 0 ||
		pins.decision != c.review.decision || !c.verify(owned.clone(), c.review) {
		c.terminal(custodyLocalDiscard)
		return false
	}
	c.retained, c.pins, c.acceptedPins, c.state = owned, pins, pins, custodyAccepted
	return true
}

// No method returns bytes, opens a ciphertext, performs subprocess operations,
// or grants delivery. Only the sole eligible model transition returns true.
func (c *custodyConsumer) eligibleOnce(current custodyCurrent) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == custodyTerminal {
		return false
	}
	if c.state != custodyAccepted || !c.current(current) || c.verify == nil {
		c.terminal(custodyLocalDiscard)
		return false
	}
	if c.pins != c.acceptedPins || c.pins.decision != c.review.decision || c.retained.pins() != c.pins ||
		!c.verify(c.retained.clone(), c.review) {
		c.terminal(custodyLocalDiscard)
		return false
	}
	c.terminal(custodyEligibilityUsed)
	return true
}

func fixtureCustody() (*custodyConsumer, custodyEnvelope, custodyCurrent) {
	h := func(s string) custodyDigest { return sha256.Sum256([]byte(s)) }
	e := custodyEnvelope{[]byte("synthetic unsigned decision"), []byte("synthetic verified signature A"), []byte("synthetic opaque result")}
	scope := custodyScope{h("request"), h("session"), h("recipient"), h("exact intent"), h("exact destination"), 1, 2, 3, 4, 5, 6}
	review := custodyReview{scope, e.pins().decision, h("independently qualified proof"), 100}
	expected := e.clone()
	// Exact fixture verifier, not cryptographic signature validation. There is no
	// accepted wire or concrete verification contract in this package.
	verify := func(v custodyEnvelope, r custodyReview) bool {
		return r == review && bytes.Equal(v.unsigned, expected.unsigned) &&
			bytes.Equal(v.signature, expected.signature) && bytes.Equal(v.opaque, expected.opaque)
	}
	return &custodyConsumer{review: review, verify: verify}, e, custodyCurrent{scope, review.decision, review.qualifiedProof, true, true, true, true, 10, 12}
}

func assertCustodyTerminal(t *testing.T, c *custodyConsumer, e custodyEnvelope, p custodyCurrent) {
	t.Helper()
	disposition := c.disposition
	if c.state != custodyTerminal || disposition == custodyNoTerminalReason || len(c.retained.unsigned)+len(c.retained.signature)+len(c.retained.opaque) != 0 ||
		c.accept(custodyConfirmedWinner, e, p) || c.accept(custodyUnknown, e, p) ||
		c.accept(custodyDefiniteDenial, e, p) || c.eligibleOnce(p) || c.disposition != disposition {
		t.Fatal("terminal or replay custody failure")
	}
}

func TestConsumerCustodyImmutableAndOneUse(t *testing.T) {
	c, e, p := fixtureCustody()
	expected := e.clone()
	if !c.accept(custodyConfirmedWinner, e, p) {
		t.Fatal("exact synthetic custody rejected")
	}
	e.unsigned[0] ^= 1
	e.signature[0] ^= 1
	e.opaque[0] ^= 1
	if !bytes.Equal(c.retained.unsigned, expected.unsigned) ||
		!bytes.Equal(c.retained.signature, expected.signature) || !bytes.Equal(c.retained.opaque, expected.opaque) {
		t.Fatal("retained envelope aliases caller bytes")
	}
	p.utcUpper, p.elapsedUpper = 24, 25
	if !c.eligibleOnce(p) || c.disposition != custodyEligibilityUsed {
		t.Fatal("current exact model launch was rejected")
	}
	assertCustodyTerminal(t, c, expected, p)
	if (inertComposition{}).evaluate(candidateSingleFieldInjection).permitsDelivery() {
		t.Fatal("test-only model activated the real boundary")
	}
}

func TestConsumerCustodyRejectsUnconfirmedAndLateResponse(t *testing.T) {
	for _, outcome := range []custodyConsume{custodyUnknown, custodyDefiniteDenial, 255} {
		c, e, p := fixtureCustody()
		want := custodyLocalDiscard
		if outcome == custodyUnknown {
			want = custodyUnknownOutcome
		} else if outcome == custodyDefiniteDenial {
			want = custodyDeniedOutcome
		}
		if c.accept(outcome, e, p) || c.disposition != want {
			t.Fatal("unconfirmed outcome accepted or wrong local terminal reason")
		}
		assertCustodyTerminal(t, c, e, p)
	}
	c, e, p := fixtureCustody()
	if c.accept(custodyConfirmedWinner, e, p) != true || c.accept(custodyConfirmedWinner, e, p) {
		t.Fatal("duplicate response replaced custody")
	}
	assertCustodyTerminal(t, c, e, p)
}

func TestConsumerCustodyCurrentFencesAndDeadline(t *testing.T) {
	changes := []func(*custodyCurrent){
		func(p *custodyCurrent) { p.scope.request[0] ^= 1 },
		func(p *custodyCurrent) { p.scope.session[0] ^= 1 },
		func(p *custodyCurrent) { p.scope.recipient[0] ^= 1 },
		func(p *custodyCurrent) { p.scope.intent[0] ^= 1 },
		func(p *custodyCurrent) { p.scope.destination[0] ^= 1 },
		func(p *custodyCurrent) { p.scope.owner++ },
		func(p *custodyCurrent) { p.scope.pair++ },
		func(p *custodyCurrent) { p.scope.device++ },
		func(p *custodyCurrent) { p.scope.credential++ },
		func(p *custodyCurrent) { p.scope.revision++ },
		func(p *custodyCurrent) { p.scope.policy++ },
		func(p *custodyCurrent) { p.decision[0] ^= 1 },
		func(p *custodyCurrent) { p.qualifiedProof[0] ^= 1 },
		func(p *custodyCurrent) { p.currentKnown = false },
		func(p *custodyCurrent) { p.currentOK = false },
		func(p *custodyCurrent) { p.clockKnown = false },
		func(p *custodyCurrent) { p.monotonicOK = false },
		func(p *custodyCurrent) { p.utcUpper = 0 },
		func(p *custodyCurrent) { p.elapsedUpper = 0 },
		func(p *custodyCurrent) { p.utcUpper = 100 },
		func(p *custodyCurrent) { p.elapsedUpper = 100 },
		func(p *custodyCurrent) { p.utcUpper = ^uint64(0) },
	}
	for _, change := range changes {
		c, e, good := fixtureCustody()
		bad := good
		change(&bad)
		if c.accept(custodyConfirmedWinner, e, bad) {
			t.Fatal("invalid current data admitted")
		}
		assertCustodyTerminal(t, c, e, good)
		c, e, good = fixtureCustody()
		if !c.accept(custodyConfirmedWinner, e, good) {
			t.Fatal("valid setup failed")
		}
		if c.eligibleOnce(bad) {
			t.Fatal("invalid current data admitted at launch")
		}
		assertCustodyTerminal(t, c, e, good)
	}
	c, e, p := fixtureCustody()
	if !c.accept(custodyConfirmedWinner, e, p) {
		t.Fatal("valid setup failed")
	}
	p.utcUpper, p.elapsedUpper = 9, 11
	if c.eligibleOnce(p) {
		t.Fatal("clock regression admitted")
	}
	assertCustodyTerminal(t, c, e, p)
}

func TestConsumerCustodyRejectsEnvelopeOrPinMutation(t *testing.T) {
	changes := []func(*custodyConsumer, *custodyEnvelope){
		func(_ *custodyConsumer, e *custodyEnvelope) { e.unsigned[0] ^= 1 },
		func(_ *custodyConsumer, e *custodyEnvelope) { e.signature[0] ^= 1 },
		func(_ *custodyConsumer, e *custodyEnvelope) { e.opaque[0] ^= 1 },
	}
	for _, change := range changes {
		c, e, p := fixtureCustody()
		change(c, &e)
		if c.accept(custodyConfirmedWinner, e, p) {
			t.Fatal("unverified bytes admitted")
		}
		assertCustodyTerminal(t, c, e, p)
		c, e, p = fixtureCustody()
		if !c.accept(custodyConfirmedWinner, e, p) {
			t.Fatal("valid setup failed")
		}
		change(c, &c.retained)
		if c.eligibleOnce(p) {
			t.Fatal("retained corruption admitted")
		}
		assertCustodyTerminal(t, c, e, p)
	}
	c, e, p := fixtureCustody()
	if !c.accept(custodyConfirmedWinner, e, p) {
		t.Fatal("valid setup failed")
	}
	c.retained.signature[0] ^= 1
	c.pins = c.retained.pins() // accidentally substituted custody digest
	if c.eligibleOnce(p) {
		t.Fatal("mutated digest rebinding admitted")
	}
	assertCustodyTerminal(t, c, e, p)
}

func TestConsumerCustodyOnlyOneLaunchWinner(t *testing.T) {
	c, e, p := fixtureCustody()
	if !c.accept(custodyConfirmedWinner, e, p) {
		t.Fatal("valid setup failed")
	}
	var wg sync.WaitGroup
	results := make(chan bool, 16)
	for i := 0; i < 16; i++ {
		wg.Go(func() { results <- c.eligibleOnce(p) })
	}
	wg.Wait()
	close(results)
	count := 0
	for result := range results {
		if result {
			count++
		}
	}
	if count != 1 {
		t.Fatal("model did not have exactly one eligibility winner")
	}
	assertCustodyTerminal(t, c, e, p)
}

func TestConsumerCustodySignatureIsNotDecisionIdentity(t *testing.T) {
	c, first, p := fixtureCustody()
	second := first.clone()
	second.signature = []byte("synthetic independently verified signature B")
	if first.pins().decision != second.pins().decision || first.pins().signature == second.pins().signature {
		t.Fatal("signature affected unsigned decision identity")
	}
	// Both alternatives represent the synthetic external verifier accepting
	// two signatures for the same decision, not actual ECDSA verification.
	old := c.verify
	c.verify = func(v custodyEnvelope, r custodyReview) bool {
		if bytes.Equal(v.signature, second.signature) {
			v.signature = bytes.Clone(first.signature)
		}
		return old(v, r)
	}
	if !c.accept(custodyConfirmedWinner, second, p) {
		t.Fatal("verified alternative was rejected at acceptance")
	}
	c.retained.signature = bytes.Clone(first.signature)
	c.pins = c.retained.pins() // mutable journal row re-pinned despite accepted alternative
	if c.eligibleOnce(p) {
		t.Fatal("postaccept independently valid signature and mutable row re-pin admitted")
	}
	assertCustodyTerminal(t, c, first, p)
}

func TestConsumerCustodyMissingAuthorityAndOneClockRollback(t *testing.T) {
	for _, mutate := range []func(*custodyReview){
		func(r *custodyReview) { r.scope.request = custodyDigest{} },
		func(r *custodyReview) { r.scope.owner = 0 },
		func(r *custodyReview) { r.qualifiedProof = custodyDigest{} },
		func(r *custodyReview) { r.decision = custodyDigest{} },
	} {
		c, e, p := fixtureCustody()
		mutate(&c.review)
		p.scope, p.decision, p.qualifiedProof = c.review.scope, c.review.decision, c.review.qualifiedProof
		// Simulate accidentally incomplete expected and observed metadata, even
		// when an external verifier claims success.
		c.verify = func(custodyEnvelope, custodyReview) bool { return true }
		if c.accept(custodyConfirmedWinner, e, p) {
			t.Fatal("missing authority admitted")
		}
		assertCustodyTerminal(t, c, e, p)
	}
	for _, change := range []func(*custodyCurrent){
		func(p *custodyCurrent) { p.utcUpper, p.elapsedUpper = 9, 20 },
		func(p *custodyCurrent) { p.utcUpper, p.elapsedUpper = 20, 11 },
	} {
		c, e, p := fixtureCustody()
		if !c.accept(custodyConfirmedWinner, e, p) {
			t.Fatal("valid setup failed")
		}
		change(&p)
		if c.eligibleOnce(p) {
			t.Fatal("one clock rollback admitted")
		}
		assertCustodyTerminal(t, c, e, p)
	}
}

func TestConsumerCustodyTerminalReasonAbsorbsLocalDiscard(t *testing.T) {
	c, e, good := fixtureCustody()
	bad := good
	bad.scope.owner++
	if !c.accept(custodyConfirmedWinner, e, good) || c.eligibleOnce(bad) || c.disposition != custodyLocalDiscard {
		t.Fatal("changed owner epoch was not terminally discarded")
	}
	if c.accept(custodyUnknown, e, good) || c.accept(custodyDefiniteDenial, e, good) ||
		c.disposition != custodyLocalDiscard {
		t.Fatal("late outcomes changed local terminal reason")
	}
	assertCustodyTerminal(t, c, e, good)
	// This fixture has no relay journal or shared cancellation operation.
	// A different local interaction remains independently checked by its
	// own evidence; do not infer global intent/decision revocation from the
	// above discard, or infer that a copied consumer is safe to re-run.
	other, _, _ := fixtureCustody()
	if other.state != custodyWaiting || other.disposition != custodyNoTerminalReason {
		t.Fatal("local discard unexpectedly changed another fixture")
	}
}
