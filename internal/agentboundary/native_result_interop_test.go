// Test-only consumer of the signed product proposal's public vector.
// Not a wire parser, runtime grant, private key store, or native authority.
package agentboundary

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
)

//go:embed testdata/rootless-transcript-candidate.json
var publicProposalVector []byte

const proposalVectorSHA = "a912ab5ed2fc1a237a2ee1b2e015fa48f09a950791982862eeda5477850364b2"
const proposalDomain = "c6s.proposal.rootless.one-shot.v1/"

type publicResultVector map[string][]byte

func loadPublicResultVector(t *testing.T) publicResultVector {
	t.Helper()
	if sum := sha256.Sum256(publicProposalVector); hex.EncodeToString(sum[:]) != proposalVectorSHA {
		t.Fatal("signed product public fixture bytes changed")
	}
	var raw map[string]string
	if err := json.Unmarshal(publicProposalVector, &raw); err != nil || len(raw) != 46 {
		t.Fatal("unexpected exact public fixture")
	}
	v := publicResultVector{}
	for k, s := range raw {
		b, e := hex.DecodeString(s)
		if e != nil || len(b) == 0 {
			t.Fatal("bad vector")
		}
		v[k] = b
	}
	return v
}

func publicFrame(tag string, fields ...[]byte) []byte {
	b := append([]byte(proposalDomain+tag), 0)
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}
func publicHash(b []byte) []byte { sum := sha256.Sum256(b); return sum[:] }
func publicFields(raw []byte, tag string, lengths ...int) ([][]byte, bool) {
	prefix := append([]byte(proposalDomain+tag), 0)
	if len(raw) > 8192 || !bytes.HasPrefix(raw, prefix) {
		return nil, false
	}
	b := raw[len(prefix):]
	out := make([][]byte, 0, len(lengths))
	for _, l := range lengths {
		if len(b) < 4 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint32(b))
		b = b[4:]
		if n <= 0 || n > len(b) || (l >= 0 && n != l) {
			return nil, false
		}
		out = append(out, b[:n])
		b = b[n:]
	}
	return out, len(b) == 0
}

type publicResultConsumer struct {
	consumer                                *custodyConsumer
	recipient                               hpke.PrivateKey // public test scalar only, never owner/native key
	header, info, enc, intent, nativePublic []byte          // independently pinned expected fixture
	opens                                   atomic.Int32    // test oracle
}

func (p *publicResultConsumer) verify(e custodyEnvelope, r custodyReview) bool {
	if r.decision != sha256.Sum256(e.unsigned) || len(e.signature) != 64 || len(e.opaque) < 16 || len(e.opaque) > 8192 {
		return false
	}
	fields, ok := publicFields(e.unsigned, "sign-approved-result", -1, 65, 4, 32)
	if !ok || !bytes.Equal(fields[0], p.header) || !bytes.Equal(fields[1], p.enc) ||
		binary.BigEndian.Uint32(fields[2]) != uint32(len(e.opaque)) || !bytes.Equal(fields[3], publicHash(e.opaque)) {
		return false
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), p.nativePublic)
	return err == nil && ecdsa.Verify(key, publicHash(e.unsigned), new(big.Int).SetBytes(e.signature[:32]), new(big.Int).SetBytes(e.signature[32:]))
}

// Test-only single use of retained result after the exact consumer gate.
// No bytes are returned. Retire local eligibility and release owned fixture
// key reference before opening; any cryptographic failure remains terminal.
// This is not durable replay protection or guaranteed Go memory erasure.
func (p *publicResultConsumer) openVerifiedFixtureOnce(current custodyCurrent) bool {
	c := p.consumer
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == custodyTerminal {
		p.recipient = nil
		return false
	}
	if c.state != custodyAccepted || !c.current(current) || c.verify == nil || c.pins != c.acceptedPins ||
		c.retained.pins() != c.pins || c.pins.decision != c.review.decision || !c.verify(c.retained.clone(), c.review) || p.recipient == nil {
		p.recipient = nil
		c.terminal(custodyLocalDiscard)
		return false
	}
	recipient := p.recipient
	p.recipient = nil
	e := c.retained.clone()
	c.terminal(custodyEligibilityUsed)
	p.opens.Add(1)
	r, err := hpke.NewRecipient(p.enc, recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), p.info)
	if err != nil {
		return false
	}
	plain, err := r.Open(p.header, e.opaque)
	if err != nil {
		return false
	}
	defer clear(plain)
	f, ok := publicFields(plain, "result-payload", 32, 32, -1, -1)
	return ok && bytes.Equal(f[0], publicHash(p.header)) && bytes.Equal(f[1], publicHash(p.intent)) && bytes.Equal(f[2], p.intent) && bytes.Equal(f[3], []byte("synthetic-only"))
}

func fixturePublicResult(t *testing.T) (*publicResultConsumer, custodyEnvelope, custodyCurrent) {
	t.Helper()
	v := loadPublicResultVector(t)
	p := &publicResultConsumer{header: v["decisionHeader"], info: v["resultInfo"], enc: v["resultEnc"], intent: v["intent"], nativePublic: v["nativeSigningPublic"]}
	var err error
	p.recipient, err = hpke.DHKEM(ecdh.P256()).NewPrivateKey(v["recipientScalar"])
	if err != nil || !bytes.Equal(p.recipient.PublicKey().Bytes(), v["recipientPublic"]) {
		t.Fatal("public proposal recipient")
	}
	d, ok := publicFields(p.header, "decision-approve", 32, 32, 32, 65, 32, 8, 8, 16, 16, 8, 8, 8)
	i, ok2 := publicFields(p.intent, "intent", 32, -1, 16, 16, 16, 8, -1, 32, -1, -1, -1)
	if !ok || !ok2 || !bytes.Equal(d[0], v["contextDigest"]) || !bytes.Equal(d[1], v["requestDigest"]) ||
		!bytes.Equal(d[2], v["proofDigest"]) || !bytes.Equal(d[3], v["recipientPublic"]) ||
		!bytes.Equal(d[7], i[2]) || !bytes.Equal(d[8], i[3]) || !bytes.Equal(d[9], i[5]) ||
		!bytes.Equal(i[1], []byte("ordinary-env")) || !bytes.Equal(p.info, publicFrame("info-result", d[0], d[1])) {
		t.Fatal("exact public fixture authority/field binding")
	}
	// Scope is a synthetic external admission oracle; do not treat the
	// signed vector itself as current device/pair qualification or clock proof.
	scope := custodyScope{sha256.Sum256(v["requestSignFrame"]), sha256.Sum256(v["context"]), sha256.Sum256(v["recipientPublic"]), sha256.Sum256(p.intent), sha256.Sum256(publicFrame("fixture-destination", i[6], i[7], i[8], i[9], i[10])), 1, 7, 13, 14, 11, 14}
	e := custodyEnvelope{v["decisionSignFrame"], v["decisionSignature"], v["resultCiphertext"]}
	review := custodyReview{scope, e.pins().decision, sha256.Sum256(v["proofFrame"]), 100}
	p.consumer = &custodyConsumer{review: review, verify: p.verify}
	return p, e, custodyCurrent{scope, review.decision, review.qualifiedProof, true, true, true, true, 10, 12}
}

func TestPublicNativeResultRequiresConfirmedConsumeAndOneUse(t *testing.T) {
	for _, outcome := range []custodyConsume{custodyUnknown, custodyDefiniteDenial} {
		p, e, c := fixturePublicResult(t)
		if p.consumer.accept(outcome, e, c) || p.openVerifiedFixtureOnce(c) || p.opens.Load() != 0 || p.consumer.accept(custodyConfirmedWinner, e, c) {
			t.Fatal("unconfirmed result opened")
		}
	}
	p, e, c := fixturePublicResult(t)
	if p.openVerifiedFixtureOnce(c) || p.opens.Load() != 0 || p.consumer.accept(custodyConfirmedWinner, e, c) {
		t.Fatal("preconsume result opened")
	}
	p, e, c = fixturePublicResult(t)
	if !p.consumer.accept(custodyConfirmedWinner, e, c) {
		t.Fatal("exact signed result denied")
	}
	e.unsigned[0] ^= 1
	e.signature[0] ^= 1
	e.opaque[0] ^= 1
	c.utcUpper, c.elapsedUpper = 20, 22
	if !p.openVerifiedFixtureOnce(c) || p.opens.Load() != 1 || p.openVerifiedFixtureOnce(c) || p.recipient != nil {
		t.Fatal("exact result not one-use")
	}
}
func TestPublicNativeResultSignatureScopeAndTamperDenied(t *testing.T) {
	for _, mutate := range []func(*publicResultConsumer, *custodyEnvelope, *custodyCurrent){
		func(_ *publicResultConsumer, e *custodyEnvelope, _ *custodyCurrent) { e.signature[0] ^= 1 },
		func(_ *publicResultConsumer, e *custodyEnvelope, _ *custodyCurrent) { e.opaque[0] ^= 1 },
		func(_ *publicResultConsumer, e *custodyEnvelope, _ *custodyCurrent) { e.unsigned[0] ^= 1 },
		func(p *publicResultConsumer, _ *custodyEnvelope, _ *custodyCurrent) {
			p.nativePublic = loadPublicResultVector(t)["agentSigningPublic"]
		},
		func(_ *publicResultConsumer, _ *custodyEnvelope, c *custodyCurrent) { c.scope.destination[0] ^= 1 },
		func(_ *publicResultConsumer, _ *custodyEnvelope, c *custodyCurrent) { c.scope.recipient[0] ^= 1 },
		func(_ *publicResultConsumer, _ *custodyEnvelope, c *custodyCurrent) { c.qualifiedProof[0] ^= 1 },
		func(_ *publicResultConsumer, _ *custodyEnvelope, c *custodyCurrent) { c.currentKnown = false },
		func(_ *publicResultConsumer, _ *custodyEnvelope, c *custodyCurrent) { c.utcUpper = 100 },
	} {
		p, e, c := fixturePublicResult(t)
		mutate(p, &e, &c)
		if p.consumer.accept(custodyConfirmedWinner, e, c) || p.openVerifiedFixtureOnce(c) || p.opens.Load() != 0 {
			t.Fatal("invalid signed result accepted")
		}
	}
}
func TestPublicNativeResultWrongRecipientInfoAndLateAuthority(t *testing.T) {
	for i := 0; i < 4; i++ {
		p, e, c := fixturePublicResult(t)
		if !p.consumer.accept(custodyConfirmedWinner, e, c) {
			t.Fatal("exact result")
		}
		switch i {
		case 0:
			p.recipient, _ = hpke.DHKEM(ecdh.P256()).NewPrivateKey(loadPublicResultVector(t)["nativeAgreementScalar"])
		case 1:
			p.info[0] ^= 1
		case 2:
			c.currentOK = false
		case 3:
			c.elapsedUpper = 100
		}
		if p.openVerifiedFixtureOnce(c) || p.openVerifiedFixtureOnce(c) || p.recipient != nil {
			t.Fatal("wrong context or expired result accepted")
		}
		if i >= 2 && p.opens.Load() != 0 {
			t.Fatal("late authorization reached decrypt")
		}
	}
}
func TestPublicNativeResultConcurrentOneOpen(t *testing.T) {
	p, e, c := fixturePublicResult(t)
	if !p.consumer.accept(custodyConfirmedWinner, e, c) {
		t.Fatal("exact result")
	}
	var wg sync.WaitGroup
	var wins atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.openVerifiedFixtureOnce(c) {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || p.opens.Load() != 1 {
		t.Fatal("multiple opens")
	}
}
