package rootlessresult

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Reuse already pinned public vectors, not another secret/fixture copy.
const basePin = "a912ab5ed2fc1a237a2ee1b2e015fa48f09a950791982862eeda5477850364b2"
const lpPin = "b21b0951f1cf853d879aa2bcab1b8f50df273a5ffd9b1448807fee81bba6ce69"

type fixture struct {
	base   map[string]string
	permit map[string]json.RawMessage
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	read := func(name, pin string) []byte {
		raw, err := os.ReadFile(filepath.Join("..", "agentboundary", "testdata", name))
		if err != nil || hex.EncodeToString(hashBytes(raw)) != pin {
			t.Fatal("public fixture pin")
		}
		return raw
	}
	var f fixture
	if json.Unmarshal(read("rootless-transcript-candidate.json", basePin), &f.base) != nil || json.Unmarshal(read("rootless-delivery-permit-public-proposal.json", lpPin), &f.permit) != nil || len(f.base) != 46 || len(f.permit) != 26 {
		t.Fatal("public fixture shape")
	}
	var schema, base string
	if json.Unmarshal(f.permit["schema"], &schema) != nil || json.Unmarshal(f.permit["baseVectorSha256"], &base) != nil ||
		schema != "c6s.proposal.rootless.one-shot.v1.delivery-permit.public-fixture/v1" || base != basePin {
		t.Fatal("fixture version")
	}
	return f
}
func hexValue(t *testing.T, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(s)
	if e != nil || len(b) == 0 || hex.EncodeToString(b) != s {
		t.Fatal("public hex")
	}
	return b
}
func (f fixture) b(t *testing.T, k string) []byte { t.Helper(); return hexValue(t, f.base[k]) }
func (f fixture) p(t *testing.T, k string) []byte {
	t.Helper()
	var s string
	if json.Unmarshal(f.permit[k], &s) != nil {
		t.Fatal("public permit field")
	}
	return hexValue(t, s)
}
func (f fixture) n(t *testing.T, k string) uint64 {
	t.Helper()
	var n uint64
	if json.Unmarshal(f.permit[k], &n) != nil || !positiveLPTime(n) {
		t.Fatal("public permit integer")
	}
	return n
}
func (f fixture) key(t *testing.T) hpke.PrivateKey {
	t.Helper()
	k, e := hpke.DHKEM(ecdh.P256()).NewPrivateKey(f.b(t, "recipientScalar"))
	if e != nil {
		t.Fatal("public recipient")
	}
	return k
}
func (f fixture) sign(t *testing.T, b []byte) []byte {
	t.Helper()
	return f.signWith(t, b, "nativeSigningScalar")
}
func (f fixture) signWith(t *testing.T, b []byte, scalar string) []byte {
	t.Helper()
	k, e := ecdsa.ParseRawPrivateKey(elliptic.P256(), f.b(t, scalar))
	if e != nil {
		t.Fatal("public signer")
	}
	asn, e := k.Sign(nil, hashBytes(b), crypto.SHA256)
	if e != nil {
		t.Fatal("public RFC6979 signature")
	}
	var rs struct{ R, S *big.Int }
	rest, e := asn1.Unmarshal(asn, &rs)
	if e != nil || len(rest) != 0 || rs.R == nil || rs.S == nil {
		t.Fatal("public DER")
	}
	return append(rs.R.FillBytes(make([]byte, 32)), rs.S.FillBytes(make([]byte, 32))...)
}
func (f fixture) review(t *testing.T) (resultReview, resultEnvelope, lpEnvelope, lpObservation) {
	t.Helper()
	c, ok := parseFields(f.b(t, "context"), "context", 2, 2, 2, -1, -1, 16, 16, 16, 32, 16, 32, 32, 32, 8)
	d, okD := parseFields(f.b(t, "decisionHeader"), "decision-approve", 32, 32, 32, 65, 32, 8, 8, 16, 16, 8, 8, 8)
	cn, okCN := parseFields(f.b(t, "consumeFrame"), "sign-consume", 32, 32, 32, 16, 65, 32, 8)
	rh, okR := parseFields(f.b(t, "requestHeader"), "request", 32, 16, 16, 32, 65, 8, 8, 4)
	if !ok || !okD || !okCN || !okR || !bytes.Equal(cn[0], f.b(t, "contextDigest")) || !bytes.Equal(cn[1], f.b(t, "requestDigest")) || !bytes.Equal(cn[2], hashBytes(f.b(t, "decisionSignFrame"))) ||
		!bytes.Equal(cn[3], rh[2]) || !bytes.Equal(cn[4], rh[4]) || !bytes.Equal(c[10], hashBytes(f.b(t, "nativeSigningPublic"))) {
		t.Fatal("old context/consume binding")
	}
	agent, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), f.b(t, "agentSigningPublic"))
	s := f.b(t, "consumeSignature")
	if e != nil || len(s) != 64 || !ecdsa.Verify(agent, hashBytes(f.b(t, "consumeFrame")), new(big.Int).SetBytes(s[:32]), new(big.Int).SetBytes(s[32:])) {
		t.Fatal("old public CN signature")
	}
	p := lpReview{
		context: sha256.Sum256(f.b(t, "context")), request: sha256.Sum256(f.b(t, "requestSignFrame")), decision: sha256.Sum256(f.b(t, "decisionSignFrame")), consume: sha256.Sum256(f.b(t, "consumeFrame")),
		challenge: lp16(f.p(t, "deliveryChallenge")), nonce: lp32(f.p(t, "deliveryNonce")), nativeDevice: lp16(c[9]), nativeSession: lp16(f.p(t, "nativeSessionBinding")),
		recipient: lp65(rh[4]), nativeSigner: lp65(f.b(t, "nativeSigningPublic")), ownerEpoch: binary.BigEndian.Uint64(d[10]), policyEpoch: binary.BigEndian.Uint64(d[11]),
		pairGeneration: binary.BigEndian.Uint64(c[13]), deviceEligibilityGeneration: f.n(t, "deviceEligibilityGeneration"), restoreEpoch: f.n(t, "restoreEpoch"),
		challengeIssued: f.n(t, "challengeIssuedAt"), challengeDeadline: f.n(t, "challengeDeadline"), decisionIssued: binary.BigEndian.Uint64(d[5]), decisionExpiry: binary.BigEndian.Uint64(d[6]), sessionExpiry: 1800001800,
	}
	if p.context != lp32(f.p(t, "contextDigest")) || p.request != lp32(f.p(t, "requestDigest")) || p.decision != lp32(f.p(t, "decisionDigest")) || p.consume != lp32(f.p(t, "consumeDigest")) ||
		p.recipient != lp65(f.p(t, "recipientPublic")) || p.nativeSigner != lp65(f.p(t, "nativeSigningPublic")) || p.nativeDevice != lp16(f.p(t, "nativeDevice")) ||
		p.ownerEpoch != f.n(t, "ownerEpoch") || p.policyEpoch != f.n(t, "policyEpoch") || p.pairGeneration != f.n(t, "pairGeneration") || p.challengeIssued != binary.BigEndian.Uint64(cn[6]) {
		t.Fatal("LP fixture linked fields")
	}
	r := resultReview{permit: p, intent: f.b(t, "intent"), decisionHeader: f.b(t, "decisionHeader"), proof: lp32(f.b(t, "proofDigest")), requestHeaderDigest: sha256.Sum256(f.b(t, "requestHeader")), destinationQualified: true, consumeFrame: f.b(t, "consumeFrame"), consumeSignature: f.b(t, "consumeSignature"), agentSigner: lp65(f.b(t, "agentSigningPublic")), agentSession: lp16(rh[2])}
	result := resultEnvelope{f.b(t, "decisionSignFrame"), f.b(t, "decisionSignature"), f.b(t, "resultCiphertext")}
	lp := lpEnvelope{f.p(t, "permitFrame"), f.p(t, "permitSignature")}
	if sha256.Sum256(lp.frame) != lp32(f.p(t, "permitDigest")) {
		t.Fatal("LP digest")
	}
	if !bytes.Equal(lp.frame, makeLPFrame(p, f.n(t, "permitIssuedAt"), f.n(t, "permitExpiresAt"))) || !bytes.Equal(lp.signature, f.sign(t, lp.frame)) {
		t.Fatal("exact public LP vectors")
	}
	o := lpObservation{true, true, true, true, true, p, f.n(t, "committedAt"), f.n(t, "observedAt"), f.n(t, "observedAt")}
	return r, result, lp, o
}
func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func makeLPFrame(p lpReview, issued, expiry uint64) []byte {
	return frame(deliveryPermitTag, p.context[:], p.request[:], p.decision[:], p.consume[:], p.challenge[:], p.nonce[:], p.recipient[:], p.nativeDevice[:], p.nativeSession[:],
		u64(p.ownerEpoch), u64(p.policyEpoch), u64(p.pairGeneration), u64(p.deviceEligibilityGeneration), u64(p.restoreEpoch), u64(issued), u64(expiry))
}

// Standalone public vectors exercise the receiver independently of pairing.
// The synthetic round trip uses the actual pair store and handoff instead.
func newReceiver(review resultReview, key hpke.PrivateKey) (*receiver, error) {
	return newPairedReceiver(review, key, func(open func() error) error { return open() })
}

func TestDormantReceiverPublicPermitBeforeOneOpen(t *testing.T) {
	f := loadFixture(t)
	r, e, lp, o := f.review(t)
	v, err := newReceiver(r, f.key(t))
	if err != nil {
		t.Fatal("review")
	}
	if err = v.accept(consumeConfirmedWinner, e, lp, o); err != nil {
		t.Fatal("exact receipt")
	}
	// Mutation after acceptance cannot replace owned exact review/envelope.
	r.intent[0] ^= 1
	r.decisionHeader[0] ^= 1
	e.unsigned[0] ^= 1
	r.consumeFrame[0] ^= 1
	r.consumeSignature[0] ^= 1
	e.signature[0] ^= 1
	lp.frame[0] ^= 1
	lp.signature[0] ^= 1
	e.ciphertext[0] ^= 1
	o.utcUpper, o.elapsedUpper = 1800000014, 1800000014
	value, err := v.openOnce(o)
	if err != nil || !bytes.Equal(value, []byte("synthetic-only")) || v.opens != 1 {
		t.Fatal("exact one-use open")
	}
	clear(value)
	if again, e := v.openOnce(o); e != errDenied || again != nil || v.key != nil {
		t.Fatal("replay")
	}
}
func TestDormantReceiverTerminalUnknownOrBeforeConsume(t *testing.T) {
	f := loadFixture(t)
	for _, outcome := range []consumeOutcome{consumeUnknown, consumeDenied, 99} {
		r, e, lp, o := f.review(t)
		v, _ := newReceiver(r, f.key(t))
		if v.accept(outcome, e, lp, o) != errDenied || v.accept(consumeConfirmedWinner, e, lp, o) != errDenied {
			t.Fatal("unknown replay")
		}
		if x, err := v.openOnce(o); x != nil || err != errDenied || v.opens != 0 || v.key != nil {
			t.Fatal("unknown opened")
		}
	}
	r, e, lp, o := f.review(t)
	v, _ := newReceiver(r, f.key(t))
	if x, err := v.openOnce(o); x != nil || err != errDenied || v.accept(consumeConfirmedWinner, e, lp, o) != errDenied || v.opens != 0 {
		t.Fatal("pre-consume open")
	}
}
func TestDormantReceiverResignedPermitFieldMutations(t *testing.T) {
	f := loadFixture(t)
	for n := 0; n < 16; n++ {
		r, e, lp, o := f.review(t)
		v, _ := newReceiver(r, f.key(t))
		fs, _ := parseFields(lp.frame, deliveryPermitTag, 32, 32, 32, 32, 16, 32, 65, 16, 16, 8, 8, 8, 8, 8, 8, 8)
		for i := range fs {
			fs[i] = bytes.Clone(fs[i])
		}
		if n == 14 {
			fs[n] = u64(r.permit.challengeDeadline)
		} else if n == 15 {
			fs[n] = u64(r.permit.challengeDeadline + 1)
		} else {
			fs[n][len(fs[n])-1] ^= 1
		}
		lp.frame = frame(deliveryPermitTag, fs...)
		lp.signature = f.sign(t, lp.frame)
		if v.accept(consumeConfirmedWinner, e, lp, o) != errDenied || v.opens != 0 {
			t.Fatalf("re-signed invalid field %d", n)
		}
	}
}
func TestDormantReceiverMalformedAndAuthorityDeniedBeforeOpen(t *testing.T) {
	f := loadFixture(t)
	for _, mutate := range []func(*resultEnvelope, *lpEnvelope, *lpObservation){
		func(_ *resultEnvelope, p *lpEnvelope, _ *lpObservation) { p.frame = p.frame[:len(p.frame)-1] },
		func(_ *resultEnvelope, p *lpEnvelope, _ *lpObservation) { p.frame = append(p.frame, 0) },
		func(_ *resultEnvelope, p *lpEnvelope, _ *lpObservation) { p.signature[0] ^= 1 },
		func(e *resultEnvelope, _ *lpEnvelope, _ *lpObservation) { e.signature[0] ^= 1 },
		func(e *resultEnvelope, _ *lpEnvelope, _ *lpObservation) { e.ciphertext[0] ^= 1 },
		func(e *resultEnvelope, _ *lpEnvelope, _ *lpObservation) { e.unsigned[0] ^= 1 },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.originalWaitingTransport = false },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.authorityKnown = false },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.currentOK = false },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.clockKnown = false },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.monotonicOK = false },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.current.restoreEpoch++ },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.current.pairGeneration++ },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.current.deviceEligibilityGeneration++ },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.committedAt = o.current.challengeDeadline },
		func(_ *resultEnvelope, _ *lpEnvelope, o *lpObservation) { o.utcUpper = o.current.decisionExpiry },
	} {
		r, e, lp, o := f.review(t)
		v, _ := newReceiver(r, f.key(t))
		mutate(&e, &lp, &o)
		if v.accept(consumeConfirmedWinner, e, lp, o) != errDenied || v.opens != 0 || v.key != nil {
			t.Fatal("invalid receipt opened")
		}
	}
}
func TestDormantReceiverCurrentClockAndConcurrency(t *testing.T) {
	f := loadFixture(t)
	for _, mutate := range []func(*receiver, *lpObservation){
		func(v *receiver, _ *lpObservation) { v.permit.frame[0] ^= 1 },
		func(v *receiver, _ *lpObservation) { v.permit.signature[0] ^= 1 },
		func(v *receiver, _ *lpObservation) { v.result.ciphertext[0] ^= 1 },
		func(v *receiver, _ *lpObservation) { v.result.unsigned[0] ^= 1 },
		func(v *receiver, _ *lpObservation) { v.result.signature[0] ^= 1 },
		func(v *receiver, _ *lpObservation) { v.review.consumeFrame[0] ^= 1 },
		func(v *receiver, _ *lpObservation) { v.review.consumeSignature[0] ^= 1 },
		func(_ *receiver, o *lpObservation) { o.utcUpper-- },
		func(_ *receiver, o *lpObservation) { o.current.nativeSession[0] ^= 1 },
		func(_ *receiver, o *lpObservation) { o.committedAt++ },
		func(v *receiver, o *lpObservation) { o.elapsedUpper = v.review.permit.decisionExpiry },
	} {
		r, e, lp, o := f.review(t)
		v, _ := newReceiver(r, f.key(t))
		if v.accept(consumeConfirmedWinner, e, lp, o) != nil {
			t.Fatal("exact receipt")
		}
		mutate(v, &o)
		if x, err := v.openOnce(o); x != nil || err != errDenied || v.opens != 0 {
			t.Fatal("late/substituted use")
		}
	}
	r, e, lp, o := f.review(t)
	v, _ := newReceiver(r, f.key(t))
	if v.accept(consumeConfirmedWinner, e, lp, o) != nil {
		t.Fatal("exact receipt")
	}
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x, err := v.openOnce(o)
			if err == nil && bytes.Equal(x, []byte("synthetic-only")) {
				wins.Add(1)
			}
			clear(x)
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || v.opens != 1 {
		t.Fatal("multiple opens")
	}
}
func TestDormantReceiverExactReviewPinsRejectSubstitutionBeforeOpen(t *testing.T) {
	f := loadFixture(t)
	wrong, e := hpke.DHKEM(ecdh.P256()).NewPrivateKey(f.b(t, "nativeAgreementScalar"))
	if e != nil {
		t.Fatal("public wrong recipient")
	}
	otherKEM, e := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(bytes.Repeat([]byte{7}, 32))
	if e != nil {
		t.Fatal("public wrong KEM")
	}
	mutations := []struct {
		name   string
		mutate func(*receiver, *lpObservation)
	}{
		{"valid destination replacement", func(v *receiver, _ *lpObservation) {
			fs, ok := parseFields(v.review.intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
			if !ok {
				t.Fatal("fixture shape")
			}
			fs[10] = []byte("OTHER_ENV")
			v.review.intent = frame("intent", fs...)
			if !validOrdinaryReview(v.review) {
				t.Fatal("expected still valid review shape")
			}
		}},
		{"equivalent CN signature", func(v *receiver, _ *lpObservation) {
			n := elliptic.P256().Params().N
			s := new(big.Int).SetBytes(v.review.consumeSignature[32:])
			new(big.Int).Sub(n, s).FillBytes(v.review.consumeSignature[32:])
			if !validOrdinaryReview(v.review) {
				t.Fatal("equivalent signature should remain mathematically valid")
			}
		}},
		{"D", func(v *receiver, _ *lpObservation) { v.review.decisionHeader[0] ^= 1 }},
		{"CN", func(v *receiver, _ *lpObservation) { v.review.consumeFrame[0] ^= 1 }},
		{"signer", func(v *receiver, _ *lpObservation) { v.review.agentSigner[0] ^= 1 }},
		{"session", func(v *receiver, _ *lpObservation) { v.review.agentSession[0] ^= 1 }},
		{"proof", func(v *receiver, _ *lpObservation) { v.review.proof[0] ^= 1 }},
		{"request header", func(v *receiver, _ *lpObservation) { v.review.requestHeaderDigest[0] ^= 1 }},
		{"destination qualified", func(v *receiver, _ *lpObservation) { v.review.destinationQualified = false }},
		{"permit metadata and current observation", func(v *receiver, o *lpObservation) { v.review.permit.sessionExpiry++; o.current = v.review.permit }},
		{"wrong same-KEM key", func(v *receiver, _ *lpObservation) { v.key = wrong }},
		{"wrong KEM", func(v *receiver, _ *lpObservation) { v.key = otherKEM }},
		{"missing key", func(v *receiver, _ *lpObservation) { v.key = nil }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			for _, late := range []bool{false, true} {
				r, e, lp, o := f.review(t)
				v, err := newReceiver(r, f.key(t))
				if err != nil {
					t.Fatal("fixture receiver")
				}
				if late {
					if v.accept(consumeConfirmedWinner, e, lp, o) != nil {
						t.Fatal("fixture receipt")
					}
				}
				m.mutate(v, &o)
				if !late && v.accept(consumeConfirmedWinner, e, lp, o) != errDenied {
					t.Fatal("mutated review admitted")
				}
				if x, err := v.openOnce(o); x != nil || err != errDenied || v.opens != 0 || v.key != nil {
					t.Fatal("mutated admission opened")
				}
			}
		})
	}
}
func TestDormantReceiverInvalidRehashedAuthorityAndConstructor(t *testing.T) {
	f := loadFixture(t)
	for _, mutate := range []func(*resultReview){
		func(r *resultReview) { r.destinationQualified = false }, func(r *resultReview) { r.proof[0] ^= 1 }, func(r *resultReview) { r.requestHeaderDigest[0] ^= 1 },
		func(r *resultReview) { r.permit.decisionExpiry = r.permit.decisionIssued + 121 }, func(r *resultReview) { r.permit.decisionExpiry = r.permit.sessionExpiry + 1 },
		func(r *resultReview) { r.consumeFrame[0] ^= 1 }, func(r *resultReview) { r.consumeSignature[0] ^= 1 }, func(r *resultReview) { r.agentSession[0] ^= 1 }, func(r *resultReview) { r.agentSigner = r.permit.nativeSigner },
		func(r *resultReview) { r.intent = append(r.intent, 0) }, func(r *resultReview) { r.decisionHeader = append(r.decisionHeader, 0) },
	} {
		r, _, _, _ := f.review(t)
		mutate(&r)
		if v, e := newReceiver(r, f.key(t)); v != nil || e != errDenied {
			t.Fatal("invalid reviewed scope")
		}
	}
	r, _, _, _ := f.review(t)
	wrong, e := hpke.DHKEM(ecdh.P256()).NewPrivateKey(f.b(t, "nativeAgreementScalar"))
	if e != nil {
		t.Fatal("public other")
	}
	if v, e := newReceiver(r, wrong); v != nil || e != errDenied {
		t.Fatal("wrong recipient constructor")
	}
	for _, g := range []uint64{0, math.MaxUint64} {
		r, _, lp, o := f.review(t)
		r.permit.restoreEpoch = g
		o.current = r.permit
		lp.frame = makeLPFrame(r.permit, f.n(t, "permitIssuedAt"), f.n(t, "permitExpiresAt"))
		lp.signature = f.sign(t, lp.frame)
		if verifyDeliveryPermit(r.permit, o, lp) {
			t.Fatal("invalid even correctly re-bound generation")
		}
	}
}
func TestDormantReceiverValidSignedWrongPlaintextNeverReturned(t *testing.T) {
	f := loadFixture(t)
	for _, bad := range [][]byte{nil, []byte{0}, []byte{255}, bytes.Repeat([]byte{97}, 4097)} {
		r, _, _, o := f.review(t)
		key := f.key(t)
		info := frame("info-result", r.permit.context[:], r.permit.request[:])
		enc, sender, err := hpke.NewSender(key.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), info)
		if err != nil {
			t.Fatal("public sender")
		}
		// Real signed envelope and LP matching this synthetic malformed value.
		plain := frame("result-payload", hashBytes(r.decisionHeader), hashBytes(r.intent), r.intent, bad)
		ct, err := sender.Seal(r.decisionHeader, plain)
		if err != nil {
			t.Fatal("public seal")
		}
		clear(plain)
		ds := frame("sign-approved-result", r.decisionHeader, enc, binary.BigEndian.AppendUint32(nil, uint32(len(ct))), hashBytes(ct))
		r.permit.decision = sha256.Sum256(ds)
		cn, ok := parseFields(r.consumeFrame, "sign-consume", 32, 32, 32, 16, 65, 32, 8)
		if !ok {
			t.Fatal("CN")
		}
		cn[2] = r.permit.decision[:]
		r.consumeFrame = frame("sign-consume", cn...)
		r.consumeSignature = f.signWith(t, r.consumeFrame, "agentSigningScalar")
		r.permit.consume = sha256.Sum256(r.consumeFrame)
		o.current = r.permit
		result := resultEnvelope{ds, f.sign(t, ds), ct}
		l := makeLPFrame(r.permit, f.n(t, "permitIssuedAt"), f.n(t, "permitExpiresAt"))
		lp := lpEnvelope{l, f.sign(t, l)}
		v, err := newReceiver(r, key)
		if err != nil || v.accept(consumeConfirmedWinner, result, lp, o) != nil {
			t.Fatal("valid signed transport")
		}
		if x, e := v.openOnce(o); x != nil || e != errDenied || v.opens != 1 || v.key != nil {
			t.Fatal("invalid field plaintext escaped")
		}
		if x, e := v.openOnce(o); x != nil || e != errDenied {
			t.Fatal("invalid plaintext replay")
		}
	}
}

// Assert the dormant package has exactly its reviewed per-file
// dependencies and no newly exposed top-level capability. This is a source
// tripwire, not proof of OS isolation, protocol admission or hardware custody.
func dormantReceiverSourceShape(filename string, f *ast.File) bool {
	allowed := map[string][]string{
		"pair_store_linux.go": {"io", "os", "sync", "golang.org/x/sys/unix"},
		"pairing.go":          {"bytes", "crypto/ecdh", "crypto/ecdsa", "crypto/elliptic", "crypto/hpke", "crypto/rand", "crypto/sha256", "encoding/binary", "encoding/json", "math/big", "sync"},
		"permit.go":           {"bytes", "crypto/ecdsa", "crypto/elliptic", "crypto/sha256", "encoding/binary", "math", "math/big"},
		"receiver.go":         {"bytes", "crypto/ecdsa", "crypto/elliptic", "crypto/hpke", "crypto/sha256", "encoding/binary", "errors", "math/big", "sync", "unicode", "unicode/utf8"},
	}
	deps, ok := allowed[filename]
	if !ok || f == nil || f.Name.Name != "rootlessresult" || len(f.Imports) != len(deps) {
		return false
	}
	remaining := make(map[string]bool, len(deps))
	for _, name := range deps {
		remaining[name] = true
	}
	for _, imp := range f.Imports {
		name, err := strconv.Unquote(imp.Path.Value)
		if err != nil || imp.Name != nil || !remaining[name] {
			return false
		}
		delete(remaining, name)
	}
	private := func(name *ast.Ident) bool {
		return name != nil && name.Name != "_" && !name.IsExported()
	}
	errorSingleton := 0
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if !private(d.Name) || d.Name.Name == "init" {
				return false
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch v := spec.(type) {
				case *ast.ImportSpec:
					// Imports were independently checked above.
				case *ast.TypeSpec:
					if d.Tok != token.TYPE || !private(v.Name) {
						return false
					}
				case *ast.ValueSpec:
					for _, name := range v.Names {
						if !private(name) {
							return false
						}
					}
					if d.Tok == token.CONST {
						continue
					}
					// Preserve exactly the existing private error singleton;
					// do not admit new package-level mutable state.
					if d.Tok != token.VAR || filename != "receiver.go" || len(v.Names) != 1 || v.Names[0].Name != "errDenied" || v.Type != nil || len(v.Values) != 1 {
						return false
					}
					call, ok := v.Values[0].(*ast.CallExpr)
					if !ok || call.Ellipsis.IsValid() || len(call.Args) != 1 {
						return false
					}
					selector, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || selector.Sel.Name != "New" {
						return false
					}
					pkg, ok := selector.X.(*ast.Ident)
					text, textOK := call.Args[0].(*ast.BasicLit)
					if !ok || pkg.Name != "errors" || !textOK || text.Kind != token.STRING || text.Value != "\"rootless result unavailable\"" {
						return false
					}
					errorSingleton++
				default:
					return false
				}
			}
		default:
			return false
		}
	}
	return (filename == "receiver.go" && errorSingleton == 1) || (filename != "receiver.go" && errorSingleton == 0)
}

func TestDormantReceiverSourceShapeParserOnly(t *testing.T) {
	const source = `package rootlessresult
import ("bytes"; "crypto/ecdsa"; "crypto/elliptic"; "crypto/hpke"; "crypto/sha256"; "encoding/binary"; "errors"; "math/big"; "sync"; "unicode"; "unicode/utf8")
var errDenied = errors.New("rootless result unavailable")
type hidden struct{}
const privateConstant = 1
func privateFunction() {}
`
	check := func(name, raw string) bool {
		f, err := parser.ParseFile(token.NewFileSet(), name, raw, 0)
		return err == nil && dormantReceiverSourceShape(name, f)
	}
	if !check("receiver.go", source) {
		t.Fatal("reviewed source shape denied")
	}
	cases := map[string]string{
		"new type export":           source + "type Public struct{}",
		"new const export":          source + "const Public = 1",
		"new var export":            source + "var Public = 1",
		"new mutable private state": source + "var hiddenState = 1",
		"new function export":       source + "func Public() {}",
		"initializer hook":          source + "func init() {}",
		"unexpected dependency":     strings.Replace(source, "\"bytes\"", "\"time\"", 1),
		"duplicate dependency":      strings.Replace(source, "\"bytes\"", "\"sync\"", 1),
		"aliased dependency":        strings.Replace(source, "\"bytes\"", "b \"bytes\"", 1),
		"missing error singleton":   strings.Replace(source, "var errDenied = errors.New(\"rootless result unavailable\")", "", 1),
		"changed error initializer": strings.Replace(source, "rootless result unavailable", "synthetic", 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if check("receiver.go", raw) {
				t.Fatal("unexpected source shape admitted")
			}
		})
	}
	if check("unknown.go", source) {
		t.Fatal("unknown source filename admitted")
	}
}

func TestDormantReceiverNoRuntimeLinkageOrExports(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("source fixture")
	}
	dir := filepath.Dir(file)
	root := filepath.Dir(filepath.Dir(dir))
	entries, e := filepath.Glob(filepath.Join(dir, "*.go"))
	if e != nil {
		t.Fatal("source fixture")
	}
	n := 0
	for _, path := range entries {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		n++
		f, e := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if e != nil {
			t.Fatal("source shape")
		}
		if !dormantReceiverSourceShape(filepath.Base(path), f) {
			t.Fatal("unexpected dormant source shape")
		}
	}
	if n != 4 {
		t.Fatal("unexpected dormant source count")
	}
	if err := noResultRuntimeImport(root, dir); err != nil {
		t.Fatal(err)
	}
}

// Every repository production Go source is covered, including scripts and
// future top-level packages. Only the exact dormant package directory files and Git metadata are excluded;
// newly nested packages remain covered and test-only imports remain permitted.
func noResultRuntimeImport(root, excludedDir string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Dir(path) == excludedDir || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular Go source: %s", filepath.Base(path))
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			v, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if v == "github.com/c6svault/cli/internal/rootlessresult" {
				return fmt.Errorf("production runtime linked dormant result package: %s", filepath.Base(path))
			}
		}
		return nil
	})
}

func TestResultRuntimeImportGuardIncludesRepositoryRootAndScripts(t *testing.T) {
	root := t.TempDir()
	own := filepath.Join(root, "internal", "rootlessresult")
	if err := os.MkdirAll(filepath.Join(own, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "scripts"), 0700); err != nil {
		t.Fatal(err)
	}
	// Parser-only inert snippets; never compiled or executed.
	const prohibited = `package sample
 import "github.com/c6svault/cli/internal/rootlessresult"
 `
	if err := os.WriteFile(filepath.Join(root, "fixture_test.go"), []byte(prohibited), 0600); err != nil {
		t.Fatal(err)
	}
	if err := noResultRuntimeImport(root, own); err != nil {
		t.Fatal("test-only import was rejected")
	}
	for _, rel := range []string{"root.go", "scripts/tool.go", "internal/rootlessresult/nested/tool.go"} {
		path := filepath.Join(root, rel)
		if err := os.WriteFile(path, []byte(prohibited), 0600); err != nil {
			t.Fatal(err)
		}
		if err := noResultRuntimeImport(root, own); err == nil {
			t.Fatalf("production import was not detected: %s", rel)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDormantReceiverCopiedHandlesShareOneOpen(t *testing.T) {
	f := loadFixture(t)
	r, e, lp, o := f.review(t)
	v, err := newReceiver(r, f.key(t))
	if err != nil {
		t.Fatal("fixture receiver")
	}
	// Copy before any lock use; acceptance and opening must use the same state.
	before := *v
	if before.accept(consumeConfirmedWinner, e, lp, o) != nil || v.state != accepted {
		t.Fatal("copied handle did not share acceptance")
	}
	// Copy after acceptance. Multiple copies and original pointers race.
	after := *v
	var wg sync.WaitGroup
	var wins atomic.Int32
	for i := range 24 {
		h := []receiver{*v, before, after}[i%3]
		wg.Add(1)
		go func(h receiver) {
			defer wg.Done()
			value, err := h.openOnce(o)
			if err == nil && bytes.Equal(value, []byte("synthetic-only")) {
				wins.Add(1)
			}
			clear(value)
		}(h)
	}
	wg.Wait()
	if wins.Load() != 1 || v.opens != 1 || before.opens != 1 || after.opens != 1 ||
		v.key != nil || before.key != nil || after.key != nil || v.state != terminal ||
		before.state != terminal || after.state != terminal {
		t.Fatal("copied handles duplicated or retained custody")
	}
	if value, err := before.openOnce(o); value != nil || err != errDenied {
		t.Fatal("terminal copy reopened")
	}
}

func TestDormantReceiverCopiedHandlesShareDenial(t *testing.T) {
	f := loadFixture(t)
	for _, mode := range []string{"unknown", "denied", "before-accept", "duplicate-accept", "expired"} {
		t.Run(mode, func(t *testing.T) {
			r, e, lp, o := f.review(t)
			v, err := newReceiver(r, f.key(t))
			if err != nil {
				t.Fatal("fixture receiver")
			}
			alias := *v
			switch mode {
			case "unknown":
				if alias.accept(consumeUnknown, e, lp, o) != errDenied {
					t.Fatal("unknown")
				}
			case "denied":
				if alias.accept(consumeDenied, e, lp, o) != errDenied {
					t.Fatal("denied")
				}
			case "before-accept":
				if value, err := alias.openOnce(o); value != nil || err != errDenied {
					t.Fatal("early open")
				}
			case "duplicate-accept":
				if v.accept(consumeConfirmedWinner, e, lp, o) != nil || alias.accept(consumeConfirmedWinner, e, lp, o) != errDenied {
					t.Fatal("duplicate accept")
				}
			case "expired":
				if v.accept(consumeConfirmedWinner, e, lp, o) != nil {
					t.Fatal("fixture acceptance")
				}
				expired := o
				expired.utcUpper = r.permit.decisionExpiry
				if value, err := alias.openOnce(expired); value != nil || err != errDenied {
					t.Fatal("expired open")
				}
			}
			if v.key != nil || alias.key != nil || v.state != terminal || alias.state != terminal ||
				v.opens != 0 || alias.opens != 0 || v.accept(consumeConfirmedWinner, e, lp, o) != errDenied {
				t.Fatal("alias denial not absorbing")
			}
			if value, err := v.openOnce(o); value != nil || err != errDenied {
				t.Fatal("retired original reopened")
			}
		})
	}
	r, e, lp, o := f.review(t)
	_ = r
	var empty receiver
	for _, v := range []*receiver{nil, &empty} {
		if v.accept(consumeConfirmedWinner, e, lp, o) != errDenied {
			t.Fatal("empty receiver accepted")
		}
		if value, err := v.openOnce(o); value != nil || err != errDenied {
			t.Fatal("empty receiver opened")
		}
	}
}
