package rootlessresult

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"sync"
	"testing"
)

type syntheticPairStore struct {
	mu                                                         sync.Mutex
	raw                                                        []byte
	writes                                                     int
	failLock, failRead, failWrite, writeUnknown, wrongReadback bool
	quarantined                                                bool
	wrongReadbackWrite                                         int
}

func (s *syntheticPairStore) lockPairing() (func(), error) {
	if s.failLock {
		return nil, errors.New("lock")
	}
	s.mu.Lock()
	return s.mu.Unlock, nil
}
func (s *syntheticPairStore) loadPairing() ([]byte, bool, error) {
	if s.failRead || s.quarantined {
		return nil, false, errors.New("read")
	}
	if s.wrongReadback && s.writes > 0 || s.wrongReadbackWrite > 0 && s.writes == s.wrongReadbackWrite {
		return []byte("wrong"), true, nil
	}
	return bytes.Clone(s.raw), len(s.raw) > 0, nil
}
func (s *syntheticPairStore) savePairing(raw []byte) error {
	s.writes++
	if s.failWrite {
		s.quarantined = true
		return errors.New("write")
	}
	s.raw = bytes.Clone(raw)
	if s.writeUnknown {
		s.quarantined = true
		return errors.New("unknown")
	}
	return nil
}
func (s *syntheticPairStore) acknowledgePairing() error {
	if s.quarantined {
		return errors.New("denied")
	}
	return nil
}
func (s *syntheticPairStore) quarantinePairing() error { s.quarantined = true; return nil }
func testPairScope() pairScope {
	return pairScope{Service: "c6s", Environment: "synthetic", Owner: lp16{1}, Organization: lp16{2}}
}
func testPairFixture(t *testing.T) (*pairCustody, *syntheticPairStore, pairOffer, pairBinding, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	s := &syntheticPairStore{}
	c := &pairCustody{store: s}
	o, err := c.begin(testPairScope(), 1, 100, 400)
	if err != nil {
		t.Fatal("begin", err)
	}
	sign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("synthetic key")
	}
	agree, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("synthetic key")
	}
	n := pairNative{Device: lp16{3}, Signing: lp65(elliptic.Marshal(sign.Curve, sign.X, sign.Y)), Agreement: lp65(elliptic.Marshal(agree.Curve, agree.X, agree.Y)), Nonce: lp32{4}}
	raw := pairFrame(o, n)
	b := pairBinding{Offer: o, Native: n, Digest: sha256.Sum256(raw)}
	return c, s, o, b, raw, sign
}
func testPairComplete(t *testing.T, c *pairCustody, b pairBinding, raw []byte, native *ecdsa.PrivateKey) pairCurrentObservation {
	t.Helper()
	sig, e := c.compare(raw, pairOOBComparison{b, true}, 101)
	if e != nil || !pairVerify(b.Offer.Signing, raw, sig) || pairVerify(b.Offer.ClientAuth, raw, sig) || pairVerify(b.Offer.DPoP, raw, sig) {
		t.Fatal("app key separation", e)
	}
	n, e := pairSign(native, raw)
	if e != nil {
		t.Fatal("native")
	}
	if e = c.commit(raw, n, pairCommitObservation{b, true, true, true, lp32{9}}, 102); e != nil {
		t.Fatal("commit", e)
	}
	x := pairCurrentObservation{b, true, true, lp32{9}}
	if p, e := c.active(x); e != nil || p != b {
		t.Fatal("binding")
	}
	return x
}
func TestPairCustodyOOBExactOneUseAndPurposeSeparation(t *testing.T) {
	c, s, o, b, raw, native := testPairFixture(t)
	if _, e := c.active(pairCurrentObservation{b, true, true, lp32{9}}); e == nil {
		t.Fatal("pending enrollment active")
	}
	x := testPairComplete(t, c, b, raw, native)
	if len(s.raw) > pairRecordMax {
		t.Fatal("portable store maximum")
	}
	r, ok := pairDecode(s.raw)
	if !ok || r.Phase != pairEnrolled {
		t.Fatal("durable state")
	}
	defer pairRecordClear(&r)
	if len(r.Keys[0]) != 32 || len(r.Keys[1]) != 32 || len(r.Keys[2]) != 32 || bytes.Equal(r.Keys[0], r.Keys[1]) || bytes.Equal(r.Keys[0], r.Keys[2]) || bytes.Equal(r.Keys[1], r.Keys[2]) {
		t.Fatal("three distinct agent keys")
	}
	original := sha256.Sum256(s.raw)
	p1, k1, e := c.prepareRecipient(x, recipientOrdinaryEnv, lp32{11})
	if e != nil {
		t.Fatal("ephemeral 1")
	}
	p2, k2, e := c.prepareRecipient(x, recipientOrdinaryEnv, lp32{12})
	if e != nil {
		t.Fatal("ephemeral 2")
	}
	if k1 == k2 || !pairDistinct(o.Signing, o.ClientAuth, o.DPoP, b.Native.Signing, b.Native.Agreement, k1, k2) || sha256.Sum256(s.raw) != original {
		t.Fatal("ephemeral only")
	}
	p1.discard()
	p2.discard()
	// Existing persisted exact pins can be used only with independent current observation.
	reopened := &pairCustody{store: s}
	if p, e := reopened.active(x); e != nil || p != b {
		t.Fatal("reopen")
	}
	if _, e := c.compare(raw, pairOOBComparison{b, true}, 103); e == nil {
		t.Fatal("recompare")
	}
	ns, _ := pairSign(native, raw)
	if e := c.commit(raw, ns, pairCommitObservation{b, true, true, true, lp32{9}}, 103); e == nil {
		t.Fatal("recommit")
	}
	if _, e := c.begin(o.Scope, 2, 103, 400); e == nil {
		t.Fatal("active replacement")
	}
	if s.writes != 3 {
		t.Fatal("unexpected writes", s.writes)
	}
}
func TestPairCustodyRejectsSubstitutionExpiryAndNoOOB(t *testing.T) {
	c, s, o, b, raw, native := testPairFixture(t)
	for _, x := range []struct {
		name string
		f    func(*pairOOBComparison)
	}{
		{"one-way relay", func(x *pairOOBComparison) { x.IndependentlyCompared = false }},
		{"wrong owner", func(x *pairOOBComparison) { x.Binding.Offer.Scope.Owner = lp16{7} }},
		{"wrong org", func(x *pairOOBComparison) { x.Binding.Offer.Scope.Organization = lp16{7} }},
		{"wrong agent", func(x *pairOOBComparison) { x.Binding.Offer.Agent = lp16{7} }},
		{"wrong native", func(x *pairOOBComparison) { x.Binding.Native.Device = lp16{7} }},
		{"wrong generation", func(x *pairOOBComparison) { x.Binding.Offer.Generation++ }},
		{"wrong digest", func(x *pairOOBComparison) { x.Binding.Digest[0] ^= 1 }},
		{"wrong native key", func(x *pairOOBComparison) { x.Binding.Native.Signing = x.Binding.Native.Agreement }},
	} {
		t.Run(x.name, func(t *testing.T) {
			v := pairOOBComparison{b, true}
			x.f(&v)
			if _, e := c.compare(raw, v, 101); e == nil {
				t.Fatal("accepted substitution")
			}
		})
	}
	for _, now := range []uint64{0, 99, 400, math.MaxUint64} {
		cc, ss, _, bb, ff, _ := testPairFixture(t)
		if _, e := cc.compare(ff, pairOOBComparison{bb, true}, now); e == nil {
			t.Fatal("invalid time")
		}
		rr, ok := pairDecode(ss.raw)
		if !ok || rr.Phase != pairRetired || len(rr.Keys[0])+len(rr.Keys[1])+len(rr.Keys[2]) != 0 {
			t.Fatal("invalid time not terminal")
		}
	}
	for _, n := range []pairNative{{Device: b.Native.Device, Signing: o.Signing, Agreement: b.Native.Agreement, Nonce: b.Native.Nonce}, {Device: b.Native.Device, Signing: b.Native.Signing, Agreement: b.Native.Signing, Nonce: b.Native.Nonce}, {Device: b.Native.Device, Signing: b.Native.Signing, Agreement: b.Native.Agreement, Nonce: o.OfferNonce}} {
		f := pairFrame(o, n)
		if _, e := c.compare(f, pairOOBComparison{pairBinding{o, n, sha256.Sum256(f)}, true}, 101); e == nil {
			t.Fatal("duplicate key or nonce")
		}
	}
	for _, f := range [][]byte{append(bytes.Clone(raw), 0), raw[:len(raw)-1], make([]byte, maxFrame+1)} {
		if _, e := c.compare(f, pairOOBComparison{b, true}, 101); e == nil {
			t.Fatal("bad frame")
		}
	}
	if _, e := c.compare(raw, pairOOBComparison{b, true}, 101); e != nil {
		t.Fatal(e)
	}
	ns, _ := pairSign(native, raw)
	for _, co := range []pairCommitObservation{{b, false, true, true, lp32{1}}, {b, true, false, true, lp32{1}}, {b, true, true, false, lp32{1}}, {b, true, true, true, lp32{}}, {pairBinding{}, true, true, true, lp32{1}}} {
		if e := c.commit(raw, ns, co, 102); e == nil {
			t.Fatal("commit observation")
		}
	}
	ns2 := bytes.Clone(ns)
	ns2[0] ^= 1
	if e := c.commit(raw, ns2, pairCommitObservation{b, true, true, true, lp32{1}}, 102); e == nil {
		t.Fatal("invalid signature")
	}
	if e := c.commit(raw, ns, pairCommitObservation{b, true, true, true, lp32{1}}, 400); e == nil {
		t.Fatal("late commit")
	}
	if s.writes != 5 {
		t.Fatal("expected begin, first observed compare floor, comparison, first observed commit floor, expiry tombstone", s.writes)
	}
	rr, ok := pairDecode(s.raw)
	if !ok || rr.Phase != pairRetired || rr.ClockUpper != 400 {
		t.Fatal("late commit not terminal")
	}

}
func TestPairCustodyRetireGenerationAndExactCurrentFence(t *testing.T) {
	c, s, o, b, raw, native := testPairFixture(t)
	x := testPairComplete(t, c, b, raw, native)
	for _, mut := range []func(*pairCurrentObservation){
		func(x *pairCurrentObservation) { x.Active = false },
		func(x *pairCurrentObservation) { x.CurrentEligible = false },
		func(x *pairCurrentObservation) { x.CommitReceipt[0] ^= 1 },
		func(x *pairCurrentObservation) { x.Binding.Offer.Generation++ },
		func(x *pairCurrentObservation) { x.Binding.Native.Device = lp16{9} },
		func(x *pairCurrentObservation) { x.Binding.Digest[0] ^= 1 },
		func(x *pairCurrentObservation) { x.Binding.Offer.Scope.Environment = "other" },
	} {
		y := x
		mut(&y)
		if _, _, e := c.prepareRecipient(y, recipientOrdinaryEnv, lp32{11}); e == nil {
			t.Fatal("stale authority")
		}
	}
	wrong := o
	wrong.Agent[0] ^= 1
	if e := c.retire(wrong); e == nil {
		t.Fatal("wrong retire")
	}
	if e := c.retire(o); e != nil {
		t.Fatal(e)
	}
	r, ok := pairDecode(s.raw)
	if !ok || r.Phase != pairRetired || len(r.Keys[0])+len(r.Keys[1])+len(r.Keys[2]) != 0 {
		t.Fatal("tombstone")
	}
	if _, e := c.active(x); e == nil {
		t.Fatal("revoked access")
	}
	if _, e := c.begin(o.Scope, 1, 200, 400); e == nil {
		t.Fatal("reused generation")
	}
	other := o.Scope
	other.Owner = lp16{9}
	if _, e := c.begin(other, 2, 200, 400); e == nil {
		t.Fatal("wrong owner")
	}
	n, e := c.begin(o.Scope, 2, 200, 400)
	if e != nil || n.Agent == o.Agent || n.OfferNonce == o.OfferNonce || !pairDistinct(n.Signing, n.ClientAuth, n.DPoP, o.Signing, o.ClientAuth, o.DPoP) {
		t.Fatal("generation reset")
	}
	if _, e := c.compare(raw, pairOOBComparison{b, true}, 201); e == nil {
		t.Fatal("old frame after reenroll")
	}
	if _, e := c.active(x); e == nil {
		t.Fatal("ABA")
	}
}
func TestPairCustodyStoreFailuresCanonicalCorruptionAndConcurrency(t *testing.T) {
	for _, s := range []*syntheticPairStore{{failLock: true}, {failRead: true}, {failWrite: true}, {writeUnknown: true}, {wrongReadback: true}} {
		c := &pairCustody{store: s}
		if _, e := c.begin(testPairScope(), 1, 100, 400); e == nil {
			t.Fatal("store failure")
		}
		if _, e := c.begin(testPairScope(), 1, 100, 400); e == nil {
			t.Fatal("retry after failure")
		}
	}
	s := &syntheticPairStore{}
	var wg sync.WaitGroup
	out := make(chan bool, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &pairCustody{store: s}
			_, e := c.begin(testPairScope(), 1, 100, 400)
			out <- e == nil
		}()
	}
	wg.Wait()
	close(out)
	n := 0
	for ok := range out {
		if ok {
			n++
		}
	}
	if n != 1 || s.writes != 1 {
		t.Fatal("one active offer", n)
	}
	raw := bytes.Clone(s.raw)
	for _, bad := range [][]byte{append(bytes.Clone(raw), ' '), append([]byte(`{"Version":2,`), raw[1:]...), []byte(`{"Version":1}`), make([]byte, pairRecordMax+1)} {
		s.raw = bad
		c := &pairCustody{store: s}
		if _, e := c.begin(testPairScope(), 2, 100, 400); e == nil {
			t.Fatal("corrupt state reset")
		}
	}
	// Closed canonical but wrong private key cannot be restored.
	var disk pairDiskRecord
	if json.Unmarshal(raw, &disk) != nil {
		t.Fatal("fixture")
	}
	disk.Keys[1] = bytes.Clone(disk.Keys[0])
	s.raw, _ = json.Marshal(disk)
	if _, e := (&pairCustody{store: s}).begin(testPairScope(), 2, 100, 400); e == nil {
		t.Fatal("substituted private key")
	}
	// Ambiguous compare and final local commit never return immediate authority,
	// nor can a different process silently replay an existing transition.
	cc, ss, _, bb, ff, nn := testPairFixture(t)
	ss.writeUnknown = true
	sig, e := cc.compare(ff, pairOOBComparison{bb, true}, 101)
	if e == nil || sig != nil {
		t.Fatal("unknown comparison published")
	}
	ss.writeUnknown = false
	if _, e := (&pairCustody{store: ss}).compare(ff, pairOOBComparison{bb, true}, 101); e == nil {
		t.Fatal("replayed unknown transition")
	}
	cc, ss, _, bb, ff, nn = testPairFixture(t)
	if _, e := cc.compare(ff, pairOOBComparison{bb, true}, 101); e != nil {
		t.Fatal(e)
	}
	ns, _ := pairSign(nn, ff)
	ss.writeUnknown = true
	if e := cc.commit(ff, ns, pairCommitObservation{bb, true, true, true, lp32{9}}, 102); e == nil {
		t.Fatal("unknown commit")
	}
	cx := pairCurrentObservation{bb, true, true, lp32{9}}
	if _, e := cc.active(cx); e == nil {
		t.Fatal("unknown current process promoted")
	}
	ss.writeUnknown = false
	fresh := &pairCustody{store: ss}
	if e := fresh.commit(ff, ns, pairCommitObservation{bb, true, true, true, lp32{9}}, 102); e == nil {
		t.Fatal("replayed unknown commit")
	}
	wrongReceipt := cx
	wrongReceipt.CommitReceipt[0] ^= 1
	if _, e := fresh.active(wrongReceipt); e == nil {
		t.Fatal("unknown acknowledgement inferred from store")
	}
	if _, e := fresh.active(cx); e == nil || !ss.quarantined {
		t.Fatal("uncertain write silently reopened")
	}

	// Local offer unknown after write does not return public identity and cannot
	// be silently replayed as a new offer even from another instance.
	u := &syntheticPairStore{writeUnknown: true}
	c := &pairCustody{store: u}
	o, e := c.begin(testPairScope(), 1, 100, 400)
	if e == nil || o != (pairOffer{}) {
		t.Fatal("unknown publication")
	}
	u.writeUnknown = false
	if _, e := (&pairCustody{store: u}).begin(testPairScope(), 1, 100, 400); e == nil {
		t.Fatal("unknown replay")
	}
}

func TestPairCustodySharedPublicCandidate(t *testing.T) {
	raw, err := os.ReadFile("testdata/rootless-pair-public-candidate.json")
	if err != nil || hex.EncodeToString(hashBytes(raw)) != "10713830f1fd50b415e798c7c6c3cb194afd004d3a627f5b0cd6e7aa6bf9f997" {
		t.Fatal("exact public candidate")
	}
	var j struct {
		Schema, BaseVectorSha256, ProductCommit, Service, Environment, Owner, PersonalOrg, Agent, AgentSigningPublic,
		AgentClientAuthPublic, AgentDPoPPublic, NativeDevice, NativeSigningPublic, NativeAgreementPublic,
		OfferNonce, NativeNonce, PairFrame, PairDigest, AgentSignature, NativeSignature string
		PairGeneration, Issued, Expires uint64
	}
	if json.Unmarshal(raw, &j) != nil || j.Schema != "c6s.rootless.public-pair-candidate/v1" ||
		j.BaseVectorSha256 != "a912ab5ed2fc1a237a2ee1b2e015fa48f09a950791982862eeda5477850364b2" ||
		j.ProductCommit != "833891142621bbafd76702dd5588c6d85369bd7c" {
		t.Fatal("candidate provenance")
	}
	h := func(s string, n int) []byte {
		b, e := hex.DecodeString(s)
		if e != nil || len(b) != n {
			t.Fatal("vector shape")
		}
		return b
	}
	o := pairOffer{Scope: pairScope{j.Service, j.Environment, lp16(h(j.Owner, 16)), lp16(h(j.PersonalOrg, 16))},
		Agent: lp16(h(j.Agent, 16)), Signing: lp65(h(j.AgentSigningPublic, 65)), ClientAuth: lp65(h(j.AgentClientAuthPublic, 65)),
		DPoP: lp65(h(j.AgentDPoPPublic, 65)), Generation: j.PairGeneration, OfferNonce: lp32(h(j.OfferNonce, 32)), Issued: j.Issued, Expires: j.Expires}
	n := pairNative{lp16(h(j.NativeDevice, 16)), lp65(h(j.NativeSigningPublic, 65)), lp65(h(j.NativeAgreementPublic, 65)), lp32(h(j.NativeNonce, 32))}
	f := h(j.PairFrame, 612)
	b, ok := parsePairFrame(f, o)
	if !ok || b.Native != n || b.Digest != lp32(h(j.PairDigest, 32)) || !bytes.Equal(f, pairFrame(o, n)) ||
		!pairVerify(o.Signing, f, h(j.AgentSignature, 64)) || !pairVerify(n.Signing, f, h(j.NativeSignature, 64)) ||
		pairVerify(o.ClientAuth, f, h(j.AgentSignature, 64)) || pairVerify(o.DPoP, f, h(j.AgentSignature, 64)) {
		t.Fatal("exact shared frame/signatures")
	}
	// Public fixture scalars 1/2/3 only. Never use these as production keys.
	rec := pairRecord{Version: pairRecordVersion, Phase: pairPending, ClockUpper: o.Issued, Offer: o}
	for i := range rec.Keys {
		rec.Keys[i] = make([]byte, 32)
		rec.Keys[i][31] = byte(i + 1)
	}
	encoded, ok := pairEncode(rec)
	if !ok {
		t.Fatal("fixture custody")
	}
	s := &syntheticPairStore{raw: encoded}
	c := &pairCustody{store: s}
	sig, e := c.compare(f, pairOOBComparison{b, true}, j.Issued+1)
	if e != nil || !pairVerify(o.Signing, f, sig) {
		t.Fatal("fixture compare", e)
	}
	if e := c.commit(f, h(j.NativeSignature, 64), pairCommitObservation{b, true, true, true, lp32{9}}, j.Issued+2); e != nil {
		t.Fatal("fixture enroll", e)
	}
	// Mutating caller-owned frame after admission cannot mutate durable record.
	f[0] ^= 1
	if _, e := c.active(pairCurrentObservation{b, true, true, lp32{9}}); e != nil {
		t.Fatal("retained frame mutated")
	}
}

func TestPairCustodyPortableBoundsAndConcurrentCommit(t *testing.T) {
	s := &syntheticPairStore{}
	c := &pairCustody{store: s}
	scope := testPairScope()
	scope.Service = strings.Repeat("s", 64)
	scope.Environment = strings.Repeat("e", 64)
	for _, x := range []struct{ gen, issued, expiry uint64 }{{math.MaxUint64, 100, 200}, {1, 100, 401}, {1, 0, 200}, {1, math.MaxInt64, math.MaxUint64}} {
		if _, e := c.begin(scope, x.gen, x.issued, x.expiry); e == nil {
			t.Fatal("invalid time/generation")
		}
	}
	o, e := c.begin(scope, math.MaxInt64, math.MaxInt64-300, math.MaxInt64)
	if e != nil {
		t.Fatal("valid max offer", e)
	}
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n := pairNative{Device: lp16{255}, Signing: lp65(elliptic.Marshal(a.Curve, a.X, a.Y)), Agreement: lp65(elliptic.Marshal(bkey.Curve, bkey.X, bkey.Y)), Nonce: lp32{255}}
	f := pairFrame(o, n)
	binding := pairBinding{o, n, sha256.Sum256(f)}
	if _, e := c.compare(f, pairOOBComparison{binding, true}, o.Issued+1); e != nil {
		t.Fatal("bounded compare", e)
	}
	ns, _ := pairSign(a, f)
	var wg sync.WaitGroup
	out := make(chan bool, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sibling := &pairCustody{store: s}
			out <- sibling.commit(f, ns, pairCommitObservation{binding, true, true, true, lp32{9}}, o.Issued+2) == nil
		}()
	}
	wg.Wait()
	close(out)
	winners := 0
	for v := range out {
		if v {
			winners++
		}
	}
	if winners != 1 || s.writes != 3 || len(s.raw) > pairRecordMax {
		t.Fatal("one commit", winners, len(s.raw))
	}
}

func TestPairCustodyObservedExpiryAndClockFloorAcrossRestart(t *testing.T) {
	for _, mode := range []string{"pending-expiry", "compared-expiry", "compare-rollback", "rejected-floor", "duplicate-expiry", "early-commit-expiry", "new-offer-expiry"} {
		t.Run(mode, func(t *testing.T) {
			c, s, o, b, raw, native := testPairFixture(t)
			ns, _ := pairSign(native, raw)
			ob := pairOOBComparison{b, true}
			co := pairCommitObservation{b, true, true, true, lp32{9}}
			switch mode {
			case "pending-expiry":
				if _, e := c.compare(raw, ob, 400); e == nil {
					t.Fatal("late compare")
				}
			case "compared-expiry":
				if _, e := c.compare(raw, ob, 399); e != nil {
					t.Fatal(e)
				}
				if e := c.commit(raw, ns, co, 400); e == nil {
					t.Fatal("late commit")
				}
			case "compare-rollback":
				if _, e := c.compare(raw, ob, 399); e != nil {
					t.Fatal(e)
				}
				if e := (&pairCustody{store: s}).commit(raw, ns, co, 101); e == nil {
					t.Fatal("commit before compared")
				}
			case "rejected-floor":
				if _, e := c.compare(raw, pairOOBComparison{b, false}, 350); e == nil {
					t.Fatal("unconfirmed")
				}
				r, ok := pairDecode(s.raw)
				if !ok || r.ClockUpper != 350 || r.Phase != pairPending {
					t.Fatal("rejected clock floor")
				}
				defer pairRecordClear(&r)
				if _, e := (&pairCustody{store: s}).compare(raw, ob, 101); e == nil {
					t.Fatal("rollback after rejected observation")
				}
			case "duplicate-expiry":
				if _, e := c.compare(raw, ob, 399); e != nil {
					t.Fatal(e)
				}
				if _, e := c.compare(raw, ob, 400); e == nil {
					t.Fatal("late duplicate compare")
				}
			case "early-commit-expiry":
				if e := c.commit(raw, ns, co, 400); e == nil {
					t.Fatal("uncompared expired commit")
				}
			case "new-offer-expiry":
				if _, e := c.begin(o.Scope, 2, 400, 500); e == nil {
					t.Fatal("implicit renewal at expiry")
				}
			}
			fresh := &pairCustody{store: s}
			if sig, e := fresh.compare(raw, ob, 101); e == nil || sig != nil {
				t.Fatal("expired/uncertain ceremony resurrected")
			}
			if e := fresh.commit(raw, ns, co, 101); e == nil {
				t.Fatal("expired commit resurrected")
			}
			r, ok := pairDecode(s.raw)
			if !ok || r.Phase != pairRetired || r.ClockUpper < 350 ||
				len(r.Keys[0])+len(r.Keys[1])+len(r.Keys[2]) != 0 || r.Offer != o {
				t.Fatal("terminal tombstone")
			}
			if _, e := fresh.begin(o.Scope, 2, 101, 300); e == nil {
				t.Fatal("new generation before clock floor")
			}
			if _, e := fresh.begin(o.Scope, 1, 401, 500); e == nil {
				t.Fatal("generation reused")
			}
			if _, e := fresh.begin(o.Scope, 2, 401, 500); e != nil {
				t.Fatal("explicit fresh generation", e)
			}
		})
	}
}
func TestPairCustodyExpiryUnknownWriteQuarantinesAcrossRestart(t *testing.T) {
	for _, mode := range []string{"before-write", "after-write", "readback"} {
		t.Run(mode, func(t *testing.T) {
			c, s, o, b, raw, native := testPairFixture(t)
			if mode == "before-write" {
				s.failWrite = true
			}
			if mode == "after-write" {
				s.writeUnknown = true
			}
			if mode == "readback" {
				s.wrongReadbackWrite = s.writes + 1
			}
			if _, e := c.compare(raw, pairOOBComparison{b, true}, 400); e == nil {
				t.Fatal("late compare")
			}
			if !c.failed || !s.quarantined {
				t.Fatal("uncertainty not sticky")
			}
			s.failWrite = false
			s.writeUnknown = false
			s.wrongReadbackWrite = 0
			oldWrites := s.writes
			fresh := &pairCustody{store: s}
			if _, e := fresh.compare(raw, pairOOBComparison{b, true}, 101); e == nil {
				t.Fatal("unknown expiry resumed")
			}
			ns, _ := pairSign(native, raw)
			if e := fresh.commit(raw, ns, pairCommitObservation{b, true, true, true, lp32{9}}, 101); e == nil {
				t.Fatal("unknown expiry commit resumed")
			}
			if _, e := fresh.begin(o.Scope, 2, 401, 500); e == nil || s.writes != oldWrites {
				t.Fatal("unknown state reset or retried")
			}
		})
	}
}

// Construct a public-vector-derived synthetic local review for a generated
// pairing/recipient. This exercises handoff only, not a signed network request
// or real current-authority evidence. No result is opened or launched.
func localRecipientReview(t *testing.T, s *syntheticPairStore, current pairCurrentObservation, public lp65) (resultReview, []byte) {
	t.Helper()
	f := loadFixture(t)
	r, _, _, _ := f.review(t)
	rh, okR := parseFields(f.b(t, "requestHeader"), "request", 32, 16, 16, 32, 65, 8, 8, 4)
	i, okI := parseFields(r.intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
	if !okR || !okI {
		t.Fatal("public fixture request")
	}
	rh[4] = public[:]
	header := frame("request", rh...)
	r.requestHeaderDigest = sha256.Sum256(header)
	i[0] = r.requestHeaderDigest[:]
	r.intent = frame("intent", i...)
	d, ok := parseFields(r.decisionHeader, "decision-approve", 32, 32, 32, 65, 32, 8, 8, 16, 16, 8, 8, 8)
	cn, okCN := parseFields(r.consumeFrame, "sign-consume", 32, 32, 32, 16, 65, 32, 8)
	if !ok || !okCN {
		t.Fatal("public fixture")
	}
	d[3] = public[:]
	cn[4] = public[:]
	r.decisionHeader = frame("decision-approve", d...)
	r.consumeFrame = frame("sign-consume", cn...)
	r.permit.recipient = public
	r.permit.consume = sha256.Sum256(r.consumeFrame)
	r.permit.nativeSigner = current.Binding.Native.Signing
	r.permit.nativeDevice = current.Binding.Native.Device
	r.permit.pairGeneration = current.Binding.Offer.Generation
	r.agentSigner = current.Binding.Offer.Signing
	record, ok := pairDecode(s.raw)
	if !ok {
		t.Fatal("synthetic record")
	}
	defer pairRecordClear(&record)
	k, e := ecdsa.ParseRawPrivateKey(elliptic.P256(), record.Keys[0])
	if e != nil {
		t.Fatal("synthetic pair signer")
	}
	r.consumeSignature, e = pairSign(k, r.consumeFrame)
	if e != nil || !validOrdinaryReview(r) {
		t.Fatal("synthetic local review")
	}
	return r, header
}

// Isolated custody tests use the same public transcript as localRecipientReview.
func (p *pendingRecipient) beginSubmission(t *testing.T, id lp32, current pairCurrentObservation) (submissionPins, error) {
	digest := sha256.Sum256(loadFixture(t).b(t, "requestSignFrame"))
	return p.reserveSubmission(id, current, func(pairRecord) (lp32, error) { return digest, nil })
}

// A synthetic positive local observation is not a server receipt.
func acknowledgeTestSubmission(t *testing.T, p *pendingRecipient, id lp32, current pairCurrentObservation) {
	t.Helper()
	pins, err := p.beginSubmission(t, id, current)
	if err != nil || p.finishSubmission(pins, submissionReceipt{submissionConfirmed, pins.request, p.deadline, false}, current, p.issued) != nil {
		t.Fatal("confirm synthetic original submission")
	}
}

func TestPendingRecipientExactOrdinaryHandoffOneWinner(t *testing.T) {
	c, s, _, b, raw, native := testPairFixture(t)
	x := testPairComplete(t, c, b, raw, native)
	original := sha256.Sum256(s.raw)
	id := lp32{41}
	p, pub, e := c.prepareRecipient(x, recipientOrdinaryEnv, id)
	if e != nil || p == nil || !nonzeroLP(pub[:]) {
		t.Fatal("prepare")
	}
	r, header := localRecipientReview(t, s, x, pub)
	if e = p.bindRequest(id, header, r.intent, x); e != nil {
		t.Fatal("bind")
	}
	acknowledgeTestSubmission(t, p, id, x)
	var wg sync.WaitGroup
	out := make(chan *receiver, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rv, e := p.handoff(id, x, r)
			if e == nil {
				out <- rv
			} else if rv != nil {
				t.Error("denied handoff returned receiver")
			}
		}()
	}
	wg.Wait()
	close(out)
	if len(out) != 1 || p.key != nil || p.phase != recipientRetired || sha256.Sum256(s.raw) != original {
		t.Fatal("one in-memory handoff only")
	}
	rv := <-out
	if rv.opens != 0 || rv.state != waiting {
		t.Fatal("handoff alone opened or authorized result")
	}
	rv.retire()
	// Discard and handoff race only at this local holder. A completed handoff
	// owns the next waiting receiver; local discard cannot revoke it remotely.
	p, pub, e = c.prepareRecipient(x, recipientOrdinaryEnv, lp32{51})
	if e != nil {
		t.Fatal("prepare cancel race")
	}
	r, header = localRecipientReview(t, s, x, pub)
	if e = p.bindRequest(lp32{51}, header, r.intent, x); e != nil {
		t.Fatal("bind cancel race")
	}
	acknowledgeTestSubmission(t, p, lp32{51}, x)
	var result *receiver
	copiedCancel := *p
	wg.Add(2)
	go func() { defer wg.Done(); copiedCancel.discard() }()
	go func() { defer wg.Done(); result, _ = p.handoff(lp32{51}, x, r) }()
	wg.Wait()
	if p.key != nil || p.phase != recipientRetired {
		t.Fatal("cancel race retained key")
	}
	if result != nil {
		if result.opens != 0 || result.state != waiting {
			t.Fatal("cancel race opened result")
		}
		result.retire()
	}
	if got, e := p.handoff(lp32{51}, x, r); got != nil || e == nil {
		t.Fatal("cancel race replay")
	}

	// A value copy before the first lock and another after binding must share
	// the key and terminal state; neither gets its own one-use authority.
	for _, when := range []string{"before-bind", "after-bind", "after-discard"} {
		t.Run("value-copy-"+when, func(t *testing.T) {
			id := lp32{52}
			p, pub, e := c.prepareRecipient(x, recipientOrdinaryEnv, id)
			if e != nil {
				t.Fatal("prepare copied handle")
			}
			r, header := localRecipientReview(t, s, x, pub)
			before := *p
			if e = p.bindRequest(id, header, r.intent, x); e != nil {
				t.Fatal("bind original")
			}
			acknowledgeTestSubmission(t, p, id, x)
			after := *p
			if when == "after-discard" {
				before.discard()
				after = *p
			}
			alias := &before
			if when != "before-bind" {
				alias = &after
			}
			var wg sync.WaitGroup
			results := make(chan *receiver, 2)
			for _, h := range []*pendingRecipient{p, alias} {
				wg.Add(1)
				go func(h *pendingRecipient) {
					defer wg.Done()
					rv, e := h.handoff(id, x, r)
					if e == nil {
						results <- rv
					} else if rv != nil {
						t.Error("denied copy returned receiver")
					}
				}(h)
			}
			wg.Wait()
			close(results)
			want := 1
			if when == "after-discard" {
				want = 0
			}
			if len(results) != want || p.key != nil || before.key != nil || after.key != nil || p.phase != recipientRetired {
				t.Fatal("copied handle did not absorb exactly once")
			}
			for rv := range results {
				rv.retire()
			}
			if e := before.bindRequest(id, header, r.intent, x); e == nil {
				t.Fatal("copied terminal handle rebound")
			}
		})
	}
	t.Run("copied-double-bind", func(t *testing.T) {
		id := lp32{53}
		p, pub, e := c.prepareRecipient(x, recipientOrdinaryEnv, id)
		if e != nil {
			t.Fatal("prepare")
		}
		r, header := localRecipientReview(t, s, x, pub)
		copied := *p
		var wg sync.WaitGroup
		outcomes := make(chan error, 2)
		for _, h := range []*pendingRecipient{p, &copied} {
			wg.Add(1)
			go func(h *pendingRecipient) { defer wg.Done(); outcomes <- h.bindRequest(id, header, r.intent, x) }(h)
		}
		wg.Wait()
		close(outcomes)
		wins := 0
		for e := range outcomes {
			if e == nil {
				wins++
			}
		}
		if wins != 1 || p.key != nil || copied.phase != recipientRetired {
			t.Fatal("copied duplicate bind must absorb")
		}
		if rv, e := copied.handoff(id, x, r); e == nil || rv != nil {
			t.Fatal("duplicate bind handed off")
		}
	})
	t.Run("nil-and-zero-handle", func(t *testing.T) {
		for _, p := range []*pendingRecipient{nil, {}} {
			p.discard()
			if p.bindRequest(lp32{1}, []byte{1}, []byte{1}, x) == nil {
				t.Fatal("empty handle bound")
			}
			if rv, e := p.handoff(lp32{1}, x, resultReview{}); e == nil || rv != nil {
				t.Fatal("empty handle handed off")
			}
		}
	})
}

func TestPendingRecipientRejectsDeferredUseUnknownCurrentAndCancel(t *testing.T) {
	c, s, o, b, raw, native := testPairFixture(t)
	x := testPairComplete(t, c, b, raw, native)
	id := lp32{42}
	for _, use := range []recipientUse{0, 2, 3, 255} {
		if p, pub, e := c.prepareRecipient(x, use, id); e == nil || p != nil || pub != (lp65{}) {
			t.Fatal("deferred or unknown mode constructed recipient")
		}
	}
	if p, pub, e := c.prepareRecipient(x, recipientOrdinaryEnv, lp32{}); e == nil || p != nil || pub != (lp65{}) {
		t.Fatal("zero request")
	}
	for _, tc := range []string{"unbound", "foreign-local-id", "foreign-header", "foreign-context", "foreign-session", "wrong-header-recipient", "foreign-pair", "foreign-native", "foreign-generation", "wrong-recipient", "deferred-intent", "cancel", "rebind", "revoked"} {
		t.Run(tc, func(t *testing.T) {
			p, pub, e := c.prepareRecipient(x, recipientOrdinaryEnv, id)
			if e != nil {
				t.Fatal("prepare")
			}
			r, header := localRecipientReview(t, s, x, pub)
			if tc != "unbound" && tc != "wrong-header-recipient" {
				if e = p.bindRequest(id, header, r.intent, x); e != nil {
					t.Fatal("bind")
				}
			}
			if tc != "unbound" && tc != "wrong-header-recipient" {
				acknowledgeTestSubmission(t, p, id, x)
			}
			req, cur := id, x
			switch tc {
			case "foreign-local-id":
				req = lp32{43}
			case "foreign-header":
				r.requestHeaderDigest = lp32{44}
			case "foreign-context":
				r.permit.context = lp32{47}
			case "foreign-session":
				r.agentSession = lp16{48}
			case "wrong-header-recipient":
				f := loadFixture(t)
				if e = p.bindRequest(id, f.b(t, "requestHeader"), r.intent, x); e == nil {
					t.Fatal("wrong header recipient")
				}

			case "foreign-pair":
				cur.CommitReceipt = lp32{45}
			case "foreign-native":
				r.permit.nativeDevice = lp16{46}
			case "foreign-generation":
				r.permit.pairGeneration++
			case "wrong-recipient":
				r.permit.recipient = lp65{4}
			case "deferred-intent":
				fields, ok := parseFields(r.intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
				if !ok {
					t.Fatal("fixture intent")
				}
				fields[1] = []byte("otp-code-env")
				r.intent = frame("intent", fields...)
			case "cancel":
				p.discard()
			case "rebind":
				if e = p.bindRequest(id, header, r.intent, x); e == nil {
					t.Fatal("duplicate binding")
				}
			case "revoked":
				if e = c.retire(o); e != nil {
					t.Fatal("retire")
				}
			}
			if got, e := p.handoff(req, cur, r); e == nil || got != nil || p.key != nil || p.phase != recipientRetired {
				t.Fatal("unqualified handoff")
			}
			if got, e := p.handoff(id, x, r); e == nil || got != nil {
				t.Fatal("terminal replay")
			}
		})
	}
}

// A structurally valid review is not permission to replace the local intent
// after the original request was constructed. All inputs are public fixtures.
func TestPendingRecipientRejectsChangedBoundOrdinaryIntent(t *testing.T) {
	c, s, _, b, raw, native := testPairFixture(t)
	current := testPairComplete(t, c, b, raw, native)
	id := lp32{89}
	p, pub, err := c.prepareRecipient(current, recipientOrdinaryEnv, id)
	if err != nil {
		t.Fatal("prepare")
	}
	review, header := localRecipientReview(t, s, current, pub)
	if err := p.bindRequest(id, header, review.intent, current); err != nil {
		t.Fatal("bind")
	}
	acknowledgeTestSubmission(t, p, id, current)
	fields, ok := parseFields(review.intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
	if !ok {
		t.Fatal("public fixture intent")
	}
	fields[10] = []byte("OTHER_FIXTURE_ENV")
	changed := review
	changed.intent = frame("intent", fields...)
	if !validOrdinaryReview(changed) {
		t.Fatal("control: changed intent must remain structurally valid")
	}
	if receiver, err := p.handoff(id, current, changed); err == nil || receiver != nil {
		if receiver != nil {
			receiver.retire()
		}
		t.Fatal("changed ordinary intent crossed exact local handoff")
	}
	if receiver, err := p.handoff(id, current, review); err == nil || receiver != nil {
		t.Fatal("failed handoff was not absorbing")
	}
}

func TestPendingRecipientBindRequestValidatesAndDetachesIntent(t *testing.T) {
	c, s, _, b, raw, native := testPairFixture(t)
	current := testPairComplete(t, c, b, raw, native)
	for _, name := range []string{"detached-exact", "wrong-header", "nonordinary", "malformed", "zero-reference"} {
		t.Run(name, func(t *testing.T) {
			id := lp32{90}
			p, pub, err := c.prepareRecipient(current, recipientOrdinaryEnv, id)
			if err != nil {
				t.Fatal("prepare")
			}
			review, header := localRecipientReview(t, s, current, pub)
			intent := bytes.Clone(review.intent)
			fields, ok := parseFields(intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
			if !ok {
				t.Fatal("fixture intent")
			}
			switch name {
			case "wrong-header":
				fields[0] = make([]byte, 32)
				intent = frame("intent", fields...)
			case "nonordinary":
				fields[1] = []byte("otp-code-env")
				intent = frame("intent", fields...)
			case "malformed":
				intent = []byte{1}
			case "zero-reference":
				fields[4] = make([]byte, 16)
				intent = frame("intent", fields...)
			}
			err = p.bindRequest(id, header, intent, current)
			if name == "detached-exact" {
				if err != nil {
					t.Fatal("valid original intent rejected")
				}
				clear(intent)
				acknowledgeTestSubmission(t, p, id, current)
				r, err := p.handoff(id, current, review)
				if err != nil || r == nil {
					t.Fatal("caller mutation changed already-bound intent")
				}
				r.retire()
			} else {
				if err == nil {
					t.Fatal("invalid intent admitted")
				}
				if r, err := p.handoff(id, current, review); err == nil || r != nil {
					t.Fatal("invalid bind reopened")
				}
			}
			if p.phase != recipientRetired || p.intent != (lp32{}) || p.key != nil {
				t.Fatal("terminal holder retained custody")
			}
		})
	}
}

func TestPendingRecipientRequiresOriginalAcknowledgedSubmission(t *testing.T) {
	c, s, _, b, raw, native := testPairFixture(t)
	current := testPairComplete(t, c, b, raw, native)
	id := lp32{91}
	for _, name := range []string{
		"bound-only", "submitting-only", "denied", "unknown", "invalid-outcome",
		"wrong-receipt", "foreign-current", "duplicate-reservation",
		"duplicate-acknowledgement", "discard-before-ack",
	} {
		t.Run(name, func(t *testing.T) {
			p, pub, err := c.prepareRecipient(current, recipientOrdinaryEnv, id)
			if err != nil {
				t.Fatal("prepare")
			}
			review, header := localRecipientReview(t, s, current, pub)
			if err := p.bindRequest(id, header, review.intent, current); err != nil {
				t.Fatal("bind")
			}
			alias := *p
			if name != "bound-only" {
				pins, err := p.beginSubmission(t, id, current)
				if err != nil {
					t.Fatal("reserve")
				}
				outcome := submissionConfirmed
				observed := current
				switch name {
				case "submitting-only":
				case "denied":
					outcome = submissionDenied
				case "unknown":
					outcome = submissionUnknown
				case "invalid-outcome":
					outcome = 0
				case "wrong-receipt":
					pins.intent = lp32{45}
				case "foreign-current":
					observed.CommitReceipt = lp32{46}
				case "duplicate-reservation":
					if _, err := alias.beginSubmission(t, id, current); err == nil {
						t.Fatal("duplicate reservation")
					}
				case "discard-before-ack":
					alias.discard()
				}
				if name != "submitting-only" {
					receipt := submissionReceipt{outcome, pins.request, p.deadline, false}
					at := p.issued
					err := alias.finishSubmission(pins, receipt, observed, at)
					if name == "duplicate-acknowledgement" {
						if err != nil {
							t.Fatal("first acknowledgement")
						}
						err = p.finishSubmission(pins, receipt, current, at)
					}
					if err == nil {
						t.Fatal("unqualified acknowledgement")
					}
				}
			}
			if rv, err := p.handoff(id, current, review); err == nil || rv != nil {
				t.Fatal("unacknowledged or retired holder handed off")
			}
			if p.key != nil || alias.phase != recipientRetired {
				t.Fatal("holder retained key after terminal denial")
			}
			if _, err := alias.beginSubmission(t, id, current); err == nil {
				t.Fatal("terminal holder reserved again")
			}
		})
	}
}

func TestPendingRecipientConcurrentSubmissionReservation(t *testing.T) {
	c, s, _, b, raw, native := testPairFixture(t)
	current := testPairComplete(t, c, b, raw, native)
	id := lp32{92}
	p, pub, err := c.prepareRecipient(current, recipientOrdinaryEnv, id)
	if err != nil {
		t.Fatal("prepare")
	}
	review, header := localRecipientReview(t, s, current, pub)
	if err := p.bindRequest(id, header, review.intent, current); err != nil {
		t.Fatal("bind")
	}
	alias := *p
	issued, deadline := p.issued, p.deadline
	var wg sync.WaitGroup
	reserved := make(chan submissionPins, 2)
	for _, h := range []*pendingRecipient{p, &alias} {
		wg.Add(1)
		go func(h *pendingRecipient) {
			defer wg.Done()
			if pins, err := h.beginSubmission(t, id, current); err == nil {
				reserved <- pins
			}
		}(h)
	}
	wg.Wait()
	close(reserved)
	if len(reserved) != 1 || p.phase != recipientRetired || alias.key != nil {
		t.Fatal("duplicate attempt did not retire shared custody")
	}
	pins := <-reserved
	if err := alias.finishSubmission(pins, submissionReceipt{submissionConfirmed, pins.request, deadline, false}, current, issued); err == nil {
		t.Fatal("duplicate attempt restored custody")
	}
	if rv, err := p.handoff(id, current, review); err == nil || rv != nil {
		t.Fatal("duplicate attempt authorized handoff")
	}
}
