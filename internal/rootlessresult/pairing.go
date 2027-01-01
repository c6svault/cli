// Dormant local enrollment candidate. No owner store, network, command,
// authentication token, OS credential backend or accepted wire is linked here.
package rootlessresult

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"sync"
)

const pairTag = "pair-v1-candidate"
const pairRecordVersion = 2
const pairRecordMax = 2560 // existing portable credential blob ceiling
const pairOfferMaxSeconds = 300

type pairScope struct {
	Service, Environment string
	Owner, Organization  lp16
}
type pairOffer struct {
	Scope                     pairScope
	Agent                     lp16
	Signing, ClientAuth, DPoP lp65
	Generation                uint64
	OfferNonce                lp32
	Issued, Expires           uint64
}
type pairNative struct {
	Device             lp16
	Signing, Agreement lp65
	Nonce              lp32
}
type pairBinding struct {
	Offer  pairOffer
	Native pairNative
	Digest lp32
}

// These observations must originate from the future independently qualified
// local OOB/presence and authenticated current-authority adapters, NEVER a
// caller-supplied JSON flag or a relay directory. They do not establish an OS
// partition, biometric presence, native eligibility or a relay receipt here.
type pairOOBComparison struct {
	Binding               pairBinding
	IndependentlyCompared bool
}
type pairCommitObservation struct {
	Binding                                              pairBinding
	NativeOwnerPresence, CurrentEligible, PositiveCommit bool
	Receipt                                              lp32
}
type pairCurrentObservation struct {
	Binding                 pairBinding
	CurrentEligible, Active bool
	CommitReceipt           lp32
}

type pairPhase uint8

const (
	pairPending pairPhase = iota + 1
	pairCompared
	pairEnrolled
	pairRetired
)

// One closed versioned local byte-store record retains all three independent
// agent key scalars and exact local pins atomically; no raw private bytes are
// returned to callers. Retired records preserve a generation tombstone, not
// keys. No recipient private key is written to this record.
type pairRecord struct {
	Version                                int
	Phase                                  pairPhase
	ClockUpper                             uint64
	Offer                                  pairOffer
	Keys                                   [3][]byte
	Frame, AgentSignature, NativeSignature []byte
	Receipt                                lp32
}

// A dedicated, isolated agent-only store adapter must implement an exclusive
// cross-process lock and atomic single-record replacement. Load must report
// missing only for definitive absence (not locked/unavailable/corrupt).
// An isolated real adapter must establish a durable uncertainty latch before
// each record mutation and refuse future loads after an unacknowledged write
// or readback, across processes/restarts. acknowledgePairing may clear the
// latch only after the caller has compared the exact readback under its lock.
// quarantinePairing must preserve that
// denial; a total storage failure cannot be solved by local code alone and
// requires independent non-regressing trusted clock/current-authority gates.
// The synthetic port tests this contract, not an actual OS durability claim.
// No owner deviceidentity/vault/session store can be substituted by a runtime
// integration. Existing generic OS credential stores are not proof of this
// isolation; their actual dedicated-principal qualification remains HOLD.
type pairStore interface {
	lockPairing() (release func(), err error)
	loadPairing() (raw []byte, exists bool, err error)
	savePairing(raw []byte) error
	acknowledgePairing() error
	quarantinePairing() error
}

type pairCustody struct {
	store  pairStore
	mu     sync.Mutex
	failed bool // unknown local write/readback blocks this process permanently
}

func pairLabel(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, b := range []byte(s) {
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
			return false
		}
	}
	return true
}
func pairScopeValid(s pairScope) bool {
	return pairLabel(s.Service) && pairLabel(s.Environment) && nonzeroLP(s.Owner[:]) && nonzeroLP(s.Organization[:])
}
func pairPointValid(p lp65) bool {
	_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), p[:])
	return p[0] == 4 && err == nil
}
func pairDistinct(ps ...lp65) bool {
	seen := map[lp65]bool{}
	for _, p := range ps {
		if !pairPointValid(p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}
func pairOfferValid(o pairOffer) bool {
	return pairScopeValid(o.Scope) && nonzeroLP(o.Agent[:]) && nonzeroLP(o.OfferNonce[:]) &&
		positiveLPTime(o.Generation) && positiveLPTime(o.Issued) && positiveLPTime(o.Expires) &&
		o.Issued < o.Expires && o.Expires-o.Issued <= pairOfferMaxSeconds &&
		pairDistinct(o.Signing, o.ClientAuth, o.DPoP)
}
func pairNativeValid(o pairOffer, n pairNative) bool {
	return nonzeroLP(n.Device[:]) && nonzeroLP(n.Nonce[:]) && n.Nonce != o.OfferNonce &&
		pairDistinct(o.Signing, o.ClientAuth, o.DPoP, n.Signing, n.Agreement)
}
func pairFrame(o pairOffer, n pairNative) []byte {
	return frame(pairTag, []byte(o.Scope.Service), []byte(o.Scope.Environment), o.Scope.Owner[:],
		o.Scope.Organization[:], o.Agent[:], o.Signing[:], o.ClientAuth[:], o.DPoP[:],
		n.Device[:], n.Signing[:], n.Agreement[:], binary.BigEndian.AppendUint64(nil, o.Generation),
		o.OfferNonce[:], n.Nonce[:], binary.BigEndian.AppendUint64(nil, o.Issued), binary.BigEndian.AppendUint64(nil, o.Expires))
}
func parsePairFrame(raw []byte, expected pairOffer) (pairBinding, bool) {
	f, ok := parseFields(raw, pairTag, -1, -1, 16, 16, 16, 65, 65, 65, 16, 65, 65, 8, 32, 32, 8, 8)
	if !ok || !pairOfferValid(expected) {
		return pairBinding{}, false
	}
	n := pairNative{Device: lp16(f[8]), Signing: lp65(f[9]), Agreement: lp65(f[10]), Nonce: lp32(f[13])}
	if !pairNativeValid(expected, n) || !bytes.Equal(raw, pairFrame(expected, n)) {
		return pairBinding{}, false
	}
	return pairBinding{Offer: expected, Native: n, Digest: sha256.Sum256(raw)}, true
}
func pairKey(raw []byte) (*ecdsa.PrivateKey, lp65, bool) {
	if len(raw) != 32 {
		return nil, lp65{}, false
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, lp65{}, false
	}
	p := lp65(elliptic.Marshal(k.Curve, k.X, k.Y))
	return k, p, true
}
func pairVerify(p lp65, raw, sig []byte) bool {
	if len(sig) != 64 || len(raw) > maxFrame || !pairPointValid(p) {
		return false
	}
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), p[:])
	return err == nil && ecdsa.Verify(k, hashBytes(raw), new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}
func pairSign(k *ecdsa.PrivateKey, raw []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, k, hashBytes(raw))
	if err != nil {
		return nil, errDenied
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}
func pairRecordClear(r *pairRecord) {
	for _, s := range r.Keys {
		clear(s)
	}
}
func pairRecordValid(r pairRecord) bool {
	if r.Version != pairRecordVersion || !pairOfferValid(r.Offer) || !positiveLPTime(r.ClockUpper) || r.ClockUpper < r.Offer.Issued {
		return false
	}
	if r.Phase == pairRetired {
		return len(r.Keys[0])+len(r.Keys[1])+len(r.Keys[2])+len(r.Frame)+len(r.AgentSignature)+len(r.NativeSignature) == 0 &&
			r.Receipt == lp32{}
	}
	if r.ClockUpper >= r.Offer.Expires {
		return false
	}
	for i, expected := range []lp65{r.Offer.Signing, r.Offer.ClientAuth, r.Offer.DPoP} {
		_, p, ok := pairKey(r.Keys[i])
		if !ok || p != expected {
			return false
		}
	}
	if r.Phase == pairPending {
		return len(r.Frame)+len(r.AgentSignature)+len(r.NativeSignature) == 0 && r.Receipt == lp32{}
	}
	b, ok := parsePairFrame(r.Frame, r.Offer)
	if !ok || !pairVerify(r.Offer.Signing, r.Frame, r.AgentSignature) {
		return false
	}
	if r.Phase == pairCompared {
		return len(r.NativeSignature) == 0 && r.Receipt == lp32{}
	}
	return r.Phase == pairEnrolled && nonzeroLP(r.Receipt[:]) && pairVerify(b.Native.Signing, r.Frame, r.NativeSignature)
}

// Compact closed local encoding keeps even maximum labels within the
// existing 2560-byte portable credential limit. This is local storage only.
type pairDiskOffer struct {
	Service, Environment                                              string
	Owner, Organization, Agent, Signing, ClientAuth, DPoP, OfferNonce []byte
	Generation, Issued, Expires                                       uint64
}
type pairDiskRecord struct {
	Version                                         int
	Phase                                           pairPhase
	ClockUpper                                      uint64
	Offer                                           pairDiskOffer
	Keys                                            [3][]byte
	Frame, AgentSignature, NativeSignature, Receipt []byte
}

func pairEncode(r pairRecord) ([]byte, bool) {
	if !pairRecordValid(r) {
		return nil, false
	}
	o := r.Offer
	d := pairDiskRecord{Version: r.Version, Phase: r.Phase, ClockUpper: r.ClockUpper, Offer: pairDiskOffer{
		Service: o.Scope.Service, Environment: o.Scope.Environment, Owner: o.Scope.Owner[:], Organization: o.Scope.Organization[:],
		Agent: o.Agent[:], Signing: o.Signing[:], ClientAuth: o.ClientAuth[:], DPoP: o.DPoP[:], OfferNonce: o.OfferNonce[:],
		Generation: o.Generation, Issued: o.Issued, Expires: o.Expires}, Keys: r.Keys, Frame: r.Frame,
		AgentSignature: r.AgentSignature, NativeSignature: r.NativeSignature, Receipt: r.Receipt[:]}
	b, err := json.Marshal(d)
	if err != nil || len(b) > pairRecordMax {
		clear(b)
		return nil, false
	}
	return b, true
}
func pairDecode(raw []byte) (pairRecord, bool) {
	var d pairDiskRecord
	if len(raw) == 0 || len(raw) > pairRecordMax || json.Unmarshal(raw, &d) != nil {
		for _, k := range d.Keys {
			clear(k)
		}
		return pairRecord{}, false
	}
	o := d.Offer
	if len(o.Owner) != 16 || len(o.Organization) != 16 || len(o.Agent) != 16 || len(o.Signing) != 65 ||
		len(o.ClientAuth) != 65 || len(o.DPoP) != 65 || len(o.OfferNonce) != 32 || len(d.Receipt) != 32 {
		for _, k := range d.Keys {
			clear(k)
		}
		return pairRecord{}, false
	}
	r := pairRecord{Version: d.Version, Phase: d.Phase, ClockUpper: d.ClockUpper, Offer: pairOffer{
		Scope: pairScope{o.Service, o.Environment, lp16(o.Owner), lp16(o.Organization)}, Agent: lp16(o.Agent),
		Signing: lp65(o.Signing), ClientAuth: lp65(o.ClientAuth), DPoP: lp65(o.DPoP), OfferNonce: lp32(o.OfferNonce),
		Generation: o.Generation, Issued: o.Issued, Expires: o.Expires}, Keys: d.Keys, Frame: d.Frame,
		AgentSignature: d.AgentSignature, NativeSignature: d.NativeSignature, Receipt: lp32(d.Receipt)}
	// Canonical local record only: reject duplicate, unknown, omitted and
	// alternate encodings before using any persisted key.
	b, ok := pairEncode(r)
	defer clear(b)
	if !ok || !bytes.Equal(raw, b) {
		pairRecordClear(&r)
		return pairRecord{}, false
	}
	return r, true
}
func (c *pairCustody) withRecord(fn func(pairRecord, bool) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed || c.store == nil {
		return errDenied
	}
	unlock, err := c.store.lockPairing()
	if err != nil || unlock == nil {
		return errDenied
	}
	defer unlock()
	raw, exists, err := c.store.loadPairing()
	defer clear(raw)
	if err != nil || !exists && len(raw) != 0 {
		return errDenied
	}
	if !exists {
		return fn(pairRecord{}, false)
	}
	rec, ok := pairDecode(raw)
	if !ok {
		return errDenied
	}
	defer pairRecordClear(&rec)
	return fn(rec, true)
}
func (c *pairCustody) save(r pairRecord) error {
	b, ok := pairEncode(r)
	if !ok {
		c.failed = true
		_ = c.store.quarantinePairing()
		return errDenied
	}
	defer clear(b)
	// The adapter must copy before acknowledgement; this local slice is
	// erased afterward. Unknown outcome is never retried or promoted here.
	if c.store.savePairing(b) != nil {
		c.failed = true
		_ = c.store.quarantinePairing() // denial-only, no retry or recovery here
		return errDenied
	}
	raw, exists, err := c.store.loadPairing()
	defer clear(raw)
	if err != nil || !exists || !bytes.Equal(raw, b) || c.store.acknowledgePairing() != nil {
		c.failed = true
		_ = c.store.quarantinePairing() // denial-only, no retry or recovery here
		return errDenied
	}
	return nil
}

func (c *pairCustody) begin(scope pairScope, generation, issued, expires uint64) (pairOffer, error) {
	var public pairOffer
	shapeOK := pairScopeValid(scope) && positiveLPTime(generation) && positiveLPTime(issued) && positiveLPTime(expires) &&
		expires > issued && expires-issued <= pairOfferMaxSeconds
	err := c.withRecord(func(old pairRecord, exists bool) error {
		// No implicit renewal of an expired/pending/active offer. A new
		// generation requires an explicitly retired record and same scope.
		// A refused new offer can still observe the existing ceremony's
		// expiry or advance its trusted clock floor.
		if exists && (old.Phase == pairPending || old.Phase == pairCompared) {
			floor := old.ClockUpper
			if err := c.observePairClock(&old, issued); err != nil {
				return err
			}
			return c.rejectPairObserved(old, floor)
		}
		if !shapeOK {
			return errDenied
		}
		if exists && (old.Phase != pairRetired || old.Offer.Scope != scope || generation <= old.Offer.Generation || issued < old.ClockUpper) {
			return errDenied
		}
		r := pairRecord{Version: pairRecordVersion, Phase: pairPending, ClockUpper: issued, Offer: pairOffer{Scope: scope, Generation: generation, Issued: issued, Expires: expires}}
		defer pairRecordClear(&r)
		if _, err := rand.Read(r.Offer.Agent[:]); err != nil {
			return errDenied
		}
		if _, err := rand.Read(r.Offer.OfferNonce[:]); err != nil {
			return errDenied
		}
		points := [3]lp65{}
		for i := range r.Keys {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return errDenied
			}
			r.Keys[i] = k.D.FillBytes(make([]byte, 32))
			points[i] = lp65(elliptic.Marshal(k.Curve, k.X, k.Y))
		}
		r.Offer.Signing, r.Offer.ClientAuth, r.Offer.DPoP = points[0], points[1], points[2]
		if exists && (r.Offer.Agent == old.Offer.Agent || r.Offer.OfferNonce == old.Offer.OfferNonce ||
			!pairDistinct(r.Offer.Signing, r.Offer.ClientAuth, r.Offer.DPoP, old.Offer.Signing, old.Offer.ClientAuth, old.Offer.DPoP)) {
			return errDenied
		}
		if err := c.save(r); err != nil {
			return err
		}
		public = r.Offer
		return nil
	})
	return public, err
}
func pairTombstone(r pairRecord, floor uint64) pairRecord {
	return pairRecord{Version: pairRecordVersion, Phase: pairRetired, ClockUpper: floor, Offer: r.Offer}
}
func (c *pairCustody) observePairClock(r *pairRecord, now uint64) error {
	// Called under the same exclusive store lock. No uncertain or expired
	// ceremony can go back to the pending/compared phase on clock rollback.
	if !positiveLPTime(now) || now < r.ClockUpper || now >= r.Offer.Expires {
		floor := r.ClockUpper
		if positiveLPTime(now) && now > floor {
			floor = now
		}
		_ = c.save(pairTombstone(*r, floor)) // unknown save latches/quarantines; no output
		return errDenied
	}
	r.ClockUpper = now
	return nil
}
func (c *pairCustody) rejectPairObserved(r pairRecord, oldFloor uint64) error {
	// Persist even a valid-time rejected observation, without blessing its
	// unknown signature or scope. Later clock rollback cannot resurrect it.
	if r.ClockUpper > oldFloor {
		_ = c.save(r)
	}
	return errDenied
}
func (c *pairCustody) compare(raw []byte, oob pairOOBComparison, now uint64) ([]byte, error) {
	shapeOK := len(raw) <= maxFrame
	if shapeOK {
		raw = bytes.Clone(raw)
	}
	var signed []byte
	err := c.withRecord(func(r pairRecord, exists bool) error {
		if !exists || (r.Phase != pairPending && r.Phase != pairCompared) {
			return errDenied
		}
		floor := r.ClockUpper
		if err := c.observePairClock(&r, now); err != nil {
			return err
		}
		if r.Phase != pairPending || !shapeOK || !oob.IndependentlyCompared {
			return c.rejectPairObserved(r, floor)
		}
		b, ok := parsePairFrame(raw, r.Offer)
		if !ok || b != oob.Binding {
			return c.rejectPairObserved(r, floor)
		}
		k, _, ok := pairKey(r.Keys[0])
		if !ok {
			return c.rejectPairObserved(r, floor)
		}
		sig, err := pairSign(k, raw)
		if err != nil {
			return c.rejectPairObserved(r, floor)
		}
		r.Phase = pairCompared
		r.Frame = raw
		r.AgentSignature = sig
		if err := c.save(r); err != nil {
			return err
		}
		signed = bytes.Clone(sig)
		return nil
	})
	return signed, err
}
func (c *pairCustody) commit(raw, nativeSig []byte, observation pairCommitObservation, now uint64) error {
	shapeOK := len(raw) <= maxFrame && len(nativeSig) == 64
	if shapeOK {
		raw = bytes.Clone(raw)
		nativeSig = bytes.Clone(nativeSig)
	}
	return c.withRecord(func(r pairRecord, exists bool) error {
		if !exists || (r.Phase != pairPending && r.Phase != pairCompared) {
			return errDenied
		}
		floor := r.ClockUpper
		if err := c.observePairClock(&r, now); err != nil {
			return err
		}
		if r.Phase != pairCompared || !shapeOK || !observation.NativeOwnerPresence || !observation.CurrentEligible || !observation.PositiveCommit ||
			!nonzeroLP(observation.Receipt[:]) || !bytes.Equal(raw, r.Frame) {
			return c.rejectPairObserved(r, floor)
		}
		b, ok := parsePairFrame(raw, r.Offer)
		if !ok || b != observation.Binding || !pairVerify(b.Native.Signing, raw, nativeSig) {
			return c.rejectPairObserved(r, floor)
		}
		r.Phase = pairEnrolled
		r.NativeSignature = nativeSig
		r.Receipt = observation.Receipt
		return c.save(r)
	})
}
func pairActiveBinding(r pairRecord, exists bool, current pairCurrentObservation) (pairBinding, bool) {
	if !exists || r.Phase != pairEnrolled || !current.Active || !current.CurrentEligible ||
		!nonzeroLP(current.CommitReceipt[:]) || r.Receipt != current.CommitReceipt {
		return pairBinding{}, false
	}
	b, ok := parsePairFrame(r.Frame, r.Offer)
	return b, ok && b == current.Binding
}
func (c *pairCustody) active(current pairCurrentObservation) (pairBinding, error) {
	var binding pairBinding
	err := c.withRecord(func(r pairRecord, exists bool) error {
		b, ok := pairActiveBinding(r, exists, current)
		if !ok {
			return errDenied
		}
		binding = b
		return nil
	})
	return binding, err
}
func (c *pairCustody) retire(offer pairOffer) error {
	// Local retirement is denial-only. It never grants new authority and
	// does not claim remote revocation, rollback resistance or key erasure.
	return c.withRecord(func(r pairRecord, exists bool) error {
		if !exists || r.Phase == pairRetired || r.Offer != offer {
			return errDenied
		}
		return c.save(pairTombstone(r, r.ClockUpper))
	})
}

// recipientUse is a local candidate class, not an accepted wire or command.
// OTP and all other deferred operations have no construction path here.
type recipientUse uint8

const recipientOrdinaryEnv recipientUse = 1

type recipientPhase uint8

const (
	recipientPending recipientPhase = iota + 1
	recipientBound
	recipientSubmitting
	recipientAcknowledged
	recipientRetired
)

// These are process-local state observations, not wire or server receipts.
// A separately qualified transport adapter must establish the exact original
// submission and acknowledgement; a positive observation is not approval.
type submissionOutcome uint8

const (
	submissionConfirmed submissionOutcome = iota + 1
	submissionDenied
	submissionUnknown
)

// Only the authenticated original create may report submissionConfirmed.
// A duplicate status is reconciliation only. This matches the dormant
// server ingressStatus projection without allocating a transport encoding.
type submissionReceipt struct {
	outcome   submissionOutcome
	request   lp32
	deadline  uint64
	duplicate bool
}

type submissionPins struct {
	localRequest, header, intent, request lp32
}

// pendingRecipient owns exactly one ephemeral key reference until a local
// handoff or discard. No caller receives a private key. This is not a durable
// request journal or proof of OS isolation, native authority or erasure.
type pendingRecipient struct {
	*recipientState
}

// All handle value copies share this one lock and absorbing state. The
// handle itself contains no independent authority or private key.
type recipientState struct {
	mu                                             sync.Mutex
	owner                                          *pairCustody
	current                                        pairCurrentObservation
	localRequest, header, intent, context, request lp32
	agentSession                                   lp16
	issued, deadline                               uint64
	public                                         lp65
	key                                            hpke.PrivateKey
	phase                                          recipientPhase
}

func (c *pairCustody) prepareRecipient(current pairCurrentObservation, use recipientUse, localRequest lp32) (*pendingRecipient, lp65, error) {
	if use != recipientOrdinaryEnv || !nonzeroLP(localRequest[:]) {
		return nil, lp65{}, errDenied
	}
	var pending *pendingRecipient
	err := c.withRecord(func(r pairRecord, exists bool) error {
		b, ok := pairActiveBinding(r, exists, current)
		if !ok {
			return errDenied
		}
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return errDenied
		}
		public := lp65(k.PublicKey().Bytes())
		if !pairDistinct(b.Offer.Signing, b.Offer.ClientAuth, b.Offer.DPoP, b.Native.Signing, b.Native.Agreement, public) {
			return errDenied
		}
		raw := k.Bytes()
		defer clear(raw)
		key, err := hpke.DHKEM(ecdh.P256()).NewPrivateKey(raw)
		if err != nil {
			return errDenied
		}
		pending = &pendingRecipient{recipientState: &recipientState{owner: c, current: current, localRequest: localRequest, public: public, key: key, phase: recipientPending}}
		return nil
	})
	if err != nil || pending == nil {
		return nil, lp65{}, errDenied
	}
	return pending, pending.public, nil
}

func (p *recipientState) retireLocked() {
	p.phase = recipientRetired
	p.key = nil
	p.owner = nil
	p.current = pairCurrentObservation{}
	p.localRequest = lp32{}
	p.request = lp32{}
	p.header = lp32{}
	p.intent = lp32{}
	p.context = lp32{}
	p.agentSession = lp16{}
	p.issued, p.deadline = 0, 0
	p.public = lp65{}
}

// bindRequest pins the exact ordinary intent and header together before submission.
// This is local custody, not a remote request, destination or native authorization.
func (p *pendingRecipient) bindRequest(localRequest lp32, header, intent []byte, current pairCurrentObservation) error {
	if p == nil || p.recipientState == nil {
		return errDenied
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.phase != recipientPending || p.owner == nil || localRequest != p.localRequest || current != p.current || len(header) == 0 || len(header) > maxFrame || len(intent) == 0 || len(intent) > maxIntent {
		p.retireLocked()
		return errDenied
	}
	if _, err := p.owner.active(current); err != nil {
		p.retireLocked()
		return errDenied
	}
	header = bytes.Clone(header)
	intent = bytes.Clone(intent)
	fields, ok := parseFields(header, "request", 32, 16, 16, 32, 65, 8, 8, 4)
	if !ok || !nonzeroLP(fields[0]) || !nonzeroLP(fields[1]) || !nonzeroLP(fields[2]) || !nonzeroLP(fields[3]) ||
		!bytes.Equal(fields[4], p.public[:]) || !positiveLPTime(binary.BigEndian.Uint64(fields[5])) ||
		!positiveLPTime(binary.BigEndian.Uint64(fields[6])) || binary.BigEndian.Uint64(fields[5]) >= binary.BigEndian.Uint64(fields[6]) ||
		binary.BigEndian.Uint32(fields[7]) == 0 {
		p.retireLocked()
		return errDenied
	}
	headerDigest := sha256.Sum256(header)
	i, ok := parseFields(intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
	if !ok || !bytes.Equal(i[0], headerDigest[:]) || !bytes.Equal(i[1], []byte("ordinary-env")) ||
		!nonzeroLP(i[2]) || !nonzeroLP(i[3]) || !nonzeroLP(i[4]) || !positiveLPTime(binary.BigEndian.Uint64(i[5])) ||
		!validText(i[6], 1024) || !nonzeroLP(i[7]) || !validText(i[8], 1024) || !validArgv(i[9]) || !validEnv(i[10]) {
		p.retireLocked()
		return errDenied
	}
	p.header = headerDigest
	p.intent = sha256.Sum256(intent)
	p.context = lp32(fields[0])
	p.agentSession = lp16(fields[2])
	p.issued, p.deadline = binary.BigEndian.Uint64(fields[5]), binary.BigEndian.Uint64(fields[6])
	p.phase = recipientBound
	return nil
}

// Only these opaque bytes cross the relay boundary. Local submission pins,
// the recipient private key and the reviewed intent never accompany them.
type sealedRequest struct {
	unsigned, signature, ciphertext []byte
}

func requestContext(b pairBinding) lp32 {
	o, n := b.Offer, b.Native
	return sha256.Sum256(frame("context", []byte{0, 16}, []byte{0, 1}, []byte{0, 2},
		[]byte(o.Scope.Service), []byte(o.Scope.Environment), o.Scope.Owner[:], o.Scope.Organization[:],
		o.Agent[:], hashBytes(o.Signing[:]), n.Device[:], hashBytes(n.Signing[:]), hashBytes(n.Agreement[:]),
		b.Digest[:], binary.BigEndian.AppendUint64(nil, o.Generation)))
}

// sealSubmission reserves one attempt and signs only the bound ordinary request.
// The independently supplied current time must still be in the request window.
func (p *pendingRecipient) sealSubmission(id lp32, current pairCurrentObservation, header, intent []byte, now uint64) (sealedRequest, submissionPins, error) {
	var out sealedRequest
	pins, err := p.reserveSubmission(id, current, func(r pairRecord) (lp32, error) {
		if len(header) > maxFrame || len(intent) > maxIntent {
			return lp32{}, errDenied
		}
		header, intent := bytes.Clone(header), bytes.Clone(intent)
		defer clear(intent)
		if sha256.Sum256(header) != p.header || sha256.Sum256(intent) != p.intent || requestContext(current.Binding) != p.context {
			return lp32{}, errDenied
		}
		rh, ok := parseFields(header, "request", 32, 16, 16, 32, 65, 8, 8, 4)
		if !ok || now < binary.BigEndian.Uint64(rh[5]) || now >= binary.BigEndian.Uint64(rh[6]) {
			return lp32{}, errDenied
		}
		native, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(current.Binding.Native.Agreement[:])
		if err != nil {
			return lp32{}, errDenied
		}
		enc, sender, err := hpke.NewSender(native, hpke.HKDFSHA256(), hpke.AES256GCM(), frame("info-request", p.context[:]))
		if err != nil {
			return lp32{}, errDenied
		}
		ct, err := sender.Seal(header, intent)
		if err != nil {
			return lp32{}, errDenied
		}
		raw := frame("sign-request", header, enc, binary.BigEndian.AppendUint32(nil, uint32(len(ct))), hashBytes(ct))
		key, point, ok := pairKey(r.Keys[0])
		if !ok || point != current.Binding.Offer.Signing {
			return lp32{}, errDenied
		}
		sig, err := pairSign(key, raw)
		if err != nil {
			return lp32{}, errDenied
		}
		out = sealedRequest{raw, sig, ct}
		return sha256.Sum256(raw), nil
	})
	if err != nil {
		return sealedRequest{}, submissionPins{}, errDenied
	}
	return out, pins, nil
}

// reserveSubmission reserves the sole local submission attempt before transport
// effects. An adapter must not transmit before this reservation succeeds.
func (p *pendingRecipient) reserveSubmission(localRequest lp32, current pairCurrentObservation, build func(pairRecord) (lp32, error)) (submissionPins, error) {
	if p == nil || p.recipientState == nil {
		return submissionPins{}, errDenied
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.phase != recipientBound || p.owner == nil || p.key == nil || localRequest != p.localRequest || current != p.current {
		p.retireLocked()
		return submissionPins{}, errDenied
	}
	err := p.owner.withRecord(func(r pairRecord, exists bool) error {
		if _, ok := pairActiveBinding(r, exists, current); !ok || build == nil {
			return errDenied
		}
		var err error
		p.request, err = build(r)
		return err
	})
	if err != nil || !nonzeroLP(p.request[:]) {
		p.retireLocked()
		return submissionPins{}, errDenied
	}
	p.phase = recipientSubmitting
	return submissionPins{p.localRequest, p.header, p.intent, p.request}, nil
}

// submitOrdinary reserves before calling the transport exactly once. Only
// sealed bytes reach send. Re-observe local authority and time after it
// returns, outside the custody lock. Admission grants no result authority.
func (p *pendingRecipient) submitOrdinary(id lp32, current pairCurrentObservation, header, intent []byte, now uint64,
	send func(sealedRequest) submissionReceipt, observe func() (pairCurrentObservation, uint64)) error {
	if send == nil || observe == nil {
		p.discard()
		return errDenied
	}
	sealed, pins, err := p.sealSubmission(id, current, header, intent, now)
	if err != nil {
		return errDenied
	}
	receipt := send(sealed)
	after, at := observe()
	if at < now {
		p.discard()
		return errDenied
	}
	return p.finishSubmission(pins, receipt, after, at)
}

// finishSubmission records only an independently confirmed original attempt.
// Denial, lost acknowledgement, mismatched pins, duplicate acknowledgement
// or absent current custody retires the holder without a retransmission path.
func (p *pendingRecipient) finishSubmission(pins submissionPins, receipt submissionReceipt, current pairCurrentObservation, at uint64) error {
	if p == nil || p.recipientState == nil {
		return errDenied
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.phase != recipientSubmitting || p.owner == nil || p.key == nil || receipt.outcome != submissionConfirmed ||
		receipt.duplicate || receipt.request != p.request || receipt.deadline != p.deadline || at < p.issued || at >= p.deadline ||
		pins != (submissionPins{p.localRequest, p.header, p.intent, p.request}) || current != p.current {
		p.retireLocked()
		return errDenied
	}
	if _, err := p.owner.active(current); err != nil {
		p.retireLocked()
		return errDenied
	}
	p.phase = recipientAcknowledged
	return nil
}

// handoff consumes local custody before validation and never returns a raw key.
// The receiver's existing signed review and winning consume/current-clock
// checks still independently apply. Uncertain observations deny before handoff.
func (p *pendingRecipient) handoff(localRequest lp32, current pairCurrentObservation, review resultReview) (*receiver, error) {
	if p == nil || p.recipientState == nil {
		return nil, errDenied
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	request := p.request
	owner, key, bound, phase, expectedCurrent, header, intent, public, context, session := p.owner, p.key, p.localRequest, p.phase, p.current, p.header, p.intent, p.public, p.context, p.agentSession
	p.retireLocked()
	if phase != recipientAcknowledged || owner == nil || key == nil || localRequest != bound || current != expectedCurrent ||
		review.permit.request != request || review.requestHeaderDigest != header || review.permit.recipient != public || review.permit.context != context || review.agentSession != session ||
		review.agentSigner != current.Binding.Offer.Signing || review.permit.nativeSigner != current.Binding.Native.Signing ||
		review.permit.nativeDevice != current.Binding.Native.Device || review.permit.pairGeneration != current.Binding.Offer.Generation ||
		len(review.intent) > maxIntent || len(review.decisionHeader) > maxFrame || len(review.consumeFrame) > maxFrame || len(review.consumeSignature) != 64 {
		return nil, errDenied
	}
	// Keep local pair retirement and the handoff construction serialized by
	// the existing pair-record lock. External revocation/current proof must
	// still be re-established by the receiver before any accepted result/open.
	review.intent = bytes.Clone(review.intent)
	if !nonzeroLP(intent[:]) || sha256.Sum256(review.intent) != intent {
		return nil, errDenied
	}
	review.decisionHeader = bytes.Clone(review.decisionHeader)
	review.consumeFrame = bytes.Clone(review.consumeFrame)
	review.consumeSignature = bytes.Clone(review.consumeSignature)
	var next *receiver
	err := owner.withRecord(func(r pairRecord, exists bool) error {
		if _, ok := pairActiveBinding(r, exists, current); !ok {
			return errDenied
		}
		var e error
		next, e = newPairedReceiver(review, key, func(open func() error) error {
			return owner.withRecord(func(latest pairRecord, exists bool) error {
				if _, ok := pairActiveBinding(latest, exists, current); !ok {
					return errDenied
				}
				return open()
			})
		})
		return e
	})
	if err != nil || next == nil {
		return nil, errDenied
	}
	return next, nil
}

func (p *pendingRecipient) discard() {
	if p == nil || p.recipientState == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retireLocked()
}
