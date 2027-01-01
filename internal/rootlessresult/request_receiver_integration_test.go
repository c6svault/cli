package rootlessresult

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// TEST ONLY: exact reference metadata; never a resolved vault item/value.
type syntheticRequestReference struct {
	scope                      pairScope
	vault, item, field         lp16
	revision                   uint64
	executable, directory, env string
	executableDigest           lp32
	argv                       []byte
}

type syntheticAgentTransport struct {
	submissions, rootReads, vaultReads int
}

func (s *syntheticAgentTransport) forbiddenRoot()  { s.rootReads++ }
func (s *syntheticAgentTransport) forbiddenVault() { s.vaultReads++ }

// Derive the receipt from the transmitted bytes, independently of the
// sender's private reservation pins.
func (s *syntheticAgentTransport) submit(sealed sealedRequest, signer lp65) submissionReceipt {
	s.submissions++
	raw, signature, ciphertext := sealed.unsigned, sealed.signature, sealed.ciphertext
	f, ok := parseFields(raw, "sign-request", -1, 65, 4, 32)
	if !ok || !pairVerify(signer, raw, signature) || binary.BigEndian.Uint32(f[2]) != uint32(len(ciphertext)) || !bytes.Equal(f[3], hashBytes(ciphertext)) {
		return submissionReceipt{outcome: submissionDenied}
	}
	h, ok := parseFields(f[0], "request", 32, 16, 16, 32, 65, 8, 8, 4)
	if !ok {
		return submissionReceipt{outcome: submissionDenied}
	}
	return submissionReceipt{outcome: submissionConfirmed, request: sha256.Sum256(raw), deadline: binary.BigEndian.Uint64(h[6])}
}

func syntheticReferenceIntent(ref syntheticRequestReference, current pairCurrentObservation, header []byte) ([]byte, error) {
	if ref.scope != current.Binding.Offer.Scope || !current.CurrentEligible || !current.Active ||
		!nonzeroLP(ref.vault[:]) || !nonzeroLP(ref.item[:]) || !nonzeroLP(ref.field[:]) || !positiveLPTime(ref.revision) ||
		!nonzeroLP(ref.executableDigest[:]) || !validText([]byte(ref.executable), 1024) ||
		!validText([]byte(ref.directory), 1024) || !validEnv([]byte(ref.env)) || !validArgv(ref.argv) {
		return nil, errDenied
	}
	return frame("intent", hashBytes(header), []byte("ordinary-env"), ref.vault[:], ref.item[:], ref.field[:], u64(ref.revision),
		[]byte(ref.executable), ref.executableDigest[:], []byte(ref.directory), ref.argv, []byte(ref.env)), nil
}

func syntheticRequestRoundTrip(t *testing.T, scenario string, ports *syntheticAgentTransport) (*receiver, resultEnvelope, lpEnvelope, lpObservation, error) {
	t.Helper()
	f := loadFixture(t)
	c, store, offer, b, _, native := testPairFixture(t)
	// The native agreement scalar is the explicitly PUBLIC existing vector.
	// In a real implementation this must be independently authenticated native
	// hardware custody; this fixture uses neither owner root nor enrollment data.
	nativeAgreement, err := hpke.DHKEM(ecdh.P256()).NewPrivateKey(f.b(t, "nativeAgreementScalar"))
	if err != nil {
		t.Fatal("public agreement fixture")
	}
	b.Native.Agreement = lp65(nativeAgreement.PublicKey().Bytes())
	pairRaw := pairFrame(offer, b.Native)
	b.Digest = sha256.Sum256(pairRaw)
	current := testPairComplete(t, c, b, pairRaw, native)
	_, _, _, obs := f.review(t)
	r, _, _, _ := f.review(t)
	fields, ok := parseFields(r.intent, "intent", 32, 12, 16, 16, 16, 8, -1, 32, -1, -1, -1)
	if !ok {
		t.Fatal("public reference shape")
	}
	ref := syntheticRequestReference{scope: offer.Scope, vault: lp16(fields[2]), item: lp16(fields[3]), field: lp16(fields[4]), revision: binary.BigEndian.Uint64(fields[5]), executable: string(fields[6]), executableDigest: lp32(fields[7]), directory: string(fields[8]), argv: bytes.Clone(fields[9]), env: string(fields[10])}
	if scenario == "foreign-org-before-submit" {
		ref.scope.Organization = lp16{99}
	}
	if ref.scope != current.Binding.Offer.Scope {
		return nil, resultEnvelope{}, lpEnvelope{}, lpObservation{}, errDenied
	}
	original := sha256.Sum256(store.raw)
	id := lp32{41}
	pending, pub, err := c.prepareRecipient(current, recipientOrdinaryEnv, id)
	if err != nil {
		t.Fatal("prepare ephemeral recipient")
	}
	defer pending.discard()
	// Maintain the existing public proposal transcript field ordering. The
	// signed context pins exact service/environment, owner/org and current pair.
	contextFields, ok := parseFields(f.b(t, "context"), "context", 2, 2, 2, -1, -1, 16, 16, 16, 32, 16, 32, 32, 32, 8)
	if !ok {
		t.Fatal("context shape")
	}
	contextFields[3] = []byte(offer.Scope.Service)
	contextFields[4] = []byte(offer.Scope.Environment)
	contextFields[5] = offer.Scope.Owner[:]
	contextFields[6] = offer.Scope.Organization[:]
	contextFields[7] = offer.Agent[:]
	contextFields[8] = hashBytes(offer.Signing[:])
	contextFields[9] = b.Native.Device[:]
	contextFields[10] = hashBytes(b.Native.Signing[:])
	contextFields[11] = hashBytes(b.Native.Agreement[:])
	contextFields[12] = b.Digest[:]
	contextFields[13] = u64(offer.Generation)
	ctxRaw := frame("context", contextFields...)
	ctxPin := sha256.Sum256(ctxRaw)
	rh, ok := parseFields(f.b(t, "requestHeader"), "request", 32, 16, 16, 32, 65, 8, 8, 4)
	if !ok {
		t.Fatal("request shape")
	}
	rh[0] = ctxPin[:]
	rh[4] = pub[:]
	header := frame("request", rh...)
	intent, err := syntheticReferenceIntent(ref, current, header)
	if err != nil {
		t.Fatal("exact reference")
	}
	r.intent = intent
	r.requestHeaderDigest = sha256.Sum256(header)
	if pending.bindRequest(id, header, intent, current) != nil {
		t.Fatal("bind exact original request")
	}
	// Request is encrypted for the separately pinned native agreement point;
	// the agent submits only its signed opaque candidate frame and ciphertext.
	info := frame("info-request", ctxPin[:])
	now := binary.BigEndian.Uint64(rh[5])
	if scenario == "expired-submit" {
		now = binary.BigEndian.Uint64(rh[6])
	}
	if scenario == "changed-intent" {
		intent = append(bytes.Clone(intent), 1)
	}
	var sent sealedRequest
	send := func(sealed sealedRequest) submissionReceipt {
		sent = sealed
		receipt := ports.submit(sealed, offer.Signing)
		switch scenario {
		case "other-receipt":
			receipt.request[0] ^= 1
		case "changed-deadline":
			receipt.deadline++
		case "duplicate-status":
			receipt.duplicate = true
		case "lost-response":
			receipt.outcome = submissionUnknown
		}
		return receipt
	}
	observe := func() (pairCurrentObservation, uint64) {
		if scenario == "late-response" {
			return current, binary.BigEndian.Uint64(rh[6])
		}
		if scenario == "clock-rollback" {
			return current, now - 1
		}
		return current, now
	}
	if err := pending.submitOrdinary(id, current, header, intent, now, send, observe); err != nil {
		if pending.key != nil || pending.phase != recipientRetired {
			t.Fatal("failed submission retained custody")
		}
		return nil, resultEnvelope{}, lpEnvelope{}, lpObservation{}, err
	}
	signedRequest, ct := sent.unsigned, sent.ciphertext
	sf, ok := parseFields(signedRequest, "sign-request", -1, 65, 4, 32)
	if !ok || !bytes.Equal(sf[0], header) {
		t.Fatal("unexpected request frame")
	}
	enc := sf[1]
	record, ok := pairDecode(store.raw)
	if !ok {
		t.Fatal("synthetic pair record")
	}
	defer pairRecordClear(&record)
	agent, err := ecdsa.ParseRawPrivateKey(native.Curve, record.Keys[0])
	if err != nil {
		t.Fatal("synthetic agent signer")
	}
	nr, err := hpke.NewRecipient(enc, nativeAgreement, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal("native request recipient")
	}
	nativeIntent, err := nr.Open(header, ct)
	if err != nil || !bytes.Equal(nativeIntent, intent) {
		t.Fatal("exact decrypted reference")
	}
	defer clear(nativeIntent)
	// Proof-of-possession and native user presence/current winner are still
	// external synthetic observations. Bind the existing proof frame shape to
	// this exact request/recipient, but do not claim a real challenge exchange.
	requestPin := sha256.Sum256(signedRequest)
	if scenario == "different-request" {
		requestPin[0] ^= 1
	}
	pf, ok := parseFields(f.b(t, "proofFrame"), "sign-proof", 32, 32, 32, 16, 65, 32, 8)
	if !ok {
		t.Fatal("proof shape")
	}
	pf[0] = ctxPin[:]
	pf[1] = requestPin[:]
	pf[4] = pub[:]
	proof := sha256.Sum256(frame("sign-proof", pf...))
	r.proof = proof
	r.agentSigner = offer.Signing
	r.agentSession = lp16(rh[2])
	r.permit.context = ctxPin
	r.permit.request = requestPin
	r.permit.recipient = pub
	r.permit.nativeSigner = b.Native.Signing
	r.permit.nativeDevice = b.Native.Device
	r.permit.pairGeneration = offer.Generation
	d, ok := parseFields(r.decisionHeader, "decision-approve", 32, 32, 32, 65, 32, 8, 8, 16, 16, 8, 8, 8)
	if !ok {
		t.Fatal("decision shape")
	}
	d[0] = ctxPin[:]
	d[1] = requestPin[:]
	d[2] = proof[:]
	d[3] = pub[:]
	r.decisionHeader = frame("decision-approve", d...)
	resultIntent := bytes.Clone(intent)
	if scenario == "wrong-revision-result" || scenario == "wrong-destination-result" {
		changed := ref
		if scenario == "wrong-revision-result" {
			changed.revision++
		} else {
			changed.env = "OTHER_FIXTURE_VALUE"
		}
		resultIntent, err = syntheticReferenceIntent(changed, current, header)
		if err != nil {
			t.Fatal("wrong reference fixture")
		}
	}
	recipient, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(pub[:])
	if err != nil {
		t.Fatal("fresh recipient point")
	}
	resultInfo := frame("info-result", ctxPin[:], requestPin[:])
	resultEnc, rs, err := hpke.NewSender(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), resultInfo)
	if err != nil {
		t.Fatal("native result sender")
	}
	value := []byte("synthetic-only")
	plain := frame("result-payload", hashBytes(r.decisionHeader), hashBytes(resultIntent), resultIntent, value)
	resultCt, err := rs.Seal(r.decisionHeader, plain)
	clear(plain)
	clear(value)
	clear(resultIntent)
	if err != nil {
		t.Fatal("native result seal")
	}
	ds := frame("sign-approved-result", r.decisionHeader, resultEnc, binary.BigEndian.AppendUint32(nil, uint32(len(resultCt))), hashBytes(resultCt))
	dsSig, err := pairSign(native, ds)
	if err != nil {
		t.Fatal("native result signing")
	}
	r.permit.decision = sha256.Sum256(ds)
	cn, ok := parseFields(r.consumeFrame, "sign-consume", 32, 32, 32, 16, 65, 32, 8)
	if !ok {
		t.Fatal("consume shape")
	}
	cn[0] = ctxPin[:]
	cn[1] = requestPin[:]
	cn[2] = r.permit.decision[:]
	cn[3] = rh[2]
	cn[4] = pub[:]
	r.consumeFrame = frame("sign-consume", cn...)
	r.consumeSignature, err = pairSign(agent, r.consumeFrame)
	if err != nil {
		t.Fatal("agent consume signature")
	}
	r.permit.consume = sha256.Sum256(r.consumeFrame)
	permit := makeLPFrame(r.permit, f.n(t, "permitIssuedAt"), f.n(t, "permitExpiresAt"))
	permitSig, err := pairSign(native, permit)
	if err != nil {
		t.Fatal("native permit signature")
	}
	obs.current = r.permit
	if scenario == "foreign-org-handoff" {
		current.Binding.Offer.Scope.Organization = lp16{99}
	}
	rv, err := pending.handoff(id, current, r)
	if err != nil {
		return nil, resultEnvelope{}, lpEnvelope{}, lpObservation{}, err
	}
	if rv.opens != 0 || sha256.Sum256(store.raw) != original {
		t.Fatal("handoff opened or persisted recipient")
	}
	if replay, e := pending.handoff(id, current, r); replay != nil || e == nil {
		t.Fatal("recipient handoff replay")
	}
	if scenario == "retired" && c.retire(offer) != nil {
		t.Fatal("synthetic pair retirement")
	}
	if scenario == "unreadable" {
		store.failRead = true
	}
	return rv, resultEnvelope{ds, dsSig, resultCt}, lpEnvelope{permit, permitSig}, obs, nil
}

func TestSyntheticOrgScopedRequestToOneReceiverNoOwnerRoot(t *testing.T) {
	for _, tc := range []string{"exact", "other-receipt", "changed-deadline", "duplicate-status", "lost-response", "late-response", "clock-rollback", "changed-intent", "expired-submit", "different-request", "retired", "unreadable", "foreign-org-before-submit", "foreign-org-handoff", "unknown-winner", "unknown-authority", "expired", "foreign-org-current", "wrong-revision-result", "wrong-destination-result"} {
		t.Run(tc, func(t *testing.T) {
			ports := &syntheticAgentTransport{}
			defer func() {
				if ports.rootReads != 0 || ports.vaultReads != 0 {
					t.Fatal("forbidden dependency accessed")
				}
			}()
			rv, result, permit, obs, err := syntheticRequestRoundTrip(t, tc, ports)
			switch tc {
			case "other-receipt", "changed-deadline", "duplicate-status", "lost-response", "late-response", "clock-rollback", "foreign-org-before-submit", "foreign-org-handoff", "different-request", "changed-intent", "expired-submit":
				want := 1
				if tc == "foreign-org-before-submit" || tc == "changed-intent" || tc == "expired-submit" {
					want = 0
				}
				if rv != nil || err == nil || ports.submissions != want {
					t.Fatal("invalid submission or handoff admitted")
				}
				return
			}
			if err != nil || rv == nil || ports.submissions != 1 {
				t.Fatal("exact request transport")
			}
			outcome := consumeConfirmedWinner
			switch tc {
			case "unknown-winner":
				outcome = consumeUnknown
			case "unknown-authority":
				obs.authorityKnown = false
			case "expired":
				obs.utcUpper = rv.review.permit.decisionExpiry
				obs.elapsedUpper = obs.utcUpper
			case "foreign-org-current":
				obs.current.context = lp32{99}
			}
			err = rv.accept(outcome, result, permit, obs)
			if tc == "unknown-winner" || tc == "unknown-authority" || tc == "expired" || tc == "foreign-org-current" {
				if err == nil || rv.opens != 0 || rv.key != nil {
					t.Fatal("unqualified receive")
				}
			} else {
				if err != nil {
					t.Fatal("signed synthetic admission")
				}
				got, e := rv.openOnce(obs)
				defer clear(got)
				if tc == "retired" || tc == "unreadable" {
					if e != errDenied || got != nil || rv.opens != 0 || rv.key != nil || rv.state != terminal {
						t.Fatal("lost local pairing did not stop open")
					}
				} else if tc == "exact" {
					if e != nil || !bytes.Equal(got, []byte("synthetic-only")) || rv.opens != 1 {
						t.Fatal("one exact E2E result")
					}
				} else if e == nil || got != nil {
					t.Fatal("wrong inner reference escaped")
				}
			}
			if got, e := rv.openOnce(obs); got != nil || e == nil || rv.key != nil {
				t.Fatal("terminal replay")
			}
		})
	}
}
