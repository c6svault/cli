package teamrequest

import "bytes"

// Commitment and transcript helpers reject noncanonical bytes first. Signatures
// never contribute to packet identity; valid high-S and low-S forms are accepted.
func RosterHeadCommitment(b []byte) ([]byte, error) {
	if _, e := ParseRosterHead(b); e != nil {
		return nil, ErrInvalid
	}
	return digest(append(rosterDomain("head-commitment"), b...)), nil
}
func RosterCompanionCommitment(b []byte) ([]byte, error) {
	if _, e := ParseRosterCompanion(b); e != nil {
		return nil, ErrInvalid
	}
	return digest(append(rosterDomain("companion-commitment"), b...)), nil
}
func RosterReceiptCommitment(b []byte) ([]byte, error) {
	if _, e := ParseRosterReceipt(b); e != nil {
		return nil, ErrInvalid
	}
	return digest(append(rosterDomain("receipt-commitment"), b...)), nil
}
func RosterHeadTranscript(b []byte) ([]byte, error) {
	if _, e := ParseRosterHead(b); e != nil {
		return nil, ErrInvalid
	}
	return append(rosterDomain("head-signature"), b...), nil
}
func RosterGrantorTranscript(b []byte) ([]byte, error) {
	if _, e := ParseRosterCompanion(b); e != nil {
		return nil, ErrInvalid
	}
	return append(rosterDomain("companion-grantor-signature"), b...), nil
}
func RosterReceiverTranscript(b []byte) ([]byte, error) {
	if _, e := ParseRosterCompanion(b); e != nil {
		return nil, ErrInvalid
	}
	return append(rosterDomain("companion-receiver-signature"), b...), nil
}
func RosterReferenceFor(b []byte) (RosterHeadReference, error) {
	h, e := ParseRosterHead(b)
	if e != nil {
		return RosterHeadReference{}, ErrInvalid
	}
	return rosterReference(h, b), nil
}
func rosterReference(h RosterHead, b []byte) RosterHeadReference {
	return RosterHeadReference{h.Sequence, h.RosterGeneration, digest(append(rosterDomain("head-commitment"), b...))}
}
func rosterPacketBound(b []byte, max int) bool { return len(b) > 0 && len(b) <= max }

// VerifyRosterHead compares ALL fields to an independently sourced complete
// expected head before checking its historical author's raw64 P256 signature.
// Success does not authenticate the expected source or establish freshness.
func VerifyRosterHead(b, signature []byte, expected RosterHead) (RosterHead, error) {
	if !rosterPacketBound(b, MaxRosterHeadBytes) || len(signature) != 64 || !rosterCounts(expected.Managers) {
		return RosterHead{}, ErrInvalid
	}
	h, e := ParseRosterHead(b)
	if e != nil {
		return RosterHead{}, ErrInvalid
	}
	canonical, e := EncodeRosterHead(expected)
	if e != nil || !bytes.Equal(b, canonical) || !signatureOK(append(rosterDomain("head-signature"), b...), signature, expected.Author.Device.SigningPublicKey) {
		return RosterHead{}, ErrInvalid
	}
	return h, nil
}
func rosterExpectedReceipt(b []byte, expected RosterReceipt) (RosterReceipt, error) {
	r, e := ParseRosterReceipt(b)
	if e != nil {
		return RosterReceipt{}, ErrInvalid
	}
	canonical, e := EncodeRosterReceipt(expected)
	if e != nil || !bytes.Equal(b, canonical) {
		return RosterReceipt{}, ErrInvalid
	}
	return r, nil
}
func rosterAdmissionBounds(b RosterAdmissionBundle) bool {
	return rosterPacketBound(b.Head, MaxRosterHeadBytes) && rosterPacketBound(b.Companion, MaxRosterCompanionBytes) && rosterPacketBound(b.Receipt, MaxRosterReceiptBytes) && len(b.HeadSignature) == 64 && len(b.GrantorSignature) == 64 && len(b.ReceiverSignature) == 64
}

// VerifyRosterAdmission checks an explicit join/upgrade and original receipt.
// Its expected evidence must already be independently authenticated. The caller
// owns protected channel/challenge timing and one-use consumption, native key
// custody, tombstones and current authority. No protected state is changed here.
func VerifyRosterAdmission(b RosterAdmissionBundle, expected ExpectedRosterAdmission) (RosterAdmissionEvidence, error) {
	var zero RosterAdmissionEvidence
	if !rosterAdmissionBounds(b) || !rosterCounts(expected.Head.Managers) {
		return zero, ErrInvalid
	}
	c, e := ParseRosterCompanion(b.Companion)
	if e != nil {
		return zero, ErrInvalid
	}
	canonical, e := EncodeRosterCompanion(expected.Companion)
	if e != nil || !bytes.Equal(b.Companion, canonical) || !sameRosterReceiver(c.Receiver, expected.CurrentReceiver) || !sameRosterActor(c.Grantor, expected.CurrentGrantor) {
		return zero, ErrInvalid
	}
	h, e := VerifyRosterHead(b.Head, b.HeadSignature, expected.Head)
	if e != nil {
		return zero, ErrInvalid
	}
	if c.RosterScope != h.RosterScope || !sameRosterReference(c.Head, rosterReference(h, b.Head)) || !rosterMember(h.Managers, expected.CurrentGrantor) {
		return zero, ErrInvalid
	}
	// The historical author can be absent from a later head. It still participates
	// in cross-role separation, without regaining current grantor authority.
	if bytes.Equal(c.Receiver.Device.SigningPublicKey, h.Author.Account.Identity.RecipientEncryptionPublicKey) || bytes.Equal(h.Author.Device.SigningPublicKey, c.Receiver.Account.Identity.RecipientEncryptionPublicKey) {
		return zero, ErrInvalid
	}
	for _, m := range h.Managers {
		if bytes.Equal(c.Receiver.Device.SigningPublicKey, m.Account.Identity.RecipientEncryptionPublicKey) {
			return zero, ErrInvalid
		}
		for _, s := range m.Signers {
			if bytes.Equal(s.SigningPublicKey, c.Receiver.Account.Identity.RecipientEncryptionPublicKey) {
				return zero, ErrInvalid
			}
		}
		if m.Account.Identity.UserID == c.Receiver.Account.Identity.UserID && (!sameAccount(m.Account, c.Receiver.Account) || !sameAccess(m.Access, c.Receiver.Access)) {
			return zero, ErrInvalid
		}
	}
	if !signatureOK(append(rosterDomain("companion-grantor-signature"), b.Companion...), b.GrantorSignature, expected.CurrentGrantor.Device.SigningPublicKey) || !signatureOK(append(rosterDomain("companion-receiver-signature"), b.Companion...), b.ReceiverSignature, expected.CurrentReceiver.Device.SigningPublicKey) {
		return zero, ErrInvalid
	}
	r, e := rosterExpectedReceipt(b.Receipt, expected.Receipt)
	if e != nil {
		return zero, ErrInvalid
	}
	commitment := digest(append(rosterDomain("companion-commitment"), b.Companion...))
	if r.RosterScope != c.RosterScope || r.Kind != RosterAdmissionReceipt || r.OperationID != c.OperationID || !bytes.Equal(r.RecordCommitment, commitment) || !sameRosterReference(r.Head, c.Head) || !bytes.Equal(r.OperationEvidenceDigest, c.OperationEvidenceDigest) {
		return zero, ErrInvalid
	}
	return RosterAdmissionEvidence{h, c, r}, nil
}
func rosterTransitionBounds(b RosterTransitionBundle) bool {
	return rosterPacketBound(b.Head, MaxRosterHeadBytes) && len(b.Signature) == 64 && rosterPacketBound(b.Receipt, MaxRosterReceiptBytes)
}

// VerifyRosterTransition requires an already admitted/protected accepted head
// and independently qualified evidence at the original successor commit. It
// does not load SQL, authenticate introduced keys, enforce scoped retirement,
// mutate protected state or certify that the server withheld no newer head.
func VerifyRosterTransition(b RosterTransitionBundle, acceptedHead []byte, expected ExpectedRosterTransition) (RosterTransitionEvidence, error) {
	var zero RosterTransitionEvidence
	if !rosterPacketBound(acceptedHead, MaxRosterHeadBytes) || !rosterTransitionBounds(b) || !rosterCounts(expected.Head.Managers) {
		return zero, ErrInvalid
	}
	prev, e := ParseRosterHead(acceptedHead)
	if e != nil {
		return zero, ErrInvalid
	}
	h, e := ParseRosterHead(b.Head)
	if e != nil {
		return zero, ErrInvalid
	}
	canonical, e := EncodeRosterHead(expected.Head)
	if e != nil || !bytes.Equal(canonical, b.Head) || !sameRosterActor(h.Author, expected.AuthorAtCommit) || !rosterMember(prev.Managers, expected.AuthorAtCommit) {
		return zero, ErrInvalid
	}
	predecessor := digest(append(rosterDomain("head-commitment"), acceptedHead...))
	if h.RosterScope != prev.RosterScope || h.Sequence != prev.Sequence+1 || h.RosterGeneration <= prev.RosterGeneration || !bytes.Equal(h.PredecessorDigest, predecessor) || h.OperationID == prev.OperationID {
		return zero, ErrInvalid
	}
	if !signatureOK(append(rosterDomain("head-signature"), b.Head...), b.Signature, expected.Head.Author.Device.SigningPublicKey) {
		return zero, ErrInvalid
	}
	r, e := rosterExpectedReceipt(b.Receipt, expected.Receipt)
	if e != nil {
		return zero, ErrInvalid
	}
	ref := rosterReference(h, b.Head)
	if r.RosterScope != h.RosterScope || r.Kind != RosterTransitionReceipt || r.OperationID != h.OperationID || !bytes.Equal(r.RecordCommitment, ref.HeadDigest) || !sameRosterReference(r.Head, ref) || !bytes.Equal(r.OperationEvidenceDigest, h.PreAuthorityDigest) {
		return zero, ErrInvalid
	}
	return RosterTransitionEvidence{h, r}, nil
}

// VerifyRosterChain preflights all packet lengths, signatures, expected roster
// counts and aggregate bytes before any parsing/curve work. Processing is bounded
// and iterative, returns no partial evidence on failure, and does not persist.
// Every operation needs historical independently qualified authority and receipt;
// final-current authority/freshness and durable antirollback remain external.
func VerifyRosterChain(acceptedHead []byte, bundles []RosterTransitionBundle, expected []ExpectedRosterTransition) ([]RosterTransitionEvidence, error) {
	if !rosterPacketBound(acceptedHead, MaxRosterHeadBytes) || len(bundles) < 1 || len(bundles) > MaxRosterSuccessors || len(bundles) != len(expected) {
		return nil, ErrInvalid
	}
	total := len(acceptedHead)
	for i, b := range bundles {
		if !rosterTransitionBounds(b) || !rosterCounts(expected[i].Head.Managers) {
			return nil, ErrInvalid
		}
		total += len(b.Head) + len(b.Signature) + len(b.Receipt)
		if total > MaxRosterChainBytes {
			return nil, ErrInvalid
		}
	}
	results := make([]RosterTransitionEvidence, 0, len(bundles))
	current := acceptedHead
	for i, b := range bundles {
		result, e := VerifyRosterTransition(b, current, expected[i])
		if e != nil {
			return nil, ErrInvalid
		}
		results = append(results, result)
		current = b.Head
	}
	return results, nil
}
