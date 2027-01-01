package teamrequest

import "bytes"

func rosterDomain(name string) []byte { return []byte("c6s.manager-roster." + name + ".v1\x00") }
func rosterPrefix(name string) []byte { return append(rosterDomain(name), 1, 1, 1) }

// The shared primitive reader defers point checks until canonical re-encoding.
// Roster parsing has its own prefix and total-signer work budget; RFC0016 parsing
// and every existing packet domain remain unchanged.
type rosterReader struct {
	*reader
	signers int
}

func newRosterReader(b []byte, max int, name string) *rosterReader {
	r := &rosterReader{reader: newReader(b, max)}
	r.prefix(rosterPrefix(name))
	return r
}
func putRosterScope(w *writer, x RosterScope) {
	w.origin(x.Origin)
	w.id(x.TeamOrganizationID)
	w.id(x.TeamVaultID)
}
func readRosterScope(r *reader) RosterScope { return RosterScope{r.origin(), r.id(), r.id()} }
func putRosterDevice(w *writer, x RosterAdmittedDevice) {
	putDevice(w, x.Device)
	w.enum(x.AntecedentKind, 2)
	w.digest(x.AntecedentDigest)
}
func readRosterDevice(r *reader) RosterAdmittedDevice {
	return RosterAdmittedDevice{readDevice(r), r.u8(), r.digest()}
}
func putRosterSigner(w *writer, x RosterSigner) {
	putRosterDevice(w, x.RosterAdmittedDevice)
	w.id(x.RosterPermissionID)
	w.uint(x.RosterPermissionGeneration)
}
func readRosterSigner(r *reader) RosterSigner {
	return RosterSigner{readRosterDevice(r), r.id(), r.uint()}
}
func putRosterReceiver(w *writer, x RosterReceiver) {
	if bytes.Equal(x.Account.Identity.RecipientEncryptionPublicKey, x.Device.SigningPublicKey) {
		w.failed = true
		return
	}
	putAccount(w, x.Account)
	putAccess(w, x.Access)
	putRosterDevice(w, x.Device)
}
func readRosterReceiver(r *reader) RosterReceiver {
	return RosterReceiver{readAccount(r), readAccess(r), readRosterDevice(r)}
}
func putRosterActor(w *writer, x RosterActor) {
	if x.Access.Role != RoleManage || bytes.Equal(x.Account.Identity.RecipientEncryptionPublicKey, x.Device.SigningPublicKey) {
		w.failed = true
		return
	}
	putAccount(w, x.Account)
	putAccess(w, x.Access)
	putRosterSigner(w, x.Device)
}
func readRosterActor(r *reader) RosterActor {
	return RosterActor{readAccount(r), readAccess(r), readRosterSigner(r)}
}
func putRosterReference(w *writer, x RosterHeadReference) {
	w.uint(x.Sequence)
	w.uint(x.RosterGeneration)
	w.digest(x.HeadDigest)
}
func readRosterReference(r *reader) RosterHeadReference {
	return RosterHeadReference{r.uint(), r.uint(), r.digest()}
}

// Counts are checked before ANY point work, including for caller-supplied values.
func rosterCounts(managers []RosterManager) bool {
	if len(managers) < 1 || len(managers) > MaxRosterManagers {
		return false
	}
	total := 0
	for _, m := range managers {
		if len(m.Signers) > MaxRosterSignersPerManager {
			return false
		}
		total += len(m.Signers)
		if total > MaxRosterSigners {
			return false
		}
	}
	return total > 0
}
func rosterMember(managers []RosterManager, actor RosterActor) bool {
	for _, m := range managers {
		if m.Account.Identity.UserID != actor.Account.Identity.UserID {
			continue
		}
		if !sameAccount(m.Account, actor.Account) || !sameAccess(m.Access, actor.Access) {
			return false
		}
		for _, s := range m.Signers {
			if s.DeviceID == actor.Device.DeviceID {
				return sameRosterSigner(s, actor.Device)
			}
		}
		return false
	}
	return false
}
func sameRosterSigner(a, b RosterSigner) bool {
	wa, wb := newWriter(MaxRosterCompanionBytes), newWriter(MaxRosterCompanionBytes)
	putRosterSigner(wa, a)
	putRosterSigner(wb, b)
	return !wa.failed && !wb.failed && bytes.Equal(wa.data, wb.data)
}
func sameRosterActor(a, b RosterActor) bool {
	wa, wb := newWriter(MaxRosterCompanionBytes), newWriter(MaxRosterCompanionBytes)
	putRosterActor(wa, a)
	putRosterActor(wb, b)
	return !wa.failed && !wb.failed && bytes.Equal(wa.data, wb.data)
}
func sameRosterReceiver(a, b RosterReceiver) bool {
	wa, wb := newWriter(MaxRosterCompanionBytes), newWriter(MaxRosterCompanionBytes)
	putRosterReceiver(wa, a)
	putRosterReceiver(wb, b)
	return !wa.failed && !wb.failed && bytes.Equal(wa.data, wb.data)
}
func sameRosterReference(a, b RosterHeadReference) bool {
	return a.Sequence == b.Sequence && a.RosterGeneration == b.RosterGeneration && bytes.Equal(a.HeadDigest, b.HeadDigest)
}
func validRosterHead(x RosterHead) bool {
	if !rosterCounts(x.Managers) || !positive(x.Sequence) || !positive(x.RosterGeneration) || len(x.PredecessorDigest) != 32 {
		return false
	}
	if (x.Sequence == 1 && nonzero(x.PredecessorDigest)) || (x.Sequence > 1 && !nonzero(x.PredecessorDigest)) {
		return false
	}
	if x.TeamOrganizationID == x.Author.Account.Identity.PersonalOrganizationID {
		return false
	}
	// Each ID namespace has its own uniqueness set; identities are not normalized.
	var seen [7]map[string]bool
	for i := range seen {
		seen[i] = make(map[string]bool)
	}
	add := func(i int, key string) bool {
		if seen[i][key] {
			return false
		}
		seen[i][key] = true
		return true
	}
	var lastManager []byte
	for _, m := range x.Managers {
		key := idOrder(m.Account.Identity.UserID)
		if len(key) == 0 || (lastManager != nil && bytes.Compare(lastManager, key) >= 0) || m.Access.Role != RoleManage || m.Account.Identity.PersonalOrganizationID == x.TeamOrganizationID {
			return false
		}
		lastManager = key
		if !add(0, string(m.Account.Identity.RecipientEncryptionPublicKey)) || !add(1, m.Account.Identity.RecipientKeyID) || !add(2, m.Access.MembershipID) || !add(3, m.Access.AccessID) || bytes.Equal(x.Author.Device.SigningPublicKey, m.Account.Identity.RecipientEncryptionPublicKey) {
			return false
		}
		var lastSigner []byte
		for _, s := range m.Signers {
			key := idOrder(s.DeviceID)
			if len(key) == 0 || (lastSigner != nil && bytes.Compare(lastSigner, key) >= 0) {
				return false
			}
			lastSigner = key
			if !add(4, string(s.SigningPublicKey)) || !add(5, s.AdmissionID) || !add(6, s.RosterPermissionID) || bytes.Equal(s.SigningPublicKey, x.Author.Account.Identity.RecipientEncryptionPublicKey) {
				return false
			}
		}
	}
	for signing := range seen[4] {
		if seen[0][signing] {
			return false
		}
	}
	return x.Sequence != 1 || rosterMember(x.Managers, x.Author)
}
func EncodeRosterHead(x RosterHead) ([]byte, error) {
	if !validRosterHead(x) {
		return nil, ErrInvalid
	}
	w := newWriter(MaxRosterHeadBytes)
	w.raw(rosterPrefix("head"))
	putRosterScope(w, x.RosterScope)
	w.uint(x.Sequence)
	w.hex32(x.PredecessorDigest)
	w.uint(x.RosterGeneration)
	w.id(x.OperationID)
	w.digest(x.PreAuthorityDigest)
	w.digest(x.IntroductionEvidenceDigest)
	putRosterActor(w, x.Author)
	if w.count(len(x.Managers), MaxRosterManagers, 1) {
		for _, m := range x.Managers {
			putAccount(w, m.Account)
			putAccess(w, m.Access)
			if w.count(len(m.Signers), MaxRosterSignersPerManager, 0) {
				for _, s := range m.Signers {
					putRosterSigner(w, s)
				}
			}
		}
	}
	return w.result()
}
func ParseRosterHead(b []byte) (RosterHead, error) {
	r := newRosterReader(b, MaxRosterHeadBytes, "head")
	var x RosterHead
	x.RosterScope = readRosterScope(r.reader)
	x.Sequence = r.uint()
	x.PredecessorDigest = r.hex32()
	x.RosterGeneration = r.uint()
	x.OperationID = r.id()
	x.PreAuthorityDigest = r.digest()
	x.IntroductionEvidenceDigest = r.digest()
	x.Author = readRosterActor(r.reader)
	for n := r.count(MaxRosterManagers, 1); n > 0 && !r.failed; n-- {
		m := RosterManager{Account: readAccount(r.reader), Access: readAccess(r.reader)}
		count := r.count(MaxRosterSignersPerManager, 0)
		r.signers += count
		if r.signers > MaxRosterSigners {
			r.failed = true
			break
		}
		for ; count > 0 && !r.failed; count-- {
			m.Signers = append(m.Signers, readRosterSigner(r.reader))
		}
		x.Managers = append(x.Managers, m)
	}
	if r.failed || r.offset != len(b) {
		return RosterHead{}, ErrInvalid
	}
	canonical, e := EncodeRosterHead(x)
	if e != nil || !bytes.Equal(canonical, b) {
		return RosterHead{}, ErrInvalid
	}
	return x, nil
}
func EncodeRosterCompanion(x RosterCompanion) ([]byte, error) {
	if x.TeamOrganizationID == x.Receiver.Account.Identity.PersonalOrganizationID || x.TeamOrganizationID == x.Grantor.Account.Identity.PersonalOrganizationID || bytes.Equal(x.Receiver.Device.SigningPublicKey, x.Grantor.Account.Identity.RecipientEncryptionPublicKey) || bytes.Equal(x.Grantor.Device.SigningPublicKey, x.Receiver.Account.Identity.RecipientEncryptionPublicKey) {
		return nil, ErrInvalid
	}
	w := newWriter(MaxRosterCompanionBytes)
	w.raw(rosterPrefix("companion"))
	putRosterScope(w, x.RosterScope)
	w.enum(x.Kind, 2)
	w.id(x.OperationID)
	w.id(x.ChallengeID)
	w.digest(x.Challenge)
	w.digest(x.OperationEvidenceDigest)
	w.digest(x.ChannelBindingDigest)
	putRosterReceiver(w, x.Receiver)
	putRosterActor(w, x.Grantor)
	putRosterReference(w, x.Head)
	w.enum(x.Consent, 1)
	return w.result()
}
func ParseRosterCompanion(b []byte) (RosterCompanion, error) {
	r := newRosterReader(b, MaxRosterCompanionBytes, "companion")
	var x RosterCompanion
	x.RosterScope = readRosterScope(r.reader)
	x.Kind = r.u8()
	x.OperationID = r.id()
	x.ChallengeID = r.id()
	x.Challenge = r.digest()
	x.OperationEvidenceDigest = r.digest()
	x.ChannelBindingDigest = r.digest()
	x.Receiver = readRosterReceiver(r.reader)
	x.Grantor = readRosterActor(r.reader)
	x.Head = readRosterReference(r.reader)
	x.Consent = r.u8()
	if r.failed || r.offset != len(b) {
		return RosterCompanion{}, ErrInvalid
	}
	canonical, e := EncodeRosterCompanion(x)
	if e != nil || !bytes.Equal(canonical, b) {
		return RosterCompanion{}, ErrInvalid
	}
	return x, nil
}
func EncodeRosterReceipt(x RosterReceipt) ([]byte, error) {
	w := newWriter(MaxRosterReceiptBytes)
	w.raw(rosterPrefix("receipt"))
	putRosterScope(w, x.RosterScope)
	w.enum(x.Kind, 2)
	w.id(x.OperationID)
	w.digest(x.RecordCommitment)
	putRosterReference(w, x.Head)
	w.id(x.ReceiptID)
	w.digest(x.OperationEvidenceDigest)
	w.digest(x.CommittedAuthorityDigest)
	return w.result()
}
func ParseRosterReceipt(b []byte) (RosterReceipt, error) {
	r := newRosterReader(b, MaxRosterReceiptBytes, "receipt")
	var x RosterReceipt
	x.RosterScope = readRosterScope(r.reader)
	x.Kind = r.u8()
	x.OperationID = r.id()
	x.RecordCommitment = r.digest()
	x.Head = readRosterReference(r.reader)
	x.ReceiptID = r.id()
	x.OperationEvidenceDigest = r.digest()
	x.CommittedAuthorityDigest = r.digest()
	if r.failed || r.offset != len(b) {
		return RosterReceipt{}, ErrInvalid
	}
	canonical, e := EncodeRosterReceipt(x)
	if e != nil || !bytes.Equal(canonical, b) {
		return RosterReceipt{}, ErrInvalid
	}
	return x, nil
}
