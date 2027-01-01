package teamrequest

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// These tests are independently derived from RFC0017 and the frozen public Node
// oracle. Public deterministic private scalars/nonces are TEST DATA, not custody.
func rosterTestSignature(transcript []byte, key, nonce int64) []byte {
	h := sha256.Sum256(transcript)
	return syntheticSign(h[:], key, nonce)
}

func rosterTestActor(m RosterManager) RosterActor {
	return RosterActor{Account: m.Account, Access: m.Access, Device: m.Signers[0]}
}

func rosterTestTransition(t testing.TB, h RosterHead, key int64) (RosterTransitionBundle, ExpectedRosterTransition) {
	t.Helper()
	b, err := EncodeRosterHead(h)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := RosterHeadTranscript(b)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := RosterReferenceFor(b)
	if err != nil {
		t.Fatal(err)
	}
	r := RosterReceipt{RosterScope: h.RosterScope, Kind: RosterTransitionReceipt,
		OperationID: h.OperationID, RecordCommitment: ref.HeadDigest, Head: ref,
		ReceiptID: "receipt-" + h.OperationID, OperationEvidenceDigest: bytes.Clone(h.PreAuthorityDigest),
		CommittedAuthorityDigest: bytes.Repeat([]byte{201}, 32)}
	rb, err := EncodeRosterReceipt(r)
	if err != nil {
		t.Fatal(err)
	}
	return RosterTransitionBundle{b, rosterTestSignature(tr, key, 301), rb}, ExpectedRosterTransition{h, h.Author, r}
}

func rosterTestResignCompanion(t testing.TB, b RosterAdmissionBundle, e ExpectedRosterAdmission, grantor, receiver int64) (RosterAdmissionBundle, ExpectedRosterAdmission) {
	t.Helper()
	var err error
	b.Companion, err = EncodeRosterCompanion(e.Companion)
	if err != nil {
		t.Fatal(err)
	}
	gt, err := RosterGrantorTranscript(b.Companion)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := RosterReceiverTranscript(b.Companion)
	if err != nil {
		t.Fatal(err)
	}
	b.GrantorSignature = rosterTestSignature(gt, grantor, 302)
	b.ReceiverSignature = rosterTestSignature(rt, receiver, 303)
	e.CurrentGrantor, e.CurrentReceiver = e.Companion.Grantor, e.Companion.Receiver
	e.Receipt.RecordCommitment, err = RosterCompanionCommitment(b.Companion)
	if err != nil {
		t.Fatal(err)
	}
	b.Receipt, err = EncodeRosterReceipt(e.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	return b, e
}

// Every byte-string is one semantic leaf, not its incidental Go slice elements.
// Restore each leaf after checking so every mismatch is isolated from the others.
func rosterTestEveryLeaf[T any](t *testing.T, original T, verify func(T) error) int {
	t.Helper()
	x := clone(t, original)
	count := 0
	var visit func(reflect.Value, string)
	visit = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				visit(v.Field(i), path+"/"+v.Type().Field(i).Name)
			}
		case reflect.Slice:
			if v.Type().Elem().Kind() != reflect.Uint8 {
				for i := 0; i < v.Len(); i++ {
					visit(v.Index(i), fmt.Sprintf("%s/%d", path, i))
				}
				return
			}
			old := bytes.Clone(v.Bytes())
			bad := bytes.Clone(old)
			if len(bad) == 0 {
				bad = []byte{1}
			} else {
				bad[len(bad)-1] ^= 1
			}
			v.SetBytes(bad)
			if verify(x) == nil {
				t.Errorf("accepted changed expected leaf %s", path)
			}
			v.SetBytes(old)
			count++
		case reflect.String:
			old := v.String()
			v.SetString(old + "x")
			if verify(x) == nil {
				t.Errorf("accepted changed expected leaf %s", path)
			}
			v.SetString(old)
			count++
		case reflect.Uint8, reflect.Uint64:
			old := v.Uint()
			v.SetUint(old + 1)
			if verify(x) == nil {
				t.Errorf("accepted changed expected leaf %s", path)
			}
			v.SetUint(old)
			count++
		default:
			t.Fatalf("untested expected leaf %s (%s)", path, v.Kind())
		}
	}
	visit(reflect.ValueOf(&x).Elem(), "expected")
	if err := verify(x); err != nil {
		t.Fatalf("restored independent evidence rejected: %v", err)
	}
	return count
}

func TestRosterEveryExpectedEvidenceLeafIsBound(t *testing.T) {
	f := rosterFixture(t)
	b, e := rosterAdmission(t, f, 1)
	n := rosterTestEveryLeaf(t, e, func(x ExpectedRosterAdmission) error { _, err := VerifyRosterAdmission(b, x); return err })
	if n < 150 {
		t.Fatalf("incomplete admission expected coverage: %d", n)
	}
	tb, te := rosterTransition(t, f, 0)
	n2 := rosterTestEveryLeaf(t, te, func(x ExpectedRosterTransition) error {
		_, err := VerifyRosterTransition(tb, unhex(t, f.Heads[0].Bytes), x)
		return err
	})
	if n2 < 80 {
		t.Fatalf("incomplete transition expected coverage: %d", n2)
	}
	t.Logf("isolated all %d admission and %d transition expected leaves", n, n2)
}

func TestRosterValidlySignedAuthorityAndContinuityAttacks(t *testing.T) {
	f := rosterFixture(t)
	tests := []struct {
		name   string
		prev   int
		key    int64
		change func(*RosterHead)
	}{
		{"self-appointment", 0, 42, func(h *RosterHead) { h.Author = rosterTestActor(f.Heads[1].Head.Managers[0]) }},
		{"retired-author", 1, 41, func(h *RosterHead) { h.Author = f.Heads[0].Head.Author }},
		{"skipped-sequence", 0, 41, func(h *RosterHead) { h.Sequence += 2 }},
		{"same-sequence-fork", 1, 42, func(h *RosterHead) { h.Sequence = 2 }},
		{"equal-generation", 0, 41, func(h *RosterHead) { h.RosterGeneration = 1 }},
		{"lower-generation", 1, 42, func(h *RosterHead) { h.RosterGeneration = 1 }},
		{"wrong-predecessor", 0, 41, func(h *RosterHead) { h.PredecessorDigest = bytes.Repeat([]byte{199}, 32) }},
		{"other-origin", 0, 41, func(h *RosterHead) { h.Origin = "https://other.invalid" }},
		{"other-team", 0, 41, func(h *RosterHead) { h.TeamOrganizationID = "other-team" }},
		{"other-vault", 0, 41, func(h *RosterHead) { h.TeamVaultID = "other-vault" }},
		{"same-operation", 0, 41, func(h *RosterHead) { h.OperationID = f.Heads[0].Head.OperationID }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := clone(t, f.Heads[tt.prev+1].Head)
			tt.change(&h)
			b, e := rosterTestTransition(t, h, tt.key)
			if _, err := VerifyRosterHead(b.Head, b.Signature, h); err != nil {
				t.Fatalf("attack must have valid historical signature: %v", err)
			}
			if _, err := VerifyRosterTransition(b, unhex(t, f.Heads[tt.prev].Bytes), e); err == nil {
				t.Fatal("accepted independently signed invalid transition")
			}
		})
	}
}

func TestRosterRetiredHistoricalAuthorAndCurrentGrantorStaySeparate(t *testing.T) {
	f := rosterFixture(t)
	for _, name := range []string{"retired-grantor", "historical-encryption-as-receiver-signing", "historical-signing-as-receiver-encryption", "same-user-other-access", "same-user-other-account"} {
		t.Run(name, func(t *testing.T) {
			b, e := rosterAdmission(t, f, 1)
			e = clone(t, e)
			grantor, receiver := int64(42), int64(50)
			switch name {
			case "retired-grantor":
				e.Companion.Grantor = f.Heads[0].Head.Author
				grantor = 41
			case "historical-encryption-as-receiver-signing":
				e.Companion.Receiver.Device.SigningPublicKey = f.Heads[0].Head.Author.Account.Identity.RecipientEncryptionPublicKey
				receiver = 1
			case "historical-signing-as-receiver-encryption":
				e.Companion.Receiver.Account.Identity.RecipientEncryptionPublicKey = f.Heads[0].Head.Author.Device.SigningPublicKey
			case "same-user-other-access":
				e.Companion.Receiver.Account = clone(t, e.Companion.Grantor.Account)
				e.Companion.Receiver.Access = clone(t, e.Companion.Grantor.Access)
				e.Companion.Receiver.Access.AccessID = "new-access"
			case "same-user-other-account":
				e.Companion.Receiver.Account = clone(t, e.Companion.Grantor.Account)
				e.Companion.Receiver.Access = clone(t, e.Companion.Grantor.Access)
				e.Companion.Receiver.Account.SecurityGeneration++
			}
			b, e = rosterTestResignCompanion(t, b, e, grantor, receiver)
			if _, err := VerifyRosterAdmission(b, e); err == nil {
				t.Fatal("accepted validly signed invalid current/historical binding")
			}
		})
	}
	// A requester can also be an exact manager without acquiring roster permission.
	b, e := rosterAdmission(t, f, 1)
	e = clone(t, e)
	e.Companion.Receiver.Account = clone(t, e.Companion.Grantor.Account)
	e.Companion.Receiver.Access = clone(t, e.Companion.Grantor.Access)
	b, e = rosterTestResignCompanion(t, b, e, 42, 50)
	if _, err := VerifyRosterAdmission(b, e); err != nil {
		t.Fatalf("same exact manager receiver should remain allowed: %v", err)
	}
}

func rosterTestPoint(n int64) []byte {
	x, y := elliptic.P256().ScalarBaseMult(scalar(n))
	return elliptic.Marshal(elliptic.P256(), x, y)
}

func rosterTestManager(t testing.TB, template RosterManager, user string, index int, count int) RosterManager {
	t.Helper()
	m := clone(t, template)
	m.Account.Identity.UserID = user
	m.Account.Identity.PersonalOrganizationID = "personal-" + user
	m.Account.Identity.PersonalVaultID = "private-" + user
	m.Account.Identity.RecipientKeyID = "recipient-" + user
	m.Account.Identity.RecipientEncryptionPublicKey = rosterTestPoint(int64(1000 + index))
	m.Access.MembershipID = "membership-" + user
	m.Access.AccessID = "access-" + user
	m.Signers = nil
	for j := 0; j < count; j++ {
		s := clone(t, template.Signers[0])
		name := fmt.Sprintf("device-%03d-%02d", index, j)
		s.DeviceID = name
		s.AdmissionID = "admission-" + name
		s.RosterPermissionID = "permission-" + name
		s.SigningPublicKey = rosterTestPoint(int64(5000 + index*16 + j))
		m.Signers = append(m.Signers, s)
	}
	return m
}

func TestRosterCanonicalOrderDedupAndCompleteCaps(t *testing.T) {
	f := rosterFixture(t)
	base := clone(t, f.Heads[3].Head)
	base.Managers = []RosterManager{rosterTestManager(t, f.Heads[0].Head.Managers[0], "z", 0, 2), rosterTestManager(t, f.Heads[0].Head.Managers[0], "aa", 1, 1)}
	base.Managers[0].Signers[0].DeviceID = "z"
	base.Managers[0].Signers[1].DeviceID = "aa"
	if _, err := EncodeRosterHead(base); err != nil {
		t.Fatalf("length-prefixed manager/signer order: %v", err)
	}
	tests := []struct {
		name   string
		change func(*RosterHead)
	}{
		{"manager-order", func(h *RosterHead) { h.Managers[0], h.Managers[1] = h.Managers[1], h.Managers[0] }},
		{"signer-order", func(h *RosterHead) {
			h.Managers[0].Signers[0], h.Managers[0].Signers[1] = h.Managers[0].Signers[1], h.Managers[0].Signers[0]
		}},
		{"duplicate-user", func(h *RosterHead) { h.Managers[1].Account.Identity.UserID = h.Managers[0].Account.Identity.UserID }},
		{"duplicate-device", func(h *RosterHead) { h.Managers[0].Signers[1].DeviceID = h.Managers[0].Signers[0].DeviceID }},
		{"duplicate-recipient-id", func(h *RosterHead) {
			h.Managers[1].Account.Identity.RecipientKeyID = h.Managers[0].Account.Identity.RecipientKeyID
		}},
		{"duplicate-encryption-point", func(h *RosterHead) {
			h.Managers[1].Account.Identity.RecipientEncryptionPublicKey = h.Managers[0].Account.Identity.RecipientEncryptionPublicKey
		}},
		{"duplicate-membership", func(h *RosterHead) { h.Managers[1].Access.MembershipID = h.Managers[0].Access.MembershipID }},
		{"duplicate-access", func(h *RosterHead) { h.Managers[1].Access.AccessID = h.Managers[0].Access.AccessID }},
		{"duplicate-admission", func(h *RosterHead) { h.Managers[1].Signers[0].AdmissionID = h.Managers[0].Signers[0].AdmissionID }},
		{"duplicate-permission", func(h *RosterHead) {
			h.Managers[1].Signers[0].RosterPermissionID = h.Managers[0].Signers[0].RosterPermissionID
		}},
		{"duplicate-signing-point", func(h *RosterHead) {
			h.Managers[1].Signers[0].SigningPublicKey = h.Managers[0].Signers[0].SigningPublicKey
		}},
		{"cross-manager-key-role", func(h *RosterHead) {
			h.Managers[1].Signers[0].SigningPublicKey = h.Managers[0].Account.Identity.RecipientEncryptionPublicKey
		}},
		{"historical-author-signing-role", func(h *RosterHead) {
			h.Managers[1].Account.Identity.RecipientEncryptionPublicKey = h.Author.Device.SigningPublicKey
		}},
		{"historical-author-encryption-role", func(h *RosterHead) {
			h.Managers[1].Signers[0].SigningPublicKey = h.Author.Account.Identity.RecipientEncryptionPublicKey
		}},
		{"manager-view-role", func(h *RosterHead) { h.Managers[1].Access.Role = RoleView }},
		{"team-is-personal", func(h *RosterHead) { h.Managers[1].Account.Identity.PersonalOrganizationID = h.TeamOrganizationID }},
		{"no-manager", func(h *RosterHead) { h.Managers = nil }},
		{"no-signer", func(h *RosterHead) {
			for i := range h.Managers {
				h.Managers[i].Signers = nil
			}
		}},
		{"bad-antecedent", func(h *RosterHead) { h.Managers[1].Signers[0].AntecedentKind = 3 }},
		{"zero-antecedent", func(h *RosterHead) { h.Managers[1].Signers[0].AntecedentDigest = make([]byte, 32) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := clone(t, base)
			tt.change(&h)
			if _, err := EncodeRosterHead(h); err == nil {
				t.Fatal("accepted invalid complete roster")
			}
		})
	}
	// Device IDs are deliberately unique only within each manager.
	h := clone(t, base)
	h.Managers[1].Signers[0].DeviceID = "z"
	if _, err := EncodeRosterHead(h); err != nil {
		t.Fatalf("same device label across different managers rejected: %v", err)
	}
	// 128 complete managers and exactly 256 signers are inclusive.
	h = clone(t, f.Heads[3].Head)
	h.Managers = nil
	for i := 0; i < 128; i++ {
		h.Managers = append(h.Managers, rosterTestManager(t, base.Managers[0], fmt.Sprintf("manager-%03d", i), i, 2))
	}
	wire, err := EncodeRosterHead(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseRosterHead(wire); err != nil {
		t.Fatal(err)
	}
	over := clone(t, h)
	over.Managers = append(over.Managers, rosterTestManager(t, base.Managers[0], "manager-128", 128, 0))
	if _, err = EncodeRosterHead(over); err == nil {
		t.Fatal("accepted 129 managers")
	}
	over = clone(t, h)
	extra := rosterTestManager(t, base.Managers[0], "extra", 200, 1).Signers[0]
	over.Managers[0].Signers = append(over.Managers[0].Signers, extra)
	if _, err = EncodeRosterHead(over); err == nil {
		t.Fatal("accepted 257 signers")
	}
	h.Managers = []RosterManager{rosterTestManager(t, base.Managers[0], "only", 300, 16)}
	if _, err = EncodeRosterHead(h); err != nil {
		t.Fatal("rejected 16 signers", err)
	}
	h.Managers[0].Signers = append(h.Managers[0].Signers, extra)
	if _, err = EncodeRosterHead(h); err == nil {
		t.Fatal("accepted 17 signers per manager")
	}
}

func TestRosterHistoricalChainAndInclusive32Successors(t *testing.T) {
	f := rosterFixture(t)
	var bs []RosterTransitionBundle
	var es []ExpectedRosterTransition
	for i := range f.Transitions {
		b, e := rosterTransition(t, f, i)
		bs = append(bs, b)
		es = append(es, e)
	}
	anchor := unhex(t, f.Heads[0].Bytes)
	if got, err := VerifyRosterChain(anchor, bs, es); err != nil || len(got) != 3 {
		t.Fatalf("A to B to C historical catch-up: %v", err)
	}
	bad := clone(t, es)
	bad[0].AuthorAtCommit = es[2].AuthorAtCommit
	if got, err := VerifyRosterChain(anchor, bs, bad); err == nil || got != nil {
		t.Fatal("final-current author substituted for historical author, or partial result leaked")
	}
	// Continue the current C head 32 times. There is no recursive reference fetch.
	bs = nil
	es = nil
	anchor = unhex(t, f.Heads[3].Bytes)
	previous := anchor
	for i := 0; i < 32; i++ {
		h := clone(t, f.Heads[3].Head)
		h.Sequence += uint64(i + 1)
		h.RosterGeneration += uint64(i + 1)
		h.OperationID = fmt.Sprintf("bounded-%02d", i)
		var err error
		h.PredecessorDigest, err = RosterHeadCommitment(previous)
		if err != nil {
			t.Fatal(err)
		}
		b, e := rosterTestTransition(t, h, 43)
		bs = append(bs, b)
		es = append(es, e)
		previous = b.Head
	}
	if got, err := VerifyRosterChain(anchor, bs, es); err != nil || len(got) != 32 {
		t.Fatalf("inclusive 32 successors: %v", err)
	}
	for _, tt := range []struct {
		name string
		b    []RosterTransitionBundle
		e    []ExpectedRosterTransition
	}{
		{"empty", nil, nil}, {"33", append(bs, bs[31]), append(es, es[31])}, {"mismatch", bs, es[:31]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := VerifyRosterChain(anchor, tt.b, tt.e); err == nil || got != nil {
				t.Fatal("accepted invalid chain shape")
			}
		})
	}
	bad = clone(t, es)
	bad[31].Receipt.ReceiptID = "not-original"
	if got, err := VerifyRosterChain(anchor, bs, bad); err == nil || got != nil {
		t.Fatal("accepted last-step evidence mismatch or returned partial state")
	}
	large := RosterTransitionBundle{make([]byte, MaxRosterHeadBytes), make([]byte, 64), make([]byte, MaxRosterReceiptBytes)}
	if got, err := VerifyRosterChain(anchor, []RosterTransitionBundle{large, large, large, large}, es[:4]); err == nil || got != nil {
		t.Fatal("aggregate work cap not enforced")
	}
	// Last-element malformed bounds must be preflighted before earlier crypto.
	for _, field := range []string{"head", "signature", "receipt", "expected-count"} {
		t.Run("preflight-"+field, func(t *testing.T) {
			bcopy := clone(t, bs)
			ecopy := clone(t, es)
			switch field {
			case "head":
				bcopy[31].Head = make([]byte, MaxRosterHeadBytes+1)
			case "signature":
				bcopy[31].Signature = make([]byte, 65)
			case "receipt":
				bcopy[31].Receipt = make([]byte, MaxRosterReceiptBytes+1)
			case "expected-count":
				ecopy[31].Head.Managers = nil
			}
			if got, err := VerifyRosterChain(anchor, bcopy, ecopy); err == nil || got != nil {
				t.Fatal("accepted invalid final preflight input")
			}
		})
	}
}

func TestRosterPrimitiveBoundariesAndOriginalSpelling(t *testing.T) {
	f := rosterFixture(t)
	for _, value := range []string{"\ufeffoperation", "é", "e\u0301", strings.Repeat("x", 128)} {
		h := clone(t, f.Heads[1].Head)
		h.OperationID = value
		b, err := EncodeRosterHead(h)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseRosterHead(b)
		if err != nil || got.OperationID != value {
			t.Fatal("original UTF-8 spelling changed")
		}
	}
	for _, value := range []string{"", strings.Repeat("x", 129), "bad\x00id", string([]byte{0xed, 0xa0, 0x80}), string([]byte{0xff})} {
		h := clone(t, f.Heads[1].Head)
		h.OperationID = value
		if _, err := EncodeRosterHead(h); err == nil {
			t.Fatal("accepted invalid ID")
		}
	}
	h := clone(t, f.Heads[1].Head)
	h.Sequence = math.MaxInt64
	h.RosterGeneration = math.MaxInt64
	if _, err := EncodeRosterHead(h); err != nil {
		t.Fatal("rejected max positive U64", err)
	}
	for _, value := range []uint64{0, math.MaxInt64 + 1, math.MaxUint64} {
		h := clone(t, f.Heads[1].Head)
		h.Sequence = value
		if _, err := EncodeRosterHead(h); err == nil {
			t.Fatal("accepted out-of-range sequence")
		}
	}
	// A complete 128-manager roster cannot relax RFC0016's total audience cap.
	a := clone(t, fixture(t).Audience)
	a.Recipients = nil
	for i := 0; i < 129; i++ {
		m := rosterTestManager(t, f.Heads[0].Head.Managers[0], fmt.Sprintf("user-%03d", i), i, 0)
		a.Recipients = append(a.Recipients, Recipient{m.Account, m.Access})
	}
	sort.Slice(a.Recipients, func(i, j int) bool {
		return bytes.Compare(idOrder(a.Recipients[i].Account.Identity.UserID), idOrder(a.Recipients[j].Account.Identity.UserID)) < 0
	})
	if _, err := EncodeAudience(a); err == nil {
		t.Fatal("RFC0016 audience overflow accepted")
	}
}

func TestRosterReceiptMustDescribeExactOriginalOperation(t *testing.T) {
	f := rosterFixture(t)
	changes := []struct {
		name   string
		mutate func(*RosterReceipt)
	}{
		{"origin", func(r *RosterReceipt) { r.Origin = "https://other.invalid" }},
		{"team", func(r *RosterReceipt) { r.TeamOrganizationID = "other-team" }},
		{"vault", func(r *RosterReceipt) { r.TeamVaultID = "other-vault" }},
		{"kind", func(r *RosterReceipt) { r.Kind = 3 - r.Kind }},
		{"operation", func(r *RosterReceipt) { r.OperationID += "-other" }},
		{"record", func(r *RosterReceipt) { r.RecordCommitment[0] ^= 1 }},
		{"sequence", func(r *RosterReceipt) { r.Head.Sequence++ }},
		{"generation", func(r *RosterReceipt) { r.Head.RosterGeneration++ }},
		{"head", func(r *RosterReceipt) { r.Head.HeadDigest[0] ^= 1 }},
		{"operation-evidence", func(r *RosterReceipt) { r.OperationEvidenceDigest[0] ^= 1 }},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			b, e := rosterAdmission(t, f, 1)
			e = clone(t, e)
			tc.mutate(&e.Receipt)
			var err error
			b.Receipt, err = EncodeRosterReceipt(e.Receipt)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = VerifyRosterAdmission(b, e); err == nil {
				t.Fatal("exact expected receipt still mismatches original ceremony")
			}
			tb, te := rosterTransition(t, f, 1)
			te = clone(t, te)
			tc.mutate(&te.Receipt)
			tb.Receipt, err = EncodeRosterReceipt(te.Receipt)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = VerifyRosterTransition(tb, unhex(t, f.Heads[1].Bytes), te); err == nil {
				t.Fatal("exact expected receipt still mismatches original transition")
			}
		})
	}
}

func TestRosterCompanionBytesAndSignaturePurposes(t *testing.T) {
	f := rosterFixture(t)
	for i := range f.Ceremonies {
		b, e := rosterAdmission(t, f, i)
		for _, name := range []string{"companion", "receipt", "grantor-signature", "receiver-signature"} {
			var original []byte
			switch name {
			case "companion":
				original = b.Companion
			case "receipt":
				original = b.Receipt
			case "grantor-signature":
				original = b.GrantorSignature
			case "receiver-signature":
				original = b.ReceiverSignature
			}
			for at := range original {
				bad := b
				changed := bytes.Clone(original)
				changed[at] ^= 1
				switch name {
				case "companion":
					bad.Companion = changed
				case "receipt":
					bad.Receipt = changed
				case "grantor-signature":
					bad.GrantorSignature = changed
				case "receiver-signature":
					bad.ReceiverSignature = changed
				}
				if _, err := VerifyRosterAdmission(bad, e); err != ErrInvalid {
					t.Fatalf("ceremony %d accepted changed %s byte %d", i, name, at)
				}
			}
		}
		for _, name := range []string{"grantor-to-receiver", "receiver-to-grantor", "head-to-grantor", "head-to-receiver", "grantor-to-head", "receiver-to-head"} {
			bad := b
			switch name {
			case "grantor-to-receiver":
				bad.ReceiverSignature = b.GrantorSignature
			case "receiver-to-grantor":
				bad.GrantorSignature = b.ReceiverSignature
			case "head-to-grantor":
				bad.GrantorSignature = b.HeadSignature
			case "head-to-receiver":
				bad.ReceiverSignature = b.HeadSignature
			case "grantor-to-head":
				bad.HeadSignature = b.GrantorSignature
			case "receiver-to-head":
				bad.HeadSignature = b.ReceiverSignature
			}
			if _, err := VerifyRosterAdmission(bad, e); err != ErrInvalid {
				t.Fatal("signature purpose substitution", name)
			}
		}
		alternate := func(s []byte) []byte {
			out := bytes.Clone(s)
			n := elliptic.P256().Params().N
			alt := new(big.Int).Sub(n, new(big.Int).SetBytes(s[32:]))
			alt.FillBytes(out[32:])
			return out
		}
		b.HeadSignature = alternate(b.HeadSignature)
		b.GrantorSignature = alternate(b.GrantorSignature)
		b.ReceiverSignature = alternate(b.ReceiverSignature)
		if _, err := VerifyRosterAdmission(b, e); err != nil {
			t.Fatalf("rejected valid n-s signature forms: %v", err)
		}
	}
	// Raw64 has strict nonzero in-range scalars, never DER or a variable length.
	b, e := rosterAdmission(t, f, 0)
	n := elliptic.P256().Params().N.FillBytes(make([]byte, 32))
	next := new(big.Int).Add(elliptic.P256().Params().N, big.NewInt(1)).FillBytes(make([]byte, 32))
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(b.HeadSignature[:32]), new(big.Int).SetBytes(b.HeadSignature[32:])})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 63), make([]byte, 65), der, make([]byte, 64), append(bytes.Clone(n), b.HeadSignature[32:]...), append(bytes.Clone(b.HeadSignature[:32]), n...), append(bytes.Clone(next), b.HeadSignature[32:]...), append(bytes.Clone(b.HeadSignature[:32]), next...), append(make([]byte, 32), b.HeadSignature[32:]...), append(bytes.Clone(b.HeadSignature[:32]), make([]byte, 32)...)} {
		for field := 0; field < 3; field++ {
			x := b
			switch field {
			case 0:
				x.HeadSignature = bad
			case 1:
				x.GrantorSignature = bad
			case 2:
				x.ReceiverSignature = bad
			}
			if _, err := VerifyRosterAdmission(x, e); err != ErrInvalid {
				t.Fatal("accepted invalid scalar or signature framing")
			}
		}
	}
}

func TestRosterInvalidPacketsReturnNoPartialEvidence(t *testing.T) {
	f := rosterFixture(t)
	b, e := rosterAdmission(t, f, 1)
	for _, field := range []string{"head", "head-signature", "companion", "grantor-signature", "receiver-signature", "receipt"} {
		t.Run(field, func(t *testing.T) {
			x := clone(t, b)
			switch field {
			case "head":
				x.Head = append(x.Head, 0)
			case "head-signature":
				x.HeadSignature[0] ^= 1
			case "companion":
				x.Companion = append(x.Companion, 0)
			case "grantor-signature":
				x.GrantorSignature[0] ^= 1
			case "receiver-signature":
				x.ReceiverSignature[0] ^= 1
			case "receipt":
				x.Receipt = append(x.Receipt, 0)
			}
			got, err := VerifyRosterAdmission(x, e)
			if err != ErrInvalid || !reflect.DeepEqual(got, RosterAdmissionEvidence{}) {
				t.Fatal("non-generic failure or partial admission result")
			}
		})
	}
	tb, te := rosterTransition(t, f, 0)
	for _, field := range []string{"head", "signature", "receipt", "accepted-head"} {
		x := clone(t, tb)
		anchor := unhex(t, f.Heads[0].Bytes)
		switch field {
		case "head":
			x.Head = append(x.Head, 0)
		case "signature":
			x.Signature[0] ^= 1
		case "receipt":
			x.Receipt = append(x.Receipt, 0)
		case "accepted-head":
			anchor = append(anchor, 0)
		}
		got, err := VerifyRosterTransition(x, anchor, te)
		if err != ErrInvalid || !reflect.DeepEqual(got, RosterTransitionEvidence{}) {
			t.Fatal("non-generic failure or partial transition result", field)
		}
	}
}
