package teamrequest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// RFC JSON conversion exists only in tests; the production wire is binary.
func cliRosterPublicJSON(v reflect.Value) any {
	switch v.Kind() {
	case reflect.Struct:
		m := map[string]any{}
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			x := cliRosterPublicJSON(v.Field(i))
			if f.Anonymous {
				for k, y := range x.(map[string]any) {
					m[k] = y
				}
			} else {
				name := strings.Split(f.Tag.Get("json"), ",")[0]
				if name == "" {
					panic("missing fixture JSON field name")
				}
				m[name] = x
			}
		}
		return m
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return hex.EncodeToString(v.Bytes())
		}
		a := make([]any, v.Len())
		for i := range a {
			a[i] = cliRosterPublicJSON(v.Index(i))
		}
		return a
	case reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10)
	case reflect.Uint8:
		return v.Uint()
	case reflect.String:
		return v.String()
	default:
		panic("unsupported synthetic fixture type")
	}
}
func TestRosterCLIGeneratedInterop(t *testing.T) {
	f := rosterFixture(t)
	h := clone(t, f.Heads[0].Head)
	a := clone(t, h.Managers[0])
	a.Account.Identity.UserID = "Z"
	b := clone(t, f.Heads[1].Head.Managers[0])
	b.Account.Identity.UserID = "β"
	c := clone(t, f.Heads[2].Head.Managers[0])
	c.Account.Identity.UserID = "界"
	detailOnly := clone(t, f.Heads[3].Head.Managers[1])
	detailOnly.Account.Identity.UserID = "AA"
	h.Origin = "https://cli-roster.example.invalid:443/"
	h.OperationID = "\ufeffCLI-시작"
	h.RosterGeneration = 7
	h.Author = RosterActor{a.Account, a.Access, a.Signers[0]}
	h.Managers = []RosterManager{a, detailOnly}
	hbytes, e := EncodeRosterHead(h)
	if e != nil {
		t.Fatal(e)
	}
	hs := syntheticSign(digest(append(rosterDomain("head-signature"), hbytes...)), 41, 311)
	companion := clone(t, f.Ceremonies[0].Companion)
	companion.RosterScope = h.RosterScope
	companion.OperationID = "CLI-명시적-승격"
	companion.ChallengeID = "\ufeffCLI-확인"
	companion.Kind = RosterExplicitUpgrade
	companion.Grantor = h.Author
	companion.Head = rosterReference(h, hbytes)
	cb, e := EncodeRosterCompanion(companion)
	if e != nil {
		t.Fatal(e)
	}
	r := clone(t, f.Ceremonies[0].Receipt)
	r.RosterScope = h.RosterScope
	r.OperationID = companion.OperationID
	r.Head = companion.Head
	r.RecordCommitment = digest(append(rosterDomain("companion-commitment"), cb...))
	r.OperationEvidenceDigest = bytes.Clone(companion.OperationEvidenceDigest)
	rb, e := EncodeRosterReceipt(r)
	if e != nil {
		t.Fatal(e)
	}
	bundle := RosterAdmissionBundle{hbytes, hs, cb, syntheticSign(digest(append(rosterDomain("companion-grantor-signature"), cb...)), 41, 312), syntheticSign(digest(append(rosterDomain("companion-receiver-signature"), cb...)), 50, 313), rb}
	if _, e = VerifyRosterAdmission(bundle, ExpectedRosterAdmission{h, companion, companion.Receiver, companion.Grantor, r}); e != nil {
		t.Fatal(e)
	}
	initial := clone(t, h)
	previous := hbytes
	author := h.Author
	var bundles []RosterTransitionBundle
	var expectations []ExpectedRosterTransition
	frames := []any{}
	for i := 0; i < MaxRosterSuccessors; i++ {
		h = clone(t, h)
		h.Author = author
		h.Sequence++
		h.RosterGeneration += 3
		h.PredecessorDigest = digest(append(rosterDomain("head-commitment"), previous...))
		h.OperationID = fmt.Sprintf("CLI-단계-%02d", i+1)
		next := c
		if i == 0 {
			next = b
		}
		h.Managers = []RosterManager{next, detailOnly}
		sort.Slice(h.Managers, func(i, j int) bool {
			return bytes.Compare(idOrder(h.Managers[i].Account.Identity.UserID), idOrder(h.Managers[j].Account.Identity.UserID)) < 0
		})
		hb, e := EncodeRosterHead(h)
		if e != nil {
			t.Fatal(e)
		}
		scalar := int64(43)
		if i == 0 {
			scalar = 41
		}
		if i == 1 {
			scalar = 42
		}
		signature := syntheticSign(digest(append(rosterDomain("head-signature"), hb...)), scalar, int64(320+i))
		receipt := clone(t, r)
		receipt.Kind = RosterTransitionReceipt
		receipt.OperationID = h.OperationID
		receipt.ReceiptID = fmt.Sprintf("CLI-receipt-%02d", i+1)
		receipt.RecordCommitment = digest(append(rosterDomain("head-commitment"), hb...))
		receipt.Head = rosterReference(h, hb)
		receipt.OperationEvidenceDigest = bytes.Clone(h.PreAuthorityDigest)
		receiptBytes, e := EncodeRosterReceipt(receipt)
		if e != nil {
			t.Fatal(e)
		}
		bundles = append(bundles, RosterTransitionBundle{hb, signature, receiptBytes})
		expectations = append(expectations, ExpectedRosterTransition{h, h.Author, receipt})
		frames = append(frames, map[string]any{"head": cliRosterPublicJSON(reflect.ValueOf(h)), "bytes": hex.EncodeToString(hb), "signature": hex.EncodeToString(signature), "receipt": cliRosterPublicJSON(reflect.ValueOf(receipt)), "receiptBytes": hex.EncodeToString(receiptBytes)})
		previous = hb
		author = RosterActor{next.Account, next.Access, next.Signers[0]}
	}
	if got, e := VerifyRosterChain(hbytes, bundles, expectations); e != nil || len(got) != 32 {
		t.Fatal("CLI-created handoff and chain", e)
	}
	if path := os.Getenv("C6S_CLI_ROSTER_INTEROP_OUTPUT"); path != "" {
		data := map[string]any{"warning": "PUBLIC SYNTHETIC NON-PRODUCTION CLI-generated RFC0017 inputs; no authority qualification", "head": cliRosterPublicJSON(reflect.ValueOf(initial)), "headBytes": hex.EncodeToString(bundle.Head), "headSignature": hex.EncodeToString(bundle.HeadSignature), "companion": cliRosterPublicJSON(reflect.ValueOf(companion)), "companionBytes": hex.EncodeToString(bundle.Companion), "grantorSignature": hex.EncodeToString(bundle.GrantorSignature), "receiverSignature": hex.EncodeToString(bundle.ReceiverSignature), "receipt": cliRosterPublicJSON(reflect.ValueOf(r)), "receiptBytes": hex.EncodeToString(bundle.Receipt), "transitions": frames}
		raw, e := json.MarshalIndent(data, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, append(raw, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestRosterExternalGeneratedInterop(t *testing.T) {
	path := os.Getenv("C6S_CLI_ROSTER_EXTERNAL_INPUT")
	if path == "" {
		t.Skip("optional separately generated synthetic interoperability input")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var f struct {
		Head                                                RosterHead
		HeadBytes, HeadSignature                            string
		Companion                                           RosterCompanion
		CompanionBytes, GrantorSignature, ReceiverSignature string
		Receipt                                             RosterReceipt
		ReceiptBytes                                        string
		Transitions                                         []struct {
			Head             RosterHead
			Bytes, Signature string
			Receipt          RosterReceipt
			ReceiptBytes     string
		}
	}
	decodeRosterHexJSON(t, raw, &f)
	bundle := RosterAdmissionBundle{unhex(t, f.HeadBytes), unhex(t, f.HeadSignature), unhex(t, f.CompanionBytes), unhex(t, f.GrantorSignature), unhex(t, f.ReceiverSignature), unhex(t, f.ReceiptBytes)}
	if _, e = VerifyRosterAdmission(bundle, ExpectedRosterAdmission{f.Head, f.Companion, f.Companion.Receiver, f.Companion.Grantor, f.Receipt}); e != nil {
		t.Fatal(e)
	}
	var bundles []RosterTransitionBundle
	var expected []ExpectedRosterTransition
	for _, v := range f.Transitions {
		bundles = append(bundles, RosterTransitionBundle{unhex(t, v.Bytes), unhex(t, v.Signature), unhex(t, v.ReceiptBytes)})
		expected = append(expected, ExpectedRosterTransition{v.Head, v.Head.Author, v.Receipt})
	}
	if got, e := VerifyRosterChain(bundle.Head, bundles, expected); e != nil || len(got) != 32 {
		t.Fatal("external generated chain", e)
	}
}

// This second frozen fixture is generated by a separately authored Python
// encoder and public synthetic ECDSA implementation, not the Node or CLI codec.
func TestRosterIndependentPythonFixture(t *testing.T) {
	raw, e := os.ReadFile("testdata/manager-roster-python-v1-candidate.json")
	if e != nil {
		t.Fatal(e)
	}
	var f struct {
		Heads []struct {
			Record                     RosterHead
			Hex, Signature, Commitment string
		}
		TransitionReceipts []struct {
			Record          RosterReceipt
			Hex, Commitment string
		}
		Companion struct {
			Record                                               RosterCompanion
			Hex, Commitment, GrantorSignature, ReceiverSignature string
		}
		AdmissionReceipt struct {
			Record          RosterReceipt
			Hex, Commitment string
		}
	}
	decodeRosterHexJSON(t, raw, &f)
	for _, v := range f.Heads {
		b, e := EncodeRosterHead(v.Record)
		if e != nil || !bytes.Equal(b, unhex(t, v.Hex)) {
			t.Fatal("independent Python H bytes", e)
		}
		commitment, e := RosterHeadCommitment(b)
		if e != nil || !bytes.Equal(commitment, unhex(t, v.Commitment)) {
			t.Fatal("independent Python H commitment", e)
		}
		if _, e = VerifyRosterHead(b, unhex(t, v.Signature), v.Record); e != nil {
			t.Fatal("independent Python H signature", e)
		}
	}
	var bundles []RosterTransitionBundle
	var expected []ExpectedRosterTransition
	for i, v := range f.TransitionReceipts {
		h := f.Heads[i+1]
		b, e := EncodeRosterReceipt(v.Record)
		if e != nil || !bytes.Equal(b, unhex(t, v.Hex)) {
			t.Fatal("independent Python transition R", e)
		}
		bundles = append(bundles, RosterTransitionBundle{unhex(t, h.Hex), unhex(t, h.Signature), b})
		expected = append(expected, ExpectedRosterTransition{h.Record, h.Record.Author, v.Record})
	}
	if _, e = VerifyRosterChain(unhex(t, f.Heads[0].Hex), bundles, expected); e != nil {
		t.Fatal("independent Python historical chain", e)
	}
	c := f.Companion
	h := f.Heads[1]
	r := f.AdmissionReceipt
	b := RosterAdmissionBundle{unhex(t, h.Hex), unhex(t, h.Signature), unhex(t, c.Hex), unhex(t, c.GrantorSignature), unhex(t, c.ReceiverSignature), unhex(t, r.Hex)}
	if _, e = VerifyRosterAdmission(b, ExpectedRosterAdmission{h.Record, c.Record, c.Record.Receiver, c.Record.Grantor, r.Record}); e != nil {
		t.Fatal("independent Python later-head admission", e)
	}
}
