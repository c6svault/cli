package teamrequest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

type rosterHeadVector struct {
	Head                                                         RosterHead
	Bytes, Signature, Transcript, AlternateSignature, Commitment string
}
type rosterCeremonyVector struct {
	Name                                                                 string
	HeadIndex                                                            int
	Companion                                                            RosterCompanion
	Bytes, GrantorSignature, ReceiverSignature, ReceiptBytes             string
	Receipt                                                              RosterReceipt
	Commitment, GrantorTranscript, ReceiverTranscript, ReceiptCommitment string
}
type rosterTransitionVector struct {
	Head, Signature, ReceiptBytes, ReceiptCommitment string
	Receipt                                          RosterReceipt
}
type rosterPublicFixture struct {
	Heads            []rosterHeadVector
	Ceremonies       []rosterCeremonyVector
	Transitions      []rosterTransitionVector
	RejectionRecipes []struct {
		Name, Packet, Mutation, Stage string
		Index, Offset, Value          int
	}
}

func rosterFixture(t testing.TB) rosterPublicFixture {
	t.Helper()
	raw, e := os.ReadFile("testdata/manager-roster-v1-candidate.json")
	if e != nil {
		t.Fatal(e)
	}
	if sha256.Sum256(raw) != [32]byte{0x8f, 0xeb, 0x29, 0x8d, 0x60, 0x00, 0x63, 0x7d, 0xb5, 0xb6, 0xf9, 0x2d, 0x26, 0xbd, 0xdf, 0xf5, 0x15, 0x61, 0x92, 0x3a, 0x8d, 0x64, 0x47, 0x77, 0x55, 0x46, 0x52, 0xd4, 0x79, 0x2d, 0x0a, 0x51} {
		t.Fatal("frozen RFC0017 fixture changed")
	}
	var f rosterPublicFixture
	decodeRosterHexJSON(t, raw, &f)
	return f
}

// Test-only conversion from frozen JSON hex fields to typed byte slices.
func decodeRosterHexJSON(t testing.TB, raw []byte, target any) {
	t.Helper()
	hexFields := map[string]bool{}
	for _, k := range []string{"recipientEncryptionPublicKey", "q1Digest", "bundleDigest", "signingPublicKey", "antecedentDigest", "headDigest", "predecessorDigest", "preAuthorityDigest", "introductionEvidenceDigest", "challenge", "operationEvidenceDigest", "channelBindingDigest", "recordCommitment", "committedAuthorityDigest"} {
		hexFields[k] = true
	}
	var convert func(any)
	convert = func(v any) {
		switch q := v.(type) {
		case map[string]any:
			for k, x := range q {
				if s, ok := x.(string); ok && hexFields[k] {
					q[k] = base64.StdEncoding.EncodeToString(unhex(t, s))
				} else {
					convert(x)
				}
			}
		case []any:
			for _, x := range q {
				convert(x)
			}
		}
	}
	var e error
	var v any
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	convert(v)
	raw, e = json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(raw, target); e != nil {
		t.Fatal(e)
	}
}
func rosterAdmission(t testing.TB, f rosterPublicFixture, i int) (RosterAdmissionBundle, ExpectedRosterAdmission) {
	t.Helper()
	v := f.Ceremonies[i]
	h := f.Heads[v.HeadIndex]
	return RosterAdmissionBundle{unhex(t, h.Bytes), unhex(t, h.Signature), unhex(t, v.Bytes), unhex(t, v.GrantorSignature), unhex(t, v.ReceiverSignature), unhex(t, v.ReceiptBytes)}, ExpectedRosterAdmission{h.Head, v.Companion, v.Companion.Receiver, v.Companion.Grantor, v.Receipt}
}
func rosterTransition(t testing.TB, f rosterPublicFixture, i int) (RosterTransitionBundle, ExpectedRosterTransition) {
	t.Helper()
	v := f.Transitions[i]
	h := f.Heads[i+1].Head
	return RosterTransitionBundle{unhex(t, v.Head), unhex(t, v.Signature), unhex(t, v.ReceiptBytes)}, ExpectedRosterTransition{h, h.Author, v.Receipt}
}
func TestRosterFrozenVectors(t *testing.T) {
	f := rosterFixture(t)
	check := func(got []byte, e error, want string) {
		t.Helper()
		if e != nil || !bytes.Equal(got, unhex(t, want)) {
			t.Fatalf("frozen byte mismatch: %v", e)
		}
	}
	for _, v := range f.Heads {
		b, e := EncodeRosterHead(v.Head)
		check(b, e, v.Bytes)
		b, e = RosterHeadCommitment(b)
		check(b, e, v.Commitment)
		b, e = RosterHeadTranscript(unhex(t, v.Bytes))
		check(b, e, v.Transcript)
		for _, s := range []string{v.Signature, v.AlternateSignature} {
			if _, e := VerifyRosterHead(unhex(t, v.Bytes), unhex(t, s), v.Head); e != nil {
				t.Fatal(e)
			}
		}
	}
	for i, v := range f.Ceremonies {
		b, e := EncodeRosterCompanion(v.Companion)
		check(b, e, v.Bytes)
		b, e = RosterCompanionCommitment(b)
		check(b, e, v.Commitment)
		b, e = RosterGrantorTranscript(unhex(t, v.Bytes))
		check(b, e, v.GrantorTranscript)
		b, e = RosterReceiverTranscript(unhex(t, v.Bytes))
		check(b, e, v.ReceiverTranscript)
		b, e = EncodeRosterReceipt(v.Receipt)
		check(b, e, v.ReceiptBytes)
		b, e = RosterReceiptCommitment(b)
		check(b, e, v.ReceiptCommitment)
		bundle, expected := rosterAdmission(t, f, i)
		if _, e = VerifyRosterAdmission(bundle, expected); e != nil {
			t.Fatalf("%s: %v", v.Name, e)
		}
	}
	var bundles []RosterTransitionBundle
	var expected []ExpectedRosterTransition
	for i, v := range f.Transitions {
		b, e := EncodeRosterReceipt(v.Receipt)
		check(b, e, v.ReceiptBytes)
		b, e = RosterReceiptCommitment(b)
		check(b, e, v.ReceiptCommitment)
		bundle, want := rosterTransition(t, f, i)
		if _, e = VerifyRosterTransition(bundle, unhex(t, f.Heads[i].Bytes), want); e != nil {
			t.Fatal(e)
		}
		bundles = append(bundles, bundle)
		expected = append(expected, want)
	}
	if got, e := VerifyRosterChain(unhex(t, f.Heads[0].Bytes), bundles, expected); e != nil || len(got) != 3 {
		t.Fatal("historical A to B to C catch-up", e)
	}
}
func TestRosterFrozenRejectionRecipes(t *testing.T) {
	f := rosterFixture(t)
	if len(f.RejectionRecipes) != 14 {
		t.Fatal("missing frozen negatives")
	}
	for _, v := range f.RejectionRecipes {
		t.Run(v.Name, func(t *testing.T) {
			var b []byte
			switch v.Packet {
			case "head":
				b = unhex(t, f.Heads[v.Index].Bytes)
			case "companion":
				b = unhex(t, f.Ceremonies[v.Index].Bytes)
			case "receipt":
				b = unhex(t, f.Ceremonies[v.Index].ReceiptBytes)
			}
			switch v.Mutation {
			case "truncate":
				b = b[:len(b)-v.Offset]
			case "append-zero":
				b = append(b, 0)
			case "prefix-tag":
				b[bytes.IndexByte(b, 0)+v.Offset] = byte(v.Value)
			case "flip-last":
				b[len(b)-1] ^= 1
			default:
				t.Fatal("unknown recipe")
			}
			var e error
			if v.Stage == "parse" {
				switch v.Packet {
				case "head":
					_, e = ParseRosterHead(b)
				case "companion":
					_, e = ParseRosterCompanion(b)
				case "receipt":
					_, e = ParseRosterReceipt(b)
				}
			} else if v.Packet == "head" {
				_, e = VerifyRosterHead(b, unhex(t, f.Heads[v.Index].Signature), f.Heads[v.Index].Head)
			} else {
				bundle, want := rosterAdmission(t, f, v.Index)
				bundle.Receipt = b
				_, e = VerifyRosterAdmission(bundle, want)
			}
			if e != ErrInvalid {
				t.Fatal("negative accepted or non-redacted error", e)
			}
		})
	}
}
func TestRosterAllTruncationsAndPurposeTags(t *testing.T) {
	f := rosterFixture(t)
	type packet struct {
		b                      []byte
		parse                  func([]byte) error
		commitment, transcript func([]byte) ([]byte, error)
	}
	var cases []packet
	for _, v := range f.Heads {
		cases = append(cases, packet{unhex(t, v.Bytes), func(b []byte) error { _, e := ParseRosterHead(b); return e }, RosterHeadCommitment, RosterHeadTranscript})
	}
	for _, v := range f.Ceremonies {
		cases = append(cases, packet{unhex(t, v.Bytes), func(b []byte) error { _, e := ParseRosterCompanion(b); return e }, RosterCompanionCommitment, RosterGrantorTranscript}, packet{unhex(t, v.ReceiptBytes), func(b []byte) error { _, e := ParseRosterReceipt(b); return e }, RosterReceiptCommitment, nil})
	}
	for _, v := range f.Transitions {
		cases = append(cases, packet{unhex(t, v.ReceiptBytes), func(b []byte) error { _, e := ParseRosterReceipt(b); return e }, RosterReceiptCommitment, nil})
	}
	for _, v := range cases {
		for n := 0; n < len(v.b); n++ {
			if e := v.parse(v.b[:n]); e != ErrInvalid {
				t.Fatalf("truncated length %d", n)
			}
		}
		for _, bad := range [][]byte{append(bytes.Clone(v.b), 0), bytes.Clone(v.b), bytes.Clone(v.b), bytes.Clone(v.b)} {
			if len(bad) == len(v.b) {
				bad[bytes.IndexByte(bad, 0)+1] = 2
			}
			if v.parse(bad) != ErrInvalid {
				t.Fatal("bad framing accepted")
			}
			if got, e := v.commitment(bad); got != nil || e != ErrInvalid {
				t.Fatal("bad commitment output")
			}
			if v.transcript != nil {
				if got, e := v.transcript(bad); got != nil || e != ErrInvalid {
					t.Fatal("bad transcript output")
				}
			}
		}
		for tag := 1; tag <= 3; tag++ {
			bad := bytes.Clone(v.b)
			bad[bytes.IndexByte(bad, 0)+tag] = 2
			if v.parse(bad) != ErrInvalid {
				t.Fatal("purpose/suite/version accepted")
			}
		}
	}
}
func TestRosterSignatureMutationAndOwnedOutput(t *testing.T) {
	f := rosterFixture(t)
	for _, v := range f.Heads {
		b, s := unhex(t, v.Bytes), unhex(t, v.Signature)
		for i := range b {
			bad := bytes.Clone(b)
			bad[i] ^= 1
			if _, e := VerifyRosterHead(bad, s, v.Head); e != ErrInvalid {
				t.Fatalf("head mutation %d", i)
			}
		}
		for i := range s {
			bad := bytes.Clone(s)
			bad[i] ^= 1
			if _, e := VerifyRosterHead(b, bad, v.Head); e != ErrInvalid {
				t.Fatal("signature mutation")
			}
		}
	}
	b, want := rosterAdmission(t, f, 1)
	before := clone(t, b)
	expected := clone(t, want)
	got, e := VerifyRosterAdmission(b, want)
	if e != nil {
		t.Fatal(e)
	}
	got.Head.Author.Account.Q1Digest[0] ^= 1
	got.Companion.Receiver.Device.SigningPublicKey[0] ^= 1
	got.Receipt.Head.HeadDigest[0] ^= 1
	if !reflect.DeepEqual(b, before) || !reflect.DeepEqual(want, expected) {
		t.Fatal("result aliases input/expected")
	}
	b.Receipt = nil
	got, e = VerifyRosterAdmission(b, want)
	if e != ErrInvalid || !reflect.DeepEqual(got, RosterAdmissionEvidence{}) {
		t.Fatal("partial output on error")
	}
}
func FuzzRosterParsers(f *testing.F) {
	v := rosterFixture(f)
	f.Add(byte(0), unhex(f, v.Heads[0].Bytes))
	f.Add(byte(1), unhex(f, v.Ceremonies[0].Bytes))
	f.Add(byte(2), unhex(f, v.Ceremonies[0].ReceiptBytes))
	f.Fuzz(func(t *testing.T, kind byte, b []byte) {
		var encoded []byte
		var e error
		switch kind % 3 {
		case 0:
			var v RosterHead
			v, e = ParseRosterHead(b)
			if e == nil {
				encoded, e = EncodeRosterHead(v)
			}
		case 1:
			var v RosterCompanion
			v, e = ParseRosterCompanion(b)
			if e == nil {
				encoded, e = EncodeRosterCompanion(v)
			}
		case 2:
			var v RosterReceipt
			v, e = ParseRosterReceipt(b)
			if e == nil {
				encoded, e = EncodeRosterReceipt(v)
			}
		}
		if e == nil && !bytes.Equal(b, encoded) {
			t.Fatal("noncanonical round trip")
		}
	})
}

func TestRosterMaximumWidthAndAggregateBudget(t *testing.T) {
	f := rosterFixture(t)
	h := clone(t, f.Heads[0].Head)
	h.Managers = nil
	for i := 0; i < MaxRosterManagers; i++ {
		h.Managers = append(h.Managers, rosterTestManager(t, f.Heads[0].Head.Managers[0], fmt.Sprintf("manager-%03d", i), i, 2))
	}
	h.Author = rosterTestActor(h.Managers[0])
	// Every ID is its maximum original byte length; origin has all 256 bytes.
	var widen func(reflect.Value)
	widen = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).Name != "Origin" {
					widen(v.Field(i))
				}
			}
		case reflect.Slice:
			if v.Type().Elem().Kind() != reflect.Uint8 {
				for i := 0; i < v.Len(); i++ {
					widen(v.Index(i))
				}
			}
		case reflect.String:
			v.SetString(v.String() + strings.Repeat("x", 128-len(v.String())))
		}
	}
	widen(reflect.ValueOf(&h).Elem())
	h.Origin = "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 56)
	hb, e := EncodeRosterHead(h)
	if e != nil {
		t.Fatal(e)
	}
	if len(hb) < 250000 || len(hb) > MaxRosterHeadBytes {
		t.Fatal("maximum width head", len(hb))
	}
	if _, e = ParseRosterHead(hb); e != nil {
		t.Fatal(e)
	}
	previous := hb
	var bundles []RosterTransitionBundle
	var expected []ExpectedRosterTransition
	for i := 0; i < 4; i++ {
		h = clone(t, h)
		h.Sequence++
		h.RosterGeneration++
		h.PredecessorDigest = digest(append(rosterDomain("head-commitment"), previous...))
		h.OperationID = fmt.Sprintf("next-%03d", i) + strings.Repeat("x", 120)
		next, e := EncodeRosterHead(h)
		if e != nil {
			t.Fatal(e)
		}
		ref := rosterReference(h, next)
		r := RosterReceipt{h.RosterScope, RosterTransitionReceipt, h.OperationID, ref.HeadDigest, ref, strings.Repeat("r", 128), h.PreAuthorityDigest, bytes.Repeat([]byte{211}, 32)}
		rb, e := EncodeRosterReceipt(r)
		if e != nil {
			t.Fatal(e)
		}
		bundles = append(bundles, RosterTransitionBundle{next, rosterTestSignature(append(rosterDomain("head-signature"), next...), 5000, int64(701+i)), rb})
		expected = append(expected, ExpectedRosterTransition{h, h.Author, r})
		previous = next
	}
	if got, e := VerifyRosterChain(hb, bundles[:3], expected[:3]); e != nil || len(got) != 3 {
		t.Fatal("three maximum-width successors", e)
	}
	if got, e := VerifyRosterChain(hb, bundles, expected); e != ErrInvalid || got != nil {
		t.Fatal("four maximum-width heads exceed aggregate cap", e)
	}
	total := len(hb)
	for _, b := range bundles[:3] {
		total += len(b.Head) + 64 + len(b.Receipt)
	}
	t.Logf("maximum width H=%d, accepted three-step aggregate=%d", len(hb), total)
}
