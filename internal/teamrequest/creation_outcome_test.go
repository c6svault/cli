package teamrequest

import (
	"bytes"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCreationOutcomeOriginalReference(t *testing.T) {
	f := fixture(t)
	packet := unhex(t, f.Bytes["creation"])
	id, err := OperationIdentity("create", packet)
	if err != nil {
		t.Fatal(err)
	}
	binding := [32]byte{1}
	tracker, err := newCreationOutcomeTracker(packet, binding)
	if err != nil {
		t.Fatal(err)
	}
	clear(packet)
	copied := tracker
	ref, ok := copied.reserve()
	if !ok || !bytes.Equal(ref.operation[:], id) || ref.transportBinding != binding ||
		ref.origin != f.Projection.Origin || ref.request != f.Projection.RequestID ||
		ref.user != f.Projection.Requester.Identity.UserID ||
		ref.organization != f.Projection.Requester.Identity.PersonalOrganizationID {
		t.Fatal("original reference not retained")
	}
	if _, ok := tracker.reserve(); ok {
		t.Fatal("second local attempt")
	}
	if _, ok := tracker.originalOutcome(); ok {
		t.Fatal("outcome not yet unknown")
	}
	tracker.observe(ref, creationUnknown)
	query, ok := copied.originalOutcome()
	if !ok || query != ref {
		t.Fatal("lost response lookup changed")
	}
	copied.observe(ref, creationConfirmed)
	if query, ok = tracker.originalOutcome(); !ok || query != ref {
		t.Fatal("late observation revived uncertain state")
	}
	if _, ok := tracker.reserve(); ok {
		t.Fatal("unknown response retried")
	}
}

func TestCreationOutcomeMismatchAndDefiniteResults(t *testing.T) {
	f := fixture(t)
	packet := unhex(t, f.Bytes["creation"])
	for _, result := range []creationDisposition{creationConfirmed, creationDenied} {
		for _, mismatch := range []bool{false, true} {
			tracker, err := newCreationOutcomeTracker(packet, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			ref, ok := tracker.reserve()
			if !ok {
				t.Fatal("first local attempt")
			}
			observed := ref
			if mismatch {
				observed.transportBinding[0]++
			}
			tracker.observe(observed, result)
			query, unknown := tracker.originalOutcome()
			if unknown != mismatch || (unknown && query != ref) {
				t.Fatal("wrong reference or terminal disposition")
			}
			if _, ok := tracker.reserve(); ok {
				t.Fatal("terminal result retried")
			}
		}
	}
}

func TestCreationOutcomeRejectsMalformedAndConcurrentReservation(t *testing.T) {
	f := fixture(t)
	packet := unhex(t, f.Bytes["creation"])
	for _, p := range [][]byte{nil, append(bytes.Clone(packet), 0), unhex(t, f.Bytes["envelope"])} {
		if _, err := newCreationOutcomeTracker(p, [32]byte{1}); err == nil {
			t.Fatal("non-C reference admitted")
		}
	}
	if _, err := newCreationOutcomeTracker(packet, [32]byte{}); err == nil {
		t.Fatal("missing transport binding admitted")
	}
	var zero creationOutcomeTracker
	if _, ok := zero.reserve(); ok {
		t.Fatal("zero tracker submitted")
	}
	tracker, err := newCreationOutcomeTracker(packet, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, ok := tracker.reserve(); ok {
				attempts.Add(1)
			}
		})
	}
	wg.Wait()
	if attempts.Load() != 1 {
		t.Fatal("not exactly one local reservation")
	}
}
