package teamrequest

import (
	"bytes"
	"sync"
)

// creationOutcomeReference is a local lookup reference, not a wire format or
// authorization. The future transport independently retains its canonical
// idempotency key and binds its opaque reference to this exact operation.
type creationOutcomeReference struct {
	origin, user, organization, request string
	operation, transportBinding         [32]byte
}

type creationDisposition uint8

const (
	creationUnsubmitted creationDisposition = iota
	creationWaiting
	creationConfirmed
	creationDenied
	creationUnknown
)

// creationOutcomeTracker is a dormant process-local creation attempt state.
// It holds no packet, signature, secret, grant or connection; no status value
// may be interpreted as decision or execution authority. Copies share state.
type creationOutcomeTracker struct {
	state *creationOutcomeState
}

type creationOutcomeState struct {
	mu          sync.Mutex
	ref         creationOutcomeReference
	disposition creationDisposition
}

// newCreationOutcomeTracker consumes the exact candidate C, not E. The
// independently supplied opaque transport binding is not an issued key or an
// authenticated server receipt. Structural parsing establishes no authority.
func newCreationOutcomeTracker(packet []byte, binding [32]byte) (creationOutcomeTracker, error) {
	if len(packet) == 0 || len(packet) > MaxCreationBytes || binding == ([32]byte{}) {
		return creationOutcomeTracker{}, ErrInvalid
	}
	owned := bytes.Clone(packet)
	c, err := ParseCreation(owned)
	if err != nil {
		return creationOutcomeTracker{}, ErrInvalid
	}
	e, err := ParseEnvelope(c.Envelope)
	if err != nil {
		return creationOutcomeTracker{}, ErrInvalid
	}
	p, err := ParseProjection(e.Projection)
	if err != nil {
		return creationOutcomeTracker{}, ErrInvalid
	}
	id, err := OperationIdentity("create", owned)
	if err != nil || len(id) != 32 {
		return creationOutcomeTracker{}, ErrInvalid
	}
	ref := creationOutcomeReference{
		origin: p.Origin, user: p.Requester.Identity.UserID,
		organization: p.Requester.Identity.PersonalOrganizationID, request: p.RequestID,
		transportBinding: binding,
	}
	copy(ref.operation[:], id)
	return creationOutcomeTracker{state: &creationOutcomeState{ref: ref}}, nil
}

// reserve records the one local submission attempt before a future qualified
// transport sends it. A returned reference is not permission to transmit.
func (t creationOutcomeTracker) reserve() (creationOutcomeReference, bool) {
	if t.state == nil {
		return creationOutcomeReference{}, false
	}
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disposition != creationUnsubmitted {
		return creationOutcomeReference{}, false
	}
	s.disposition = creationWaiting
	return s.ref, true
}

// observe records only the disposition of the original creation attempt.
// Mismatched, lost or otherwise uncertain responses are absorbing unknowns.
// A status read is not a new submission and cannot revive this tracker.
func (t creationOutcomeTracker) observe(ref creationOutcomeReference, disposition creationDisposition) {
	if t.state == nil {
		return
	}
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disposition != creationWaiting {
		return
	}
	if ref != s.ref || (disposition != creationConfirmed && disposition != creationDenied) {
		s.disposition = creationUnknown
		return
	}
	s.disposition = disposition
}

// originalOutcome returns the exact original reference for a lost response.
// The future status operation must independently enforce current authorization
// and return historical status only, never grants or first-use permission.
func (t creationOutcomeTracker) originalOutcome() (creationOutcomeReference, bool) {
	if t.state == nil {
		return creationOutcomeReference{}, false
	}
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disposition != creationUnknown {
		return creationOutcomeReference{}, false
	}
	return s.ref, true
}
