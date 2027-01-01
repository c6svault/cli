// Package otpresultintent is an unlinked proposal-only local content boundary.
// It is not an accepted wire, OTP generator, approval verifier or delivery path.
package otpresultintent

import "sync"

// A separately authenticated native review must establish these exact facts.
// No seed, key, owner vault handle, session extension or destination adapter
// exists here. Read and injection are distinct; only the read candidate exists.
type reviewedIntent struct {
	org, request, source, recipient, item, field string
	purpose, codePolicy, agentPolicy             string
	revision                                     uint64
	issuedAt, expiresAt                          int64
	digits, period                               int64
}

// The dormant proposal uses positive signed-Int64-compatible revisions for
// cross-platform storage/codec parity; legacy item revision stores are unchanged.
func (r reviewedIntent) valid() bool {
	return r.org != "" && r.request != "" && r.source != "" && r.recipient != "" && r.item != "" && r.field != "" &&
		r.purpose == "otp_code_read" && r.codePolicy == "approval_required" && r.agentPolicy == "never_agent" &&
		r.revision != 0 && r.revision <= 1<<63-1 && r.issuedAt > 0 && r.expiresAt > r.issuedAt &&
		(r.digits == 6 || r.digits == 8) && r.period >= 15 && r.period <= 300
}

// This is a candidate content type, not a serialized envelope. A real receiver
// must first independently authenticate, decrypt and verify native authority.
// A result cannot contain a seed, URI, generic secret, transport key or session.
type derivedCode struct {
	value                  [8]byte
	digits                 int64
	generatedAt, expiresAt int64
}

type winnerState uint8

const (
	winnerUnknown winnerState = iota
	winnerDenied
	winnerConfirmed
)

// This local object provides process-local one-shot validation, not durable
// consumption, remote authority or cryptographic protection. Copies share a
// terminal fence; even a denied/uncertain second-stage attempt retires it.
type candidate struct{ state *candidateState }
type candidateState struct {
	mu       sync.Mutex
	intent   reviewedIntent
	terminal bool
}

func newCandidate(r reviewedIntent) *candidate {
	if !r.valid() {
		return nil
	}
	return &candidate{state: &candidateState{intent: r}}
}

// acceptContent does not prove the independent winner/current observation;
// those must be supplied by a future separately qualified receiver. It only
// accepts one exact reviewed code content, and is intentionally unlinked.
func (c *candidate) acceptContent(current reviewedIntent, winner winnerState, observedAt, generatedAt, codeExpiresAt int64, code []byte) (derivedCode, bool) {
	if c == nil || c.state == nil {
		return derivedCode{}, false
	}
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal {
		return derivedCode{}, false
	}
	s.terminal = true
	r := s.intent
	if winner != winnerConfirmed || current != r || observedAt < r.issuedAt || observedAt >= r.expiresAt ||
		generatedAt < r.issuedAt || generatedAt > observedAt || codeExpiresAt <= observedAt ||
		codeExpiresAt-generatedAt != r.period-generatedAt%r.period || int64(len(code)) != r.digits {
		return derivedCode{}, false
	}
	for _, b := range code {
		if b < '0' || b > '9' {
			return derivedCode{}, false
		}
	}
	result := derivedCode{digits: r.digits, generatedAt: generatedAt, expiresAt: codeExpiresAt}
	copy(result.value[:], code)
	return result, true
}
