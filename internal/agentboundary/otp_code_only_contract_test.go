package agentboundary

import (
	"sync"
	"testing"
)

// Proposal-only synthetic acceptance contract for an eventual separately
// approved native derived-code delivery. It has no wire, vault, seed,
// policy-writer, runtime, process-launch or legacy fallback dependency.
// The real dormant classifier below must continue to deny this operation.
type otpCodeOnlyBinding struct {
	org, request, source, recipient, purpose string
	item, field, codePolicy, agentPolicy     string
	revision                                 uint64
	issued, expires                          int
}

type otpCodeOnlyAttempt struct {
	current, atRelease  otpCodeOnlyBinding
	check, release      int
	approved, confirmed bool
}

type otpCodeOnlyEffects struct{ consumes, deliveries int }

type otpCodeOnlyResult uint8

const (
	otpCodeOnlyDenied otpCodeOnlyResult = iota
	otpCodeOnlyDeliverySentinel
)

// This fixture assumes an independently verified native approval and confirmed
// durable consume. The local terminal mutex does not itself provide them.
// No code, seed, key or plaintext is generated/returned; the success sentinel
// is merely a synthetic trace of what a future code-only adapter must gate.
func newOTPCodeOnlyTestModel(review otpCodeOnlyBinding, effects *otpCodeOnlyEffects) func(otpCodeOnlyAttempt) otpCodeOnlyResult {
	var mu sync.Mutex
	terminal := false
	return func(a otpCodeOnlyAttempt) otpCodeOnlyResult {
		mu.Lock()
		defer mu.Unlock()
		if terminal || !a.approved || a.current != review ||
			review.purpose != "otp_code_read" || review.codePolicy != "approval_required" ||
			review.agentPolicy != "never_agent" || review.revision == 0 ||
			review.org == "" || review.request == "" || review.source == "" || review.recipient == "" || review.item == "" || review.field == "" ||
			review.issued <= 0 ||
			review.issued >= review.expires || a.check < review.issued || a.check >= review.expires {
			return otpCodeOnlyDenied
		}
		terminal = true
		effects.consumes++
		if !a.confirmed || a.atRelease != review || a.release < a.check || a.release >= review.expires {
			return otpCodeOnlyDenied
		}
		effects.deliveries++
		return otpCodeOnlyDeliverySentinel
	}
}

func TestProposedOTPCodeOnlyApprovalConsumesOnce(t *testing.T) {
	review := otpCodeOnlyBinding{
		org: "org-A", request: "request-A", source: "device-A", recipient: "recipient-A",
		purpose: "otp_code_read", item: "item-A", field: "field-A", revision: 7,
		codePolicy: "approval_required", agentPolicy: "never_agent", issued: 10, expires: 20,
	}
	valid := otpCodeOnlyAttempt{review, review, 10, 19, true, true}
	for _, tc := range []struct {
		name   string
		change func(*otpCodeOnlyAttempt)
		want   otpCodeOnlyResult
		calls  otpCodeOnlyEffects
	}{
		{"exact", func(*otpCodeOnlyAttempt) {}, otpCodeOnlyDeliverySentinel, otpCodeOnlyEffects{1, 1}},
		{"unapproved", func(a *otpCodeOnlyAttempt) { a.approved = false }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"org", func(a *otpCodeOnlyAttempt) { a.current.org = "org-B" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"request", func(a *otpCodeOnlyAttempt) { a.current.request += "-B" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"source", func(a *otpCodeOnlyAttempt) { a.current.source += "-B" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"recipient", func(a *otpCodeOnlyAttempt) { a.current.recipient += "-B" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"item", func(a *otpCodeOnlyAttempt) { a.current.item += "-B" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"field", func(a *otpCodeOnlyAttempt) { a.current.field += "-B" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"revision", func(a *otpCodeOnlyAttempt) { a.current.revision++ }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"code-policy-toggle", func(a *otpCodeOnlyAttempt) { a.current.codePolicy = "allow_read" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"agent-policy-toggle", func(a *otpCodeOnlyAttempt) { a.current.agentPolicy = "inject_after_approval" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"changed-ref-before-release", func(a *otpCodeOnlyAttempt) { a.atRelease.revision++ }, otpCodeOnlyDenied, otpCodeOnlyEffects{1, 0}},
		{"changed-org-before-release", func(a *otpCodeOnlyAttempt) { a.atRelease.org += "-B" }, otpCodeOnlyDenied, otpCodeOnlyEffects{1, 0}},
		{"changed-policy-before-release", func(a *otpCodeOnlyAttempt) { a.atRelease.agentPolicy = "allow_agent" }, otpCodeOnlyDenied, otpCodeOnlyEffects{1, 0}},
		{"seed", func(a *otpCodeOnlyAttempt) { a.current.purpose = "raw_otp_seed" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"legacy", func(a *otpCodeOnlyAttempt) { a.current.purpose = "legacy_otp_get" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"session", func(a *otpCodeOnlyAttempt) { a.current.purpose = "otp_only_session" }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"changed-start", func(a *otpCodeOnlyAttempt) { a.current.issued-- }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"extended", func(a *otpCodeOnlyAttempt) { a.current.expires++ }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"early", func(a *otpCodeOnlyAttempt) { a.check = 9 }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"expired", func(a *otpCodeOnlyAttempt) { a.check, a.release = 20, 20 }, otpCodeOnlyDenied, otpCodeOnlyEffects{}},
		{"late-release", func(a *otpCodeOnlyAttempt) { a.release = 20 }, otpCodeOnlyDenied, otpCodeOnlyEffects{1, 0}},
		{"clock-regression", func(a *otpCodeOnlyAttempt) { a.check, a.release = 15, 14 }, otpCodeOnlyDenied, otpCodeOnlyEffects{1, 0}},
		{"unknown-commit", func(a *otpCodeOnlyAttempt) { a.confirmed = false }, otpCodeOnlyDenied, otpCodeOnlyEffects{1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var effects otpCodeOnlyEffects
			attempt := newOTPCodeOnlyTestModel(review, &effects)
			a := valid
			tc.change(&a)
			if got := attempt(a); got != tc.want || effects != tc.calls {
				t.Fatalf("result %d, effects %+v", got, effects)
			}
			if effects.consumes != 0 && (attempt(valid) != otpCodeOnlyDenied || effects != tc.calls) {
				t.Fatal("replay after consumption attempt")
			}
		})
	}
	for _, change := range []func(*otpCodeOnlyBinding){
		func(b *otpCodeOnlyBinding) { b.org = "" },
		func(b *otpCodeOnlyBinding) { b.item = "" },
		func(b *otpCodeOnlyBinding) { b.field = "" },
		func(b *otpCodeOnlyBinding) { b.revision = 0 },
		func(b *otpCodeOnlyBinding) { b.purpose = "raw_otp_seed" },
		func(b *otpCodeOnlyBinding) { b.codePolicy = "allow_read" },
		func(b *otpCodeOnlyBinding) { b.agentPolicy = "allow_agent" },
	} {
		bad := review
		change(&bad)
		var effects otpCodeOnlyEffects
		attempt := newOTPCodeOnlyTestModel(bad, &effects)
		if attempt(otpCodeOnlyAttempt{bad, bad, 10, 19, true, true}) != otpCodeOnlyDenied || effects != (otpCodeOnlyEffects{}) {
			t.Fatal("invalid reviewed scope cannot authorize")
		}
	}
	var effects otpCodeOnlyEffects
	attempt := newOTPCodeOnlyTestModel(review, &effects)
	var wg sync.WaitGroup
	results := make(chan otpCodeOnlyResult, 16)
	for range 16 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- attempt(valid) }()
	}
	wg.Wait()
	close(results)
	winners := 0
	for got := range results {
		if got == otpCodeOnlyDeliverySentinel {
			winners++
		}
	}
	if winners != 1 || effects != (otpCodeOnlyEffects{1, 1}) {
		t.Fatal("fixture must have one winner")
	}
	// The actual current deny-only composition cannot become a delivery
	// permission because a future synthetic model has a success sentinel.
	for _, mode := range []string{"otp_code_read", "otp_code_injection", "otp_only_session", "raw_otp_seed", "legacy_otp_get", "legacy_otp_policy"} {
		if (inertComposition{}).evaluate(classify(mode)).permitsDelivery() {
			t.Fatal("current dormant classifier granted OTP")
		}
	}
}
