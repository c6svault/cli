package command

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
)

func campaignRandom(t *testing.T) *rand.Rand {
	t.Helper()
	seed := int64(20261001)
	if raw := os.Getenv("C6S_CAMPAIGN_SEED"); raw != "" {
		var err error
		seed, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			t.Fatal("invalid campaign seed")
		}
	}
	return rand.New(rand.NewSource(seed))
}

// Drive real wait logic with a deterministic wall clock. Local time cannot grant
// authority: terminal server state wins, and every wait remains read-only.
func TestSecurityCampaignApprovalClock(t *testing.T) {
	rng := campaignRandom(t)
	base := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	for caseID := range 48 {
		t.Run(fmt.Sprintf("case_%02d", caseID), func(t *testing.T) {
			now := base.Add(time.Duration(rng.Intn(172801)-86400) * time.Second)
			delta := []time.Duration{-time.Nanosecond, 0, time.Nanosecond}[caseID%3]
			request := approvalState("pending", "none")
			request.ExpiresAt = now.Add(delta)
			actions := &approvalWaitActions{steps: []approvalReadStep{{request: request}}}
			sleeps := 0
			runtime := approvalWaitRuntime{now: func() time.Time { return now }, jitter: func(max time.Duration) time.Duration { return time.Duration(rng.Int63n(int64(max) + 1)) }, sleep: func(context.Context, time.Duration) error {
				sleeps++
				if sleeps > 1 {
					t.Fatal("expiry wait did not stop")
				}
				now = request.ExpiresAt
				return nil
			}}
			_, _, diagnostic := awaitActionDecision(context.Background(), approvalWaitID, account.Profile{}, "synthetic-clock-token", actions, runtime)
			wantSleeps := 0
			if delta > 0 {
				wantSleeps = 1
			}
			if diagnostic == nil || diagnostic.Code != "request_wait_expired" || sleeps != wantSleeps {
				t.Fatal("incorrect expiry boundary")
			}
			if actions.grants != 0 || actions.consumes != 0 {
				t.Fatal("clock observation changed authority")
			}
			// Even with a far-ahead local clock, server-approved metadata is not locally
			// rewritten as expired; execution still re-fetches and consumes a real grant.
			request.State, request.GrantState = "approved", "available"
			actions = &approvalWaitActions{steps: []approvalReadStep{{request: request}}}
			now = now.Add(24 * time.Hour)
			_, _, diagnostic = awaitActionDecision(context.Background(), approvalWaitID, account.Profile{}, "synthetic-clock-token", actions, runtime)
			if diagnostic != nil || actions.grants != 0 || actions.consumes != 0 {
				t.Fatal("approved metadata changed authority")
			}
		})
	}
}

// Mixed transient failures, valid observations and cancellation must not turn
// retries into execution. A new invocation may inspect the same request safely.
func TestSecurityCampaignApprovalCancellation(t *testing.T) {
	rng := campaignRandom(t)
	for caseID := range 32 {
		t.Run(fmt.Sprintf("case_%02d", caseID), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			count := 2 + rng.Intn(8)
			steps := []approvalReadStep{{request: approvalState("pending", "none")}}
			for range count {
				steps = append(steps, approvalReadStep{err: &remote.Rejection{StatusCode: []int{429, 503, 504}[rng.Intn(3)], RetryAfter: time.Duration(rng.Intn(30)) * time.Second}})
			}
			actions := &approvalWaitActions{steps: steps}
			sleeps := 0
			runtime := approvalWaitRuntime{now: time.Now, jitter: func(d time.Duration) time.Duration { return d }, sleep: func(ctx context.Context, d time.Duration) error {
				if d < 2*time.Second || d > 30*time.Second {
					t.Fatal("retry delay escaped tested bounds")
				}
				sleeps++
				if sleeps == len(steps) {
					cancel()
					return ctx.Err()
				}
				return nil
			}}
			var out, stderr bytes.Buffer
			if waitActionRequestWithRuntime(ctx, []string{approvalWaitID, "--execute", "--json"}, &out, &stderr, account.Profile{}, "synthetic-private-campaign-token", nil, actions, runtime) != 1 {
				t.Fatal("cancelled campaign succeeded")
			}
			d := decodeWaitDiagnostic(t, stderr.Bytes(), "request_wait_cancelled")
			if out.Len() != 0 || d.State != "pending" || d.ExecutionAttempted || actions.grants != 0 || actions.consumes != 0 || strings.Contains(stderr.String(), "synthetic-private") {
				t.Fatal("cancelled retry leaked or mutated state")
			}
			// Resume read-only against the exact same request, without recreating it.
			actions.steps = []approvalReadStep{{request: approvalState("approved", "consumed")}}
			actions.reads = 0
			out.Reset()
			stderr.Reset()
			if waitActionRequestWithRuntime(context.Background(), []string{approvalWaitID, "--execute", "--json"}, &out, &stderr, account.Profile{}, "synthetic", nil, actions, runtime) != 1 {
				t.Fatal("resumed wait replayed execution")
			}
			decodeWaitDiagnostic(t, stderr.Bytes(), "request_wait_grant_consumed")
			if actions.grants != 0 || actions.consumes != 0 {
				t.Fatal("resumption fetched a consumed grant")
			}
		})
	}
}

// The child is a fresh copy of this test binary. Readiness is acknowledged only
// after protected output and the attachment have actually been accessed.
func TestCampaignInterruptedChildHelper(t *testing.T) {
	if os.Getenv("C6S_CAMPAIGN_CHILD") != "1" {
		return
	}
	parent := os.Getppid()
	file := os.Getenv("C6S_CAMPAIGN_FILE")
	data, err := os.ReadFile(file)
	if err != nil {
		os.Exit(71)
	}
	fmt.Fprint(os.Stdout, os.Getenv("C6S_CAMPAIGN_VALUE"), string(data))
	fmt.Fprint(os.Stderr, os.Getenv("C6S_CAMPAIGN_VALUE"), string(data))
	if err := os.WriteFile(os.Getenv("C6S_CAMPAIGN_READY"), []byte(file), 0600); err != nil {
		os.Exit(72)
	}
	// Approved children use their own process group. If the outer campaign
	// timeout kills the test parent, do not leave this fixture orphaned.
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(deadline) {
		if os.Getppid() != parent {
			os.Exit(74)
		}
		time.Sleep(10 * time.Millisecond)
	}
	os.Exit(73)
}

func TestSecurityCampaignInterruptedExecution(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("process-group acceptance is Linux/macOS only")
	}
	root := t.TempDir()
	ready := filepath.Join(root, "ready")
	t.Setenv("C6S_CAMPAIGN_CHILD", "1")
	t.Setenv("C6S_CAMPAIGN_READY", ready)
	actions := &lifecycleActions{intents: map[string]actionintent.Intent{}}
	vault := lifecycleVault{}
	intent := actionintent.Intent{SchemaVersion: 5, Summary: "Synthetic interruption", Process: actionintent.Process{
		Executable: os.Args[0], Arguments: []string{"-test.run=^TestCampaignInterruptedChildHelper$"},
		Secrets:     []actionintent.SecretReference{{ItemID: lifecycleItem, FieldID: "fld_synthetic", Revision: 1, Environment: "C6S_CAMPAIGN_VALUE"}},
		Attachments: []actionintent.AttachmentReference{{ItemID: lifecycleItem, AttachmentID: lifecycleAttachment, Revision: 1, Environment: "C6S_CAMPAIGN_FILE"}},
	}}
	recordFiles(t, &intent)
	actions.requests = []remote.ActionRequest{approvalState("approved", "available")}
	actions.intents[approvalWaitID] = intent
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- executeActionRequest(ctx, []string{approvalWaitID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions)
	}()
	var materialized []byte
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
waitReady:
	for {
		select {
		case <-deadline.C:
			cancel()
			<-done
			t.Fatal("child did not acknowledge readiness")
		case <-done:
			t.Fatal("child ended before interruption")
		case <-ticker.C:
			if data, err := os.ReadFile(ready); err == nil && len(data) > 0 {
				materialized = data
				break waitReady
			}
		}
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatal("interrupted execution lost its JSON result")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("child did not terminate")
	}
	var result struct {
		ExitCode   int
		GrantState string
		Stdout     string
		Stderr     string
	}
	if json.Unmarshal(out.Bytes(), &result) != nil || result.ExitCode != 130 || result.GrantState != "consumed" || actions.consumed != 1 {
		t.Fatal("interruption lost consumed authority")
	}
	if result.Stdout == "" || result.Stderr == "" {
		t.Fatal("fixture did not exercise both output streams")
	}
	for _, secret := range []string{lifecycleValue, lifecycleFile} {
		if strings.Contains(out.String()+stderr.String(), secret) {
			t.Fatal("interrupted child exposed protected output")
		}
	}
	if _, err := os.Stat(string(materialized)); !os.IsNotExist(err) {
		t.Fatal("interrupted child left a materialized attachment")
	}
	out.Reset()
	stderr.Reset()
	if executeActionRequest(context.Background(), []string{approvalWaitID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 1 || actions.consumed != 1 {
		t.Fatal("interrupted request replayed")
	}
	// A separately approved new request remains usable after the interruption.
	next := "req_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	fresh, freshVault := syntheticInput()
	fresh.Process.Executable = "/usr/bin/true"
	recordFiles(t, &fresh)
	actions.requests = append(actions.requests, remote.ActionRequest{ID: next, State: "approved", GrantState: "available", ExpiresAt: time.Now().Add(time.Minute)})
	actions.intents[next] = fresh
	out.Reset()
	stderr.Reset()
	if executeActionRequest(context.Background(), []string{next, "--json"}, &out, &stderr, account.Profile{}, "synthetic", freshVault, actions) != 0 || actions.consumed != 2 {
		t.Fatal("fresh authorized request could not recover")
	}
}
