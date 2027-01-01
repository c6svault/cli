package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/attachmentcrypto"
)

const policyAttachmentID = "att_01ARZ3NDEKTSV4RRFFQ69G5FAV"

func policyFixture(t *testing.T, policy string, data []byte) (*archiveHTTP, *VaultService, account.Profile, string) {
	t.Helper()
	h := newArchiveHTTP()
	s, p, token := archiveServiceFixture(t, h)
	h.items[uploadItemID] = encryptedItem{ID: uploadItemID, VaultID: archiveVault, Revision: 8}
	policyFile(t, h, p, 4, policy, data)
	return h, s, p, token
}

func policyFile(t *testing.T, h *archiveHTTP, p account.Profile, revision uint64, policy string, data []byte) {
	t.Helper()
	meta, body, digest, err := attachmentcrypto.Seal(bytes.Repeat([]byte{8}, 32), data, "SYNTHETIC.pem", "application/pkcs8", policy,
		attachmentcrypto.Context{OrganizationID: p.OrganizationID, VaultID: archiveVault, ItemID: uploadItemID, AttachmentID: policyAttachmentID, Revision: revision}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h.files[policyAttachmentID] = encryptedAttachment{ID: policyAttachmentID, ItemID: uploadItemID, VaultID: archiveVault,
		Revision: revision, MetadataEnvelope: base64.RawURLEncoding.EncodeToString(meta), CiphertextLength: int64(len(body)), CiphertextSHA256: digest, State: "ready"}
	h.bodies[policyAttachmentID] = body
}

func policyPlan(t *testing.T, s *VaultService, p account.Profile, token string) AttachmentPolicyPlan {
	t.Helper()
	prepared, err := s.PlanAttachmentPolicy(context.Background(), p, token, uploadItemID, policyAttachmentID, 4, "approved_injection")
	if err != nil || prepared.Plan == nil {
		t.Fatalf("prepare failed: %v", err)
	}
	return *prepared.Plan
}

func TestValidateAttachmentForInjectionReadsOnlyExactMetadata(t *testing.T) {
	cases := []struct {
		name, policy, state string
		revision            uint64
		valid               bool
	}{
		{name: "eligible", policy: "approved_injection", state: "ready", revision: 4, valid: true},
		{name: "wrong revision", policy: "approved_injection", state: "ready", revision: 3},
		{name: "awaiting upload", policy: "approved_injection", state: "awaiting_upload", revision: 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newArchiveHTTP()
			var reads int
			service, profile, token := archiveServiceFixture(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/items/"+uploadItemID+"/attachments") {
					t.Fatal("request preflight accessed an endpoint other than the metadata list")
				}
				reads++
				return h.Do(r)
			}))
			policyFile(t, h, profile, 4, tc.policy, []byte("synthetic fixture"))
			file := h.files[policyAttachmentID]
			file.State = tc.state
			h.files[policyAttachmentID] = file
			err := service.ValidateAttachmentForInjection(context.Background(), profile, token, actionintent.AttachmentReference{ItemID: uploadItemID, AttachmentID: policyAttachmentID, Revision: tc.revision})
			if (err == nil) != tc.valid || reads != 1 {
				t.Fatalf("valid=%v, read count=%d", err == nil, reads)
			}
		})
	}
}

func TestAttachmentPolicyPreservesExactFileAcrossAllTransitions(t *testing.T) {
	for _, from := range []string{"reference_only", "never_agent", "approved_injection"} {
		for _, to := range []string{"reference_only", "never_agent", "approved_injection"} {
			for _, data := range [][]byte{nil, {0, 255, 10, 13}, []byte("SYNTHETIC_SECRET\r\nline\n\n")} {
				h, s, p, token := policyFixture(t, from, data)
				old := append([]byte(nil), h.bodies[policyAttachmentID]...)
				prep, err := s.PlanAttachmentPolicy(context.Background(), p, token, uploadItemID, policyAttachmentID, 4, to)
				if err != nil || h.writes != 0 {
					t.Fatal("planning mutated", err)
				}
				if from == to {
					if prep.Plan != nil || prep.Result.Changed || prep.Result.Revision != 4 {
						t.Fatal("not a no-op")
					}
					continue
				}
				plan := *prep.Plan
				journal, _ := json.Marshal(plan)
				for _, secret := range []string{"SYNTHETIC_SECRET", "SYNTHETIC.pem", token, "contentKey", "plaintextSHA256"} {
					if bytes.Contains(journal, []byte(secret)) {
						t.Fatal("journal leaks")
					}
				}
				if bytes.Equal(old[:12], plan.Attachment.Ciphertext[:12]) || bytes.Equal(old, plan.Attachment.Ciphertext) {
					t.Fatal("encryption reused")
				}
				result, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan)
				if err != nil || !result.Changed || result.Revision != 5 || result.AgentPolicy != to || result.State != "ready" {
					t.Fatal("apply", err)
				}
				meta, plain, err := attachmentcrypto.Open(bytes.Repeat([]byte{8}, 32), plan.Attachment.Metadata, h.bodies[policyAttachmentID], plan.Attachment.SHA256,
					attachmentcrypto.Context{OrganizationID: p.OrganizationID, VaultID: archiveVault, ItemID: uploadItemID, AttachmentID: policyAttachmentID, Revision: 5})
				if err != nil || !bytes.Equal(plain, data) || meta.Filename != "SYNTHETIC.pem" || meta.MediaType != "application/pkcs8" || meta.AgentPolicy != to {
					t.Fatal("file changed", err)
				}
				if h.newFiles != 0 || h.newItems != 0 || h.items[uploadItemID].Revision != 8 {
					t.Fatal("identity/parent changed")
				}
				if _, err := s.DownloadAttachment(context.Background(), p, token, actionintent.AttachmentReference{ItemID: uploadItemID, AttachmentID: policyAttachmentID, Revision: 4}); err == nil {
					t.Fatal("old request accepted")
				}
				if _, err = s.DownloadAttachment(context.Background(), p, token, actionintent.AttachmentReference{ItemID: uploadItemID, AttachmentID: policyAttachmentID, Revision: 5}); err != nil {
					t.Fatal("current ciphertext unavailable", err)
				}
			}
		}
	}
}

func TestAttachmentPolicyResumeAfterLostReserveAndContentResponses(t *testing.T) {
	for _, stage := range []string{"reserve", "content"} {
		t.Run(stage, func(t *testing.T) {
			h, s, p, token := policyFixture(t, "reference_only", []byte("synthetic"))
			plan := policyPlan(t, s, p, token)
			if stage == "reserve" {
				h.failAfterReserve = true
			} else {
				s.http = &loseUploadResponse{next: h}
			}
			if _, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan); err == nil {
				t.Fatal("lost response not reported")
			}
			if stage == "reserve" && (h.files[policyAttachmentID].State != "awaiting_upload" || len(h.bodies[policyAttachmentID]) != 0) {
				t.Fatal("not an interrupted replacement")
			}
			for range 2 {
				if _, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan); err != nil {
					t.Fatal("resume", err)
				}
			}
			if h.uploadCalls != 1 || h.newFiles != 0 || h.files[policyAttachmentID].Revision != 5 || len(h.keys) != 2 {
				t.Fatal("duplicated update")
			}
			back, err := s.PlanAttachmentPolicy(context.Background(), p, token, uploadItemID, policyAttachmentID, 5, "reference_only")
			if err != nil || back.Plan == nil {
				t.Fatal(err)
			}
			if _, err = s.ApplyAttachmentPolicy(context.Background(), p, token, *back.Plan); err != nil {
				t.Fatal(err)
			}
			if _, err = s.ApplyAttachmentPolicy(context.Background(), p, token, plan); !errors.Is(err, ErrRestoreConflict) {
				t.Fatal("old journal accepted", err)
			}
			if h.files[policyAttachmentID].Revision != 6 {
				t.Fatal("revision rewound")
			}
		})
	}
}

func TestAttachmentPolicyRejectsInvalidJournalBeforeNetwork(t *testing.T) {
	mutations := map[string]func(*AttachmentPolicyPlan){
		"profile":       func(p *AttachmentPolicyPlan) { p.ProfileID = "other" },
		"server":        func(p *AttachmentPolicyPlan) { p.Server = "https://other.example" },
		"org":           func(p *AttachmentPolicyPlan) { p.OrganizationID += "X" },
		"vault":         func(p *AttachmentPolicyPlan) { p.VaultID += "X" },
		"revision":      func(p *AttachmentPolicyPlan) { p.BaseRevision++ },
		"zero revision": func(p *AttachmentPolicyPlan) { p.BaseRevision = 0 },
		"kind":          func(p *AttachmentPolicyPlan) { p.Kind = "attachment_upload" },
		"schema":        func(p *AttachmentPolicyPlan) { p.SchemaVersion++ },
		"base metadata": func(p *AttachmentPolicyPlan) { p.BaseMetadata[40] ^= 1 },
		"metadata":      func(p *AttachmentPolicyPlan) { p.Attachment.Metadata[40] ^= 1 },
		"ciphertext":    func(p *AttachmentPolicyPlan) { p.Attachment.Ciphertext[15] ^= 1 },
		"digest":        func(p *AttachmentPolicyPlan) { p.Attachment.SHA256 = strings.Repeat("0", 64) },
		"same keys":     func(p *AttachmentPolicyPlan) { p.Attachment.ReserveKey = p.Attachment.UploadKey },
		"key":           func(p *AttachmentPolicyPlan) { p.Attachment.UploadKey = "bad" },
	}
	for name, change := range mutations {
		t.Run(name, func(t *testing.T) {
			h, s, p, token := policyFixture(t, "reference_only", []byte("synthetic"))
			plan := policyPlan(t, s, p, token)
			change(&plan)
			s.http = noPolicyNetwork{t}
			if _, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan); !errors.Is(err, ErrAttachmentJournal) || h.writes != 0 {
				t.Fatal("bad journal", err)
			}
		})
	}
}

type noPolicyNetwork struct{ t *testing.T }

func (h noPolicyNetwork) Do(*http.Request) (*http.Response, error) {
	h.t.Fatal("unexpected network")
	return nil, io.ErrUnexpectedEOF
}

func TestAttachmentPolicyRejectsReplacementWithDifferentPlaintext(t *testing.T) {
	_, s, p, token := policyFixture(t, "reference_only", []byte("synthetic"))
	plan := policyPlan(t, s, p, token)
	meta, cipher, digest, err := attachmentcrypto.Seal(bytes.Repeat([]byte{8}, 32), []byte("different"), "SYNTHETIC.pem", "application/pkcs8", "approved_injection",
		attachmentcrypto.Context{OrganizationID: p.OrganizationID, VaultID: archiveVault, ItemID: uploadItemID, AttachmentID: policyAttachmentID, Revision: 5}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plan.Attachment.Metadata, plan.Attachment.Ciphertext, plan.Attachment.SHA256 = meta, cipher, digest
	s.http = noPolicyNetwork{t}
	if _, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan); !errors.Is(err, ErrAttachmentJournal) {
		t.Fatal("file not preserved", err)
	}
}

func TestAttachmentPolicyRejectsDeletedOrConcurrentlyChangedFile(t *testing.T) {
	for _, state := range []string{"deleted", "different", "unfinished", "stale"} {
		t.Run(state, func(t *testing.T) {
			h, s, p, token := policyFixture(t, "reference_only", []byte("synthetic"))
			plan := policyPlan(t, s, p, token)
			switch state {
			case "deleted":
				delete(h.files, policyAttachmentID)
			case "different":
				policyFile(t, h, p, 5, "never_agent", []byte("other"))
			case "unfinished":
				a := h.files[policyAttachmentID]
				a.State = "awaiting_upload"
				h.files[a.ID] = a
			case "stale":
				policyFile(t, h, p, 3, "reference_only", []byte("synthetic"))
			}
			if _, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan); !errors.Is(err, ErrRestoreConflict) || h.writes != 0 {
				t.Fatal("unsafe overwrite", err)
			}
		})
	}
}

type policyRace struct {
	next   *archiveHTTP
	change func()
	done   bool
}

func (h *policyRace) Do(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPut && !h.done {
		h.done = true
		h.change()
	}
	return h.next.Do(r)
}

func TestAttachmentPolicyCASRefusesRaceAndDeletedParent(t *testing.T) {
	for _, parent := range []bool{false, true} {
		h, s, p, token := policyFixture(t, "reference_only", []byte("synthetic"))
		plan := policyPlan(t, s, p, token)
		s.http = &policyRace{next: h, change: func() {
			if parent {
				delete(h.items, uploadItemID)
			} else {
				policyFile(t, h, p, 5, "never_agent", []byte("other"))
			}
		}}
		if _, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan); err == nil || h.uploadCalls != 0 {
			t.Fatal("race bypassed")
		}
	}
}

type cancelPolicyTransfer struct {
	next   *archiveHTTP
	cancel context.CancelFunc
}

func (h *cancelPolicyTransfer) Do(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	response, err := h.next.Do(r)
	if r.Method == http.MethodPut && !strings.HasSuffix(r.URL.Path, "/content") {
		h.cancel()
	}
	return response, err
}

func TestAttachmentPolicyCancellationPreservesResumableReplacement(t *testing.T) {
	h, s, p, token := policyFixture(t, "reference_only", []byte("SYNTHETIC\r\n\n"))
	plan := policyPlan(t, s, p, token)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.http = &cancelPolicyTransfer{next: h, cancel: cancel}
	if _, err := s.ApplyAttachmentPolicy(ctx, p, token, plan); err == nil {
		t.Fatal("interrupted transfer reported success")
	}
	if h.files[policyAttachmentID].State != "awaiting_upload" || h.uploadCalls != 0 {
		t.Fatal("not stopped before content write")
	}
	s.http = h
	result, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan)
	if err != nil || result.Revision != 5 || result.State != "ready" || h.uploadCalls != 1 || h.newFiles != 0 {
		t.Fatal("exact journal did not resume", err)
	}
}
