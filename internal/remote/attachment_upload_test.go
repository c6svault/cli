package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/attachmentcrypto"
)

const uploadItemID = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"

type loseUploadResponse struct {
	next   HTTPClient
	failed bool
}

func (h *loseUploadResponse) Do(r *http.Request) (*http.Response, error) {
	res, err := h.next.Do(r)
	if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/content") && !h.failed && err == nil {
		h.failed = true
		res.Body.Close()
		return nil, io.ErrUnexpectedEOF
	}
	return res, err
}

func TestAttachmentUploadPreservesBytesAndPolicyWithoutParentMutation(t *testing.T) {
	for _, policy := range []string{"reference_only", "approved_injection", "never_agent"} {
		for _, data := range [][]byte{nil, {0, 255, 10, 13}, []byte("SYNTHETIC_PRIVATE_FILE\r\nsecond\n\n")} {
			h := newArchiveHTTP()
			h.items[uploadItemID] = encryptedItem{ID: uploadItemID, VaultID: archiveVault, Revision: 8}
			s, p, token := archiveServiceFixture(t, h)
			plan, err := s.PlanAttachmentUpload(p, uploadItemID, "synthetic.pem", "application/octet-stream", policy, data)
			if err != nil || h.writes != 0 {
				t.Fatal("plan", err)
			}
			journal, _ := json.Marshal(plan)
			for _, sensitive := range []string{"synthetic.pem", "SYNTHETIC_PRIVATE_FILE", token, "contentKey", "plaintextSha256"} {
				if bytes.Contains(journal, []byte(sensitive)) {
					t.Fatal("journal leaked protected data")
				}
			}
			result, err := s.ApplyAttachmentUpload(context.Background(), p, token, plan)
			if err != nil || result.State != "ready" || result.AgentPolicy != policy || result.PlaintextLength != len(data) {
				t.Fatal("apply", result, err)
			}
			meta, plain, err := attachmentcrypto.Open(bytes.Repeat([]byte{8}, 32), plan.Attachment.Metadata, h.bodies[plan.Attachment.ID], plan.Attachment.SHA256,
				attachmentcrypto.Context{OrganizationID: p.OrganizationID, VaultID: archiveVault, ItemID: uploadItemID, AttachmentID: plan.Attachment.ID, Revision: 1})
			if err != nil || !bytes.Equal(plain, data) || meta.AgentPolicy != policy {
				t.Fatal("lossy upload", err)
			}
			if h.items[uploadItemID].Revision != 8 || h.newItems != 0 || h.newFiles != 1 {
				t.Fatal("parent mutated")
			}
		}
	}
}

func TestAttachmentUploadLostResponsesResumeExactFile(t *testing.T) {
	for _, stage := range []string{"reserve", "content"} {
		t.Run(stage, func(t *testing.T) {
			h := newArchiveHTTP()
			h.items[uploadItemID] = encryptedItem{ID: uploadItemID, VaultID: archiveVault, Revision: 3}
			var transport HTTPClient = h
			if stage == "reserve" {
				h.failAfterReserve = true
			} else {
				transport = &loseUploadResponse{next: h}
			}
			s, p, token := archiveServiceFixture(t, transport)
			plan, err := s.PlanAttachmentUpload(p, uploadItemID, "test.bin", "application/octet-stream", "reference_only", []byte("synthetic"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.ApplyAttachmentUpload(context.Background(), p, token, plan); err == nil {
				t.Fatal("expected lost response")
			}
			for range 2 {
				if _, err = s.ApplyAttachmentUpload(context.Background(), p, token, plan); err != nil {
					t.Fatal("resume", err)
				}
			}
			if h.newFiles != 1 || h.uploadCalls != 1 || h.newItems != 0 || len(h.keys) != 2 {
				t.Fatal("retry duplicated data")
			}
		})
	}
}

func TestAttachmentUploadRejectsTamperedOrWrongDestinationJournalBeforeNetwork(t *testing.T) {
	mutations := map[string]func(*AttachmentUploadPlan){
		"profile":      func(p *AttachmentUploadPlan) { p.ProfileID = "other" },
		"server":       func(p *AttachmentUploadPlan) { p.Server = "https://other.example" },
		"organization": func(p *AttachmentUploadPlan) { p.OrganizationID = "org_01ARZ3NDEKTSV4RRFFQ69G5FAVX" },
		"vault":        func(p *AttachmentUploadPlan) { p.VaultID = "vlt_01ARZ3NDEKTSV4RRFFQ69G5FAW" },
		"item":         func(p *AttachmentUploadPlan) { p.Attachment.ItemID = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAW" },
		"id":           func(p *AttachmentUploadPlan) { p.Attachment.ID = "att_01ARZ3NDEKTSV4RRFFQ69G5FAW" },
		"schema":       func(p *AttachmentUploadPlan) { p.SchemaVersion = 2 },
		"key":          func(p *AttachmentUploadPlan) { p.Attachment.ReserveKey = p.Attachment.UploadKey },
		"key encoding": func(p *AttachmentUploadPlan) { p.Attachment.UploadKey = "bad" },
		"ciphertext":   func(p *AttachmentUploadPlan) { p.Attachment.Ciphertext[12] ^= 1 },
		"metadata":     func(p *AttachmentUploadPlan) { p.Attachment.Metadata[len(p.Attachment.Metadata)-1] ^= 1 },
		"digest":       func(p *AttachmentUploadPlan) { p.Attachment.SHA256 = strings.Repeat("0", 64) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			h := newArchiveHTTP()
			s, p, token := archiveServiceFixture(t, h)
			plan, err := s.PlanAttachmentUpload(p, uploadItemID, "test.bin", "application/octet-stream", "reference_only", []byte("synthetic"))
			if err != nil {
				t.Fatal(err)
			}
			mutate(&plan)
			if _, err = s.ApplyAttachmentUpload(context.Background(), p, token, plan); !errors.Is(err, ErrAttachmentJournal) || h.writes != 0 || h.listCalls != 0 {
				t.Fatal("unsafe journal", err)
			}
		})
	}
}

func TestAttachmentUploadDoesNotResurrectDeletedFileOrParent(t *testing.T) {
	for _, which := range []string{"parent", "attachment"} {
		t.Run(which, func(t *testing.T) {
			h := newArchiveHTTP()
			h.items[uploadItemID] = encryptedItem{ID: uploadItemID, VaultID: archiveVault, Revision: 1}
			s, p, token := archiveServiceFixture(t, h)
			plan, _ := s.PlanAttachmentUpload(p, uploadItemID, "test.bin", "application/octet-stream", "reference_only", nil)
			if which == "parent" {
				delete(h.items, uploadItemID)
			} else {
				if _, err := s.ApplyAttachmentUpload(context.Background(), p, token, plan); err != nil {
					t.Fatal(err)
				}
				stored := h.files[plan.Attachment.ID]
				stored.State = "deleted"
				stored.Revision++
				h.files[stored.ID] = stored
			}
			before := h.uploadCalls
			if _, err := s.ApplyAttachmentUpload(context.Background(), p, token, plan); err == nil || h.uploadCalls != before {
				t.Fatal("resurrected")
			}
		})
	}
}

func TestAttachmentUploadValidationAndMaximumSize(t *testing.T) {
	h := newArchiveHTTP()
	s, p, _ := archiveServiceFixture(t, h)
	for _, name := range []string{"", "..", "a/b", "a\\b", "a:b", "a\nb", "a\x1bb", strings.Repeat("x", 256)} {
		if _, err := s.PlanAttachmentUpload(p, uploadItemID, name, "application/octet-stream", "reference_only", nil); err == nil {
			t.Fatal("invalid name")
		}
	}
	for _, media := range []string{"", "text", "text/plain\r\nX: y"} {
		if ValidateAttachmentUploadInput(uploadItemID, "a", media, "reference_only") {
			t.Fatal("invalid media")
		}
	}
	data := make([]byte, attachmentcrypto.MaximumCiphertextBytes-28)
	if _, err := s.PlanAttachmentUpload(p, uploadItemID, "a", "application/octet-stream", "never_agent", data); err != nil {
		t.Fatal("maximum rejected", err)
	}
	if _, err := s.PlanAttachmentUpload(p, uploadItemID, "a", "application/octet-stream", "never_agent", append(data, 0)); err == nil {
		t.Fatal("oversized accepted")
	}
}
