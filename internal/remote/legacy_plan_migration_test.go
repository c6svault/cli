package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/endpointpolicy"
)

func TestLegacyRestorePlanResumesWithCurrentService(t *testing.T) {
	h := newArchiveHTTP()
	s, p, token := archiveServiceFixture(t, h)
	p.Server = endpointpolicy.Identity
	p.ServiceID = endpointpolicy.ProductionServiceID
	backup := archiveBackupFixture()
	digest := strings.Repeat("cd", 32)
	plan, err := s.PlanRestore(p, backup, digest)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Server != endpointpolicy.Identity {
		t.Fatal("new plan retained legacy service")
	}
	plan.Server = endpointpolicy.LegacyIdentity
	original, _ := json.Marshal(plan)
	if _, err := s.CheckRestore(context.Background(), p, token, backup, digest, plan); err != nil {
		t.Fatal("legacy preview rejected", err)
	}
	if _, err := s.ApplyRestore(context.Background(), p, token, backup, digest, plan); err != nil {
		t.Fatal("legacy resume rejected", err)
	}
	after, _ := json.Marshal(plan)
	if !bytes.Equal(original, after) || h.newItems != 1 || h.newFiles != 1 {
		t.Fatal("legacy plan or destination changed")
	}
}

func TestLegacyAttachmentUploadPlanPreservesCiphertext(t *testing.T) {
	h := newArchiveHTTP()
	h.items[uploadItemID] = encryptedItem{ID: uploadItemID, VaultID: archiveVault, Revision: 8}
	s, p, token := archiveServiceFixture(t, h)
	p.Server = endpointpolicy.Identity
	p.ServiceID = endpointpolicy.ProductionServiceID
	plan, err := s.PlanAttachmentUpload(p, uploadItemID, "DEMO PREVIEW.bin", "application/octet-stream", "never_agent", []byte("DEMO PREVIEW"))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Server != endpointpolicy.Identity {
		t.Fatal("new plan retained legacy service")
	}
	plan.Server = endpointpolicy.LegacyIdentity
	original, _ := json.Marshal(plan)
	if _, err := s.ApplyAttachmentUpload(context.Background(), p, token, plan); err != nil {
		t.Fatal("legacy resume rejected", err)
	}
	after, _ := json.Marshal(plan)
	if !bytes.Equal(original, after) || !bytes.Equal(h.bodies[plan.Attachment.ID], plan.Attachment.Ciphertext) || h.newFiles != 1 {
		t.Fatal("legacy ciphertext or plan changed")
	}
}

func TestLegacyAttachmentPolicyPlanPreservesCiphertext(t *testing.T) {
	h, s, p, token := policyFixture(t, "never_agent", []byte("DEMO PREVIEW"))
	p.Server = endpointpolicy.Identity
	p.ServiceID = endpointpolicy.ProductionServiceID
	plan := policyPlan(t, s, p, token)
	if plan.Server != endpointpolicy.Identity {
		t.Fatal("new plan retained legacy service")
	}
	plan.Server = endpointpolicy.LegacyIdentity
	original, _ := json.Marshal(plan)
	if _, err := s.ApplyAttachmentPolicy(context.Background(), p, token, plan); err != nil {
		t.Fatal("legacy resume rejected", err)
	}
	after, _ := json.Marshal(plan)
	if !bytes.Equal(original, after) || !bytes.Equal(h.bodies[plan.Attachment.ID], plan.Attachment.Ciphertext) || h.newFiles != 0 {
		t.Fatal("legacy ciphertext or plan changed")
	}
}
