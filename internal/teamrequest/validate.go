package teamrequest

import (
	"bytes"
	"math"
	"strings"
)

func validResource(x Resource) bool {
	switch x.Kind {
	case ResourceField:
		return x.ResourceRevision == 0 && len(x.ContentDigest) == 32 && !nonzero(x.ContentDigest)
	case ResourceAttachment:
		return positive(x.ResourceRevision) && nonzero(x.ContentDigest)
	}
	return false
}
func validCore(x Core) bool {
	if x.Requester.Identity.PersonalOrganizationID == x.TeamOrganizationID || !positive(x.IssuedAt) || !positive(x.ExpiresAt) || !positive(x.ApprovalTTLSeconds) || x.ApprovalTTLSeconds > 86400 || !positive(x.ExecutionTTLSeconds) || x.ExecutionTTLSeconds > 86400 || x.ExpiresAt <= x.IssuedAt || x.ExpiresAt-x.IssuedAt != x.ApprovalTTLSeconds || len(x.Resources) < 1 || len(x.Resources) > 256 {
		return false
	}
	type resourceKey struct {
		kind           byte
		item, resource string
	}
	type itemValue struct {
		revision, wrap uint64
		digest         string
	}
	seen := make(map[resourceKey]bool, len(x.Resources))
	items := make(map[string]itemValue, len(x.Resources))
	for _, r := range x.Resources {
		key := resourceKey{r.Kind, r.ItemID, r.ResourceID}
		if seen[key] {
			return false
		}
		seen[key] = true
		v := itemValue{r.ItemRevision, r.ItemKeyWrapRevision, string(r.ItemCiphertextDigest)}
		if old, ok := items[r.ItemID]; ok && old != v {
			return false
		}
		items[r.ItemID] = v
	}
	return true
}
func validUse(x Use) bool { return environmentPattern.MatchString(x.Environment) }
func validIntent(x Intent) bool {
	if !absolutePath(x.Executable) || (x.WorkingDirectory != "" && !absolutePath(x.WorkingDirectory)) || len(x.Binding.Resources) < 1 || len(x.Binding.Resources) > 256 || len(x.Uses) < 1 || len(x.Uses) > 512 || len(x.Arguments) > 256 {
		return false
	}
	destinations := make(map[string]bool, len(x.Uses))
	used := make(map[uint64]bool, len(x.Binding.Resources))
	for _, u := range x.Uses {
		if u.ResourceIndex >= uint64(len(x.Binding.Resources)) || destinations[u.Environment] {
			return false
		}
		r := x.Binding.Resources[u.ResourceIndex]
		if (r.Kind == ResourceField && (u.Use != UseFieldValue && u.Use != UseDerivedTOTP)) || (r.Kind == ResourceAttachment && u.Use != UseAttachmentPrivateFile) {
			return false
		}
		destinations[u.Environment] = true
		used[u.ResourceIndex] = true
	}
	return len(used) == len(x.Binding.Resources)
}
func validEnvelope(x Envelope) bool {
	_, e := ParseProjection(x.Projection)
	return e == nil && len(x.Ciphertext) >= 16 && len(x.Ciphertext) <= MaxIntentBytes+16
}
func idOrder(s string) []byte { w := newWriter(130); w.id(s); b, _ := w.result(); return b }
func validAudience(x Audience) bool {
	if !positive(x.Sequence) || len(x.PredecessorDigest) != 32 || len(x.Recipients) < 1 || len(x.Recipients) > 128 {
		return false
	}
	if (x.Sequence == 1 && nonzero(x.PredecessorDigest)) || (x.Sequence > 1 && !nonzero(x.PredecessorDigest)) {
		return false
	}
	var last []byte
	for _, r := range x.Recipients {
		b := idOrder(r.Account.Identity.UserID)
		if len(b) == 0 || (last != nil && bytes.Compare(last, b) >= 0) {
			return false
		}
		last = b
	}
	return true
}
func validDistribution(x Distribution) bool {
	if len(x.Wraps) != len(x.Audience.Recipients) || len(x.Wraps) < 1 || len(x.Wraps) > 128 {
		return false
	}
	seen := make(map[string]bool, len(x.Wraps))
	for _, w := range x.Wraps {
		k := string(w.EphemeralPublicKey)
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func sameAccount(a, b Account) bool {
	wa, wb := newWriter(4096), newWriter(4096)
	putAccount(wa, a)
	putAccount(wb, b)
	x, e := wa.result()
	y, f := wb.result()
	return e == nil && f == nil && bytes.Equal(x, y)
}
func sameDevice(a, b Device) bool {
	wa, wb := newWriter(4096), newWriter(4096)
	putDevice(wa, a)
	putDevice(wb, b)
	x, e := wa.result()
	y, f := wb.result()
	return e == nil && f == nil && bytes.Equal(x, y)
}
func sameAccess(a, b Access) bool { return a == b }
func coreBytes(c Core) ([]byte, error) {
	w := newWriter(MaxProjectionBytes)
	putCore(w, c)
	return w.result()
}
func audienceRelationship(a Audience, envelope []byte, initial bool) bool {
	e, err := ParseEnvelope(envelope)
	if err != nil {
		return false
	}
	p, err := ParseProjection(e.Projection)
	if err != nil {
		return false
	}
	if !bytes.Equal(a.EnvelopeDigest, digest(envelope)) || a.Origin != p.Origin || a.RequestID != p.RequestID || a.TeamOrganizationID != p.TeamOrganizationID || a.TeamVaultID != p.TeamVaultID {
		return false
	}
	count := 0
	var owner Recipient
	for _, r := range a.Recipients {
		if r.Account.Identity.PersonalOrganizationID == p.TeamOrganizationID {
			return false
		}
		if r.Account.Identity.UserID == p.Requester.Identity.UserID {
			owner = r
			count++
		} else if r.Access.Role != RoleManage {
			return false
		}
	}
	if count != 1 || owner.Account.Identity.PersonalOrganizationID != p.Requester.Identity.PersonalOrganizationID || owner.Account.Identity.PersonalVaultID != p.Requester.Identity.PersonalVaultID {
		return false
	}
	if a.Sequence == 1 || initial {
		if a.Sequence != 1 || a.AuthorKind != AuthorRequester || !sameAccount(owner.Account, p.Requester) || !sameAccount(a.Author, p.Requester) || !sameDevice(a.Device, p.Source) || !sameAccess(owner.Access, p.RequesterAccess) {
			return false
		}
	}
	if a.AuthorKind == AuthorRequester {
		return sameAccount(a.Author, owner.Account)
	}
	if a.AuthorKind != AuthorCurrentManager {
		return false
	}
	for _, r := range a.Recipients {
		if sameAccount(r.Account, a.Author) && r.Access.Role == RoleManage {
			return true
		}
	}
	return false
}
func validCreation(x Creation) bool {
	if len(x.Envelope) > MaxEnvelopeBytes || len(x.Distribution) > MaxDistributionBytes {
		return false
	}
	w, e := ParseDistribution(x.Distribution)
	return e == nil && audienceRelationship(w.Audience, x.Envelope, true)
}

// ValidateCreateTime is a pure predicate, not clock admission or a transaction.
// now must be independently trusted; final rollback/fence checks remain mandatory.
func ValidateCreateTime(p Projection, now uint64) error {
	if _, e := EncodeProjection(p); e != nil || !positive(now) {
		return ErrInvalid
	}
	if now >= p.ExpiresAt || (p.IssuedAt > now && p.IssuedAt-now > 30) || (now > p.IssuedAt && now-p.IssuedAt > 60) {
		return ErrInvalid
	}
	return nil
}

// ValidateDistributionSuccessor checks the local byte-chain relationship only.
// Durable current-head CAS, roster/key admission and current authority are separate.
func ValidateDistributionSuccessor(previous, next []byte) error {
	a, e := ParseDistribution(previous)
	b, f := ParseDistribution(next)
	if e != nil || f != nil {
		return ErrInvalid
	}
	x, y := a.Audience, b.Audience
	if x.Sequence == math.MaxInt64 || y.Sequence != x.Sequence+1 || !bytes.Equal(y.PredecessorDigest, digest(previous)) || y.AudienceGeneration < x.AudienceGeneration || x.Origin != y.Origin || x.RequestID != y.RequestID || x.TeamOrganizationID != y.TeamOrganizationID || x.TeamVaultID != y.TeamVaultID || !bytes.Equal(x.EnvelopeDigest, y.EnvelopeDigest) {
		return ErrInvalid
	}
	return nil
}

// ValidateWindowsDestinations supplies the additional case-insensitive collision
// check. It does not establish Windows source admission or executable policy.
func ValidateWindowsDestinations(intent Intent) error {
	if _, e := EncodeIntent(intent); e != nil {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, u := range intent.Uses {
		n := strings.ToUpper(u.Environment)
		if seen[n] {
			return ErrInvalid
		}
		seen[n] = true
	}
	return nil
}
