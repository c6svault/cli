package teamrequest

import "bytes"

func putIdentity(w *writer, x Identity) {
	w.id(x.UserID)
	w.id(x.PersonalOrganizationID)
	w.id(x.PersonalVaultID)
	w.id(x.RecipientKeyID)
	w.uint(x.RecipientKeyGeneration)
	w.point(x.RecipientEncryptionPublicKey)
}
func readIdentity(r *reader) Identity {
	var x Identity
	x.UserID = r.id()
	x.PersonalOrganizationID = r.id()
	x.PersonalVaultID = r.id()
	x.RecipientKeyID = r.id()
	x.RecipientKeyGeneration = r.uint()
	x.RecipientEncryptionPublicKey = r.point()
	return x
}

func putAccount(w *writer, x Account) {
	putIdentity(w, x.Identity)
	w.uint(x.SecurityGeneration)
	w.digest(x.Q1Digest)
	w.digest(x.BundleDigest)
}
func readAccount(r *reader) Account {
	var x Account
	x.Identity = readIdentity(r)
	x.SecurityGeneration = r.uint()
	x.Q1Digest = r.digest()
	x.BundleDigest = r.digest()
	return x
}

func putDevice(w *writer, x Device) {
	w.id(x.DeviceID)
	w.id(x.AdmissionID)
	w.uint(x.AdmissionGeneration)
	w.point(x.SigningPublicKey)
}
func readDevice(r *reader) Device {
	var x Device
	x.DeviceID = r.id()
	x.AdmissionID = r.id()
	x.AdmissionGeneration = r.uint()
	x.SigningPublicKey = r.point()
	return x
}

func putAccess(w *writer, x Access) {
	w.id(x.MembershipID)
	w.uint(x.MembershipGeneration)
	w.id(x.AccessID)
	w.uint(x.AccessGeneration)
	w.role(x.Role)
}
func readAccess(r *reader) Access {
	var x Access
	x.MembershipID = r.id()
	x.MembershipGeneration = r.uint()
	x.AccessID = r.id()
	x.AccessGeneration = r.uint()
	x.Role = r.role()
	return x
}

func putResource(w *writer, x Resource) {
	if !validResource(x) {
		w.failed = true
		return
	}
	w.kind(x.Kind)
	w.id(x.ItemID)
	w.uint(x.ItemRevision)
	w.uint(x.ItemKeyWrapRevision)
	w.digest(x.ItemCiphertextDigest)
	w.id(x.ResourceID)
	w.zero(x.ResourceRevision)
	w.hex32(x.ContentDigest)
}
func readResource(r *reader) Resource {
	var x Resource
	x.Kind = r.kind()
	x.ItemID = r.id()
	x.ItemRevision = r.uint()
	x.ItemKeyWrapRevision = r.uint()
	x.ItemCiphertextDigest = r.digest()
	x.ResourceID = r.id()
	x.ResourceRevision = r.zero()
	x.ContentDigest = r.hex32()
	return x
}

func putCore(w *writer, x Core) {
	if !validCore(x) {
		w.failed = true
		return
	}
	w.origin(x.Origin)
	w.id(x.RequestID)
	putAccount(w, x.Requester)
	putDevice(w, x.Source)
	w.digest(x.SourceReadinessDigest)
	w.id(x.TeamOrganizationID)
	w.id(x.TeamVaultID)
	w.uint(x.Epoch)
	w.uint(x.VaultStateVersion)
	w.uint(x.ResourceGeneration)
	putAccess(w, x.RequesterAccess)
	w.uint(x.IssuedAt)
	w.uint(x.ExpiresAt)
	w.uint(x.ApprovalTTLSeconds)
	w.uint(x.ExecutionTTLSeconds)
	if w.count(len(x.Resources), 256, 1) {
		for _, entry := range x.Resources {
			putResource(w, entry)
		}
	}
}
func readCore(r *reader) Core {
	var x Core
	x.Origin = r.origin()
	x.RequestID = r.id()
	x.Requester = readAccount(r)
	x.Source = readDevice(r)
	x.SourceReadinessDigest = r.digest()
	x.TeamOrganizationID = r.id()
	x.TeamVaultID = r.id()
	x.Epoch = r.uint()
	x.VaultStateVersion = r.uint()
	x.ResourceGeneration = r.uint()
	x.RequesterAccess = readAccess(r)
	x.IssuedAt = r.uint()
	x.ExpiresAt = r.uint()
	x.ApprovalTTLSeconds = r.uint()
	x.ExecutionTTLSeconds = r.uint()
	for count := r.count(256, 1); count > 0 && !r.failed; count-- {
		x.Resources = append(x.Resources, readResource(r))
	}
	return x
}

func putProjection(w *writer, x Projection) {
	putCore(w, x.Core)
	w.digest(x.IntentCommitment)
}
func readProjection(r *reader) Projection {
	var x Projection
	x.Core = readCore(r)
	x.IntentCommitment = r.digest()
	return x
}

func putUse(w *writer, x Use) {
	if !validUse(x) {
		w.failed = true
		return
	}
	w.zero(x.ResourceIndex)
	w.environment(x.Environment)
	w.use(x.Use)
}
func readUse(r *reader) Use {
	var x Use
	x.ResourceIndex = r.zero()
	x.Environment = r.environment()
	x.Use = r.use()
	return x
}

func putIntent(w *writer, x Intent) {
	if !validIntent(x) {
		w.failed = true
		return
	}
	putCore(w, x.Binding)
	w.digest(x.CommitmentSalt)
	w.summary(x.Summary)
	w.path(x.Executable)
	if w.count(len(x.Arguments), 256, 0) {
		for _, entry := range x.Arguments {
			w.argument(entry)
		}
	}
	w.cwd(x.WorkingDirectory)
	if w.count(len(x.Uses), 512, 1) {
		for _, entry := range x.Uses {
			putUse(w, entry)
		}
	}
}
func readIntent(r *reader) Intent {
	var x Intent
	x.Binding = readCore(r)
	x.CommitmentSalt = r.digest()
	x.Summary = r.summary()
	x.Executable = r.path()
	for count := r.count(256, 0); count > 0 && !r.failed; count-- {
		x.Arguments = append(x.Arguments, r.argument())
	}
	x.WorkingDirectory = r.cwd()
	for count := r.count(512, 1); count > 0 && !r.failed; count-- {
		x.Uses = append(x.Uses, readUse(r))
	}
	return x
}

func putEnvelope(w *writer, x Envelope) {
	if !validEnvelope(x) {
		w.failed = true
		return
	}
	w.projectionBytes(x.Projection)
	w.nonce(x.Nonce)
	w.ciphertext(x.Ciphertext)
}
func readEnvelope(r *reader) Envelope {
	var x Envelope
	x.Projection = r.projectionBytes()
	x.Nonce = r.nonce()
	x.Ciphertext = r.ciphertext()
	return x
}

func putRecipient(w *writer, x Recipient) {
	putAccount(w, x.Account)
	putAccess(w, x.Access)
}
func readRecipient(r *reader) Recipient {
	var x Recipient
	x.Account = readAccount(r)
	x.Access = readAccess(r)
	return x
}

func putAudience(w *writer, x Audience) {
	if !validAudience(x) {
		w.failed = true
		return
	}
	w.origin(x.Origin)
	w.id(x.RequestID)
	w.digest(x.EnvelopeDigest)
	w.id(x.TeamOrganizationID)
	w.id(x.TeamVaultID)
	w.uint(x.Sequence)
	w.hex32(x.PredecessorDigest)
	w.uint(x.AudienceGeneration)
	w.authorKind(x.AuthorKind)
	putAccount(w, x.Author)
	putDevice(w, x.Device)
	if w.count(len(x.Recipients), 128, 1) {
		for _, entry := range x.Recipients {
			putRecipient(w, entry)
		}
	}
}
func readAudience(r *reader) Audience {
	var x Audience
	x.Origin = r.origin()
	x.RequestID = r.id()
	x.EnvelopeDigest = r.digest()
	x.TeamOrganizationID = r.id()
	x.TeamVaultID = r.id()
	x.Sequence = r.uint()
	x.PredecessorDigest = r.hex32()
	x.AudienceGeneration = r.uint()
	x.AuthorKind = r.authorKind()
	x.Author = readAccount(r)
	x.Device = readDevice(r)
	for count := r.count(128, 1); count > 0 && !r.failed; count-- {
		x.Recipients = append(x.Recipients, readRecipient(r))
	}
	return x
}

func putWrap(w *writer, x Wrap) {
	w.point(x.EphemeralPublicKey)
	w.nonce(x.Nonce)
	w.ct48(x.Ciphertext)
}
func readWrap(r *reader) Wrap {
	var x Wrap
	x.EphemeralPublicKey = r.point()
	x.Nonce = r.nonce()
	x.Ciphertext = r.ct48()
	return x
}

func putDistribution(w *writer, x Distribution) {
	if !validDistribution(x) {
		w.failed = true
		return
	}
	putAudience(w, x.Audience)
	if w.count(len(x.Wraps), 128, 1) {
		for _, entry := range x.Wraps {
			putWrap(w, entry)
		}
	}
}
func readDistribution(r *reader) Distribution {
	var x Distribution
	x.Audience = readAudience(r)
	for count := r.count(128, 1); count > 0 && !r.failed; count-- {
		x.Wraps = append(x.Wraps, readWrap(r))
	}
	return x
}

func putCreation(w *writer, x Creation) {
	if !validCreation(x) {
		w.failed = true
		return
	}
	w.envelopeBytes(x.Envelope)
	w.distributionBytes(x.Distribution)
}
func readCreation(r *reader) Creation {
	var x Creation
	x.Envelope = r.envelopeBytes()
	x.Distribution = r.distributionBytes()
	return x
}

// EncodeProjection validates and returns exact RFC0016 candidate bytes.
func EncodeProjection(x Projection) ([]byte, error) {
	w := newWriter(65536)
	w.raw(prefix("projection"))
	putProjection(w, x)
	return w.result()
}

// ParseProjection rejects unknown versions, malformed fields, and suffix bytes.
// Returned byte slices are owned copies; parsing grants no authority.
func ParseProjection(data []byte) (Projection, error) {
	var zero Projection
	r := newReader(data, 65536)
	r.prefix(prefix("projection"))
	x := readProjection(r)
	if r.failed || r.offset != len(data) {
		return zero, ErrInvalid
	}
	canonical, err := EncodeProjection(x)
	if err != nil || !bytes.Equal(canonical, data) {
		return zero, ErrInvalid
	}
	return x, nil
}

// EncodeIntent validates and returns exact RFC0016 candidate bytes.
func EncodeIntent(x Intent) ([]byte, error) {
	w := newWriter(131072)
	w.raw(prefix("intent"))
	putIntent(w, x)
	return w.result()
}

// ParseIntent rejects unknown versions, malformed fields, and suffix bytes.
// Returned byte slices are owned copies; parsing grants no authority.
func ParseIntent(data []byte) (Intent, error) {
	var zero Intent
	r := newReader(data, 131072)
	r.prefix(prefix("intent"))
	x := readIntent(r)
	if r.failed || r.offset != len(data) {
		return zero, ErrInvalid
	}
	canonical, err := EncodeIntent(x)
	if err != nil || !bytes.Equal(canonical, data) {
		return zero, ErrInvalid
	}
	return x, nil
}

// EncodeEnvelope validates and returns exact RFC0016 candidate bytes.
func EncodeEnvelope(x Envelope) ([]byte, error) {
	w := newWriter(196608)
	w.raw(prefix("envelope"))
	putEnvelope(w, x)
	return w.result()
}

// ParseEnvelope rejects unknown versions, malformed fields, and suffix bytes.
// Returned byte slices are owned copies; parsing grants no authority.
func ParseEnvelope(data []byte) (Envelope, error) {
	var zero Envelope
	r := newReader(data, 196608)
	r.prefix(prefix("envelope"))
	x := readEnvelope(r)
	if r.failed || r.offset != len(data) {
		return zero, ErrInvalid
	}
	canonical, err := EncodeEnvelope(x)
	if err != nil || !bytes.Equal(canonical, data) {
		return zero, ErrInvalid
	}
	return x, nil
}

// EncodeAudience validates and returns exact RFC0016 candidate bytes.
func EncodeAudience(x Audience) ([]byte, error) {
	w := newWriter(524288)
	w.raw(prefix("audience"))
	putAudience(w, x)
	return w.result()
}

// ParseAudience rejects unknown versions, malformed fields, and suffix bytes.
// Returned byte slices are owned copies; parsing grants no authority.
func ParseAudience(data []byte) (Audience, error) {
	var zero Audience
	r := newReader(data, 524288)
	r.prefix(prefix("audience"))
	x := readAudience(r)
	if r.failed || r.offset != len(data) {
		return zero, ErrInvalid
	}
	canonical, err := EncodeAudience(x)
	if err != nil || !bytes.Equal(canonical, data) {
		return zero, ErrInvalid
	}
	return x, nil
}

// EncodeDistribution validates and returns exact RFC0016 candidate bytes.
func EncodeDistribution(x Distribution) ([]byte, error) {
	w := newWriter(524288)
	w.raw(prefix("distribution"))
	putDistribution(w, x)
	return w.result()
}

// ParseDistribution rejects unknown versions, malformed fields, and suffix bytes.
// Returned byte slices are owned copies; parsing grants no authority.
func ParseDistribution(data []byte) (Distribution, error) {
	var zero Distribution
	r := newReader(data, 524288)
	r.prefix(prefix("distribution"))
	x := readDistribution(r)
	if r.failed || r.offset != len(data) {
		return zero, ErrInvalid
	}
	canonical, err := EncodeDistribution(x)
	if err != nil || !bytes.Equal(canonical, data) {
		return zero, ErrInvalid
	}
	return x, nil
}

// EncodeCreation validates and returns exact RFC0016 candidate bytes.
func EncodeCreation(x Creation) ([]byte, error) {
	w := newWriter(786432)
	w.raw(prefix("creation"))
	putCreation(w, x)
	return w.result()
}

// ParseCreation rejects unknown versions, malformed fields, and suffix bytes.
// Returned byte slices are owned copies; parsing grants no authority.
func ParseCreation(data []byte) (Creation, error) {
	var zero Creation
	r := newReader(data, 786432)
	r.prefix(prefix("creation"))
	x := readCreation(r)
	if r.failed || r.offset != len(data) {
		return zero, ErrInvalid
	}
	canonical, err := EncodeCreation(x)
	if err != nil || !bytes.Equal(canonical, data) {
		return zero, ErrInvalid
	}
	return x, nil
}
