// Package agentboundary is an inert, unqualified design boundary. Nothing in
// this package is a CLI command, capability advertisement, wire format,
// credential, authorization mechanism, cryptographic primitive, or transport.
package agentboundary

// These labels are internal fixture classifications, not command names or API
// operation identifiers. No new mode can grant a protected operation yet.
type operationClass uint8

const (
	unrecognized operationClass = iota
	candidateSingleFieldInjection
	deferredMetadata
	deferredAttachment
	deferredOTPInjection
	deferredOTPRead
	deferredWorkSession
	forbiddenOwnerAuthority
	forbiddenLegacyDirectRead
	forbiddenInternalMaterial
)

// classify is intentionally exact and closed. In particular, alternate input
// spellings, extensions, and unknown future modes are not normalized into a
// candidate operation.
func classify(label string) operationClass {
	switch label {
	case "ordinary_single_field_injection":
		return candidateSingleFieldInjection
	case "metadata_discovery":
		return deferredMetadata
	case "attachment_injection":
		return deferredAttachment
	case "otp_code_injection":
		return deferredOTPInjection
	case "otp_code_read":
		return deferredOTPRead
	case "bounded_work_session", "otp_only_session":
		return deferredWorkSession
	case "owner_vault_connect", "owner_vault_export", "owner_vault_import",
		"owner_vault_sync", "owner_vault_mutation", "owner_device_approval",
		"owner_recovery", "owner_session_adoption", "local_vault_access":
		return forbiddenOwnerAuthority
	case "legacy_direct_read", "legacy_otp_get", "legacy_otp_policy",
		"bulk_secret_read", "legacy_mcp_item_resource":
		return forbiddenLegacyDirectRead
	case "vault_root", "recovery_material", "internal_device_key",
		"internal_vault_key", "raw_otp_seed":
		return forbiddenInternalMaterial
	default:
		return unrecognized
	}
}

// denial is a reason, never a permission or a future capability marker.
type denial uint8

const (
	denyUnknown denial = iota
	denyUnqualified
	denyOwner
	denyLegacy
	denyInternal
)

// inertComposition has no dependencies, credential stores, transport, mutable
// policy, or execution capability. Even the proposed first synthetic operation
// must fail until separate admission and delivery contracts are accepted.
type inertComposition struct{}

func (inertComposition) evaluate(class operationClass) denial {
	switch class {
	case candidateSingleFieldInjection, deferredMetadata, deferredAttachment,
		deferredOTPInjection, deferredOTPRead, deferredWorkSession:
		return denyUnqualified
	case forbiddenOwnerAuthority:
		return denyOwner
	case forbiddenLegacyDirectRead:
		return denyLegacy
	case forbiddenInternalMaterial:
		return denyInternal
	default:
		return denyUnknown
	}
}

// The inert boundary has no success case. Even an unknown numeric denial can
// never become delivery permission.
func (denial) permitsDelivery() bool { return false }
