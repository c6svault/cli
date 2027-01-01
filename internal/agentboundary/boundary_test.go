package agentboundary

import (
	"reflect"
	"testing"
)

// This descriptor is test-only. These synthetic identity and reference labels
// are not a proposed public format, a native decision, or actual item values.
type fixtureDescriptor struct {
	operation, actor, account, item, field, destination string
	revision                                            uint64
}

// Neither dependency is available to inertComposition. The spy-only wrapper
// makes the absence of transport and legacy-owner effects explicit.
type fixtureTransport struct{ calls int }

func (f *fixtureTransport) deliver(fixtureDescriptor) { f.calls++ }

type legacyOwnerStoreSpy struct{ calls int }

func (s *legacyOwnerStoreSpy) lookup() { s.calls++ }

func dispatchFixture(d fixtureDescriptor, transport *fixtureTransport, owner *legacyOwnerStoreSpy) denial {
	result := (inertComposition{}).evaluate(classify(d.operation))
	if result.permitsDelivery() {
		// This deliberately unacceptable fixture branch is never reached,
		// including on unknown class values. No real transport/store exists.
		transport.deliver(d)
		owner.lookup()
	}
	return result
}

func TestExactOperationClassificationAndUniversalDenial(t *testing.T) {
	tests := []struct {
		label string
		class operationClass
		want  denial
	}{
		{"ordinary_single_field_injection", candidateSingleFieldInjection, denyUnqualified},
		{"metadata_discovery", deferredMetadata, denyUnqualified},
		{"attachment_injection", deferredAttachment, denyUnqualified},
		{"otp_code_injection", deferredOTPInjection, denyUnqualified},
		{"otp_code_read", deferredOTPRead, denyUnqualified},
		{"bounded_work_session", deferredWorkSession, denyUnqualified},
		{"otp_only_session", deferredWorkSession, denyUnqualified},
		{"owner_vault_connect", forbiddenOwnerAuthority, denyOwner},
		{"owner_vault_export", forbiddenOwnerAuthority, denyOwner},
		{"owner_vault_import", forbiddenOwnerAuthority, denyOwner},
		{"owner_vault_sync", forbiddenOwnerAuthority, denyOwner},
		{"owner_vault_mutation", forbiddenOwnerAuthority, denyOwner},
		{"owner_device_approval", forbiddenOwnerAuthority, denyOwner},
		{"owner_recovery", forbiddenOwnerAuthority, denyOwner},
		{"owner_session_adoption", forbiddenOwnerAuthority, denyOwner},
		{"local_vault_access", forbiddenOwnerAuthority, denyOwner},
		{"legacy_direct_read", forbiddenLegacyDirectRead, denyLegacy},
		{"legacy_otp_get", forbiddenLegacyDirectRead, denyLegacy},
		{"legacy_otp_policy", forbiddenLegacyDirectRead, denyLegacy},
		{"bulk_secret_read", forbiddenLegacyDirectRead, denyLegacy},
		{"legacy_mcp_item_resource", forbiddenLegacyDirectRead, denyLegacy},
		{"vault_root", forbiddenInternalMaterial, denyInternal},
		{"recovery_material", forbiddenInternalMaterial, denyInternal},
		{"internal_device_key", forbiddenInternalMaterial, denyInternal},
		{"internal_vault_key", forbiddenInternalMaterial, denyInternal},
		{"raw_otp_seed", forbiddenInternalMaterial, denyInternal},
		{"", unrecognized, denyUnknown},
		{"ORDINARY_SINGLE_FIELD_INJECTION", unrecognized, denyUnknown},
		{"ordinary_single_field_injection ", unrecognized, denyUnknown},
		{"ordinary_single_field_injection\x00", unrecognized, denyUnknown},
		{"ordinary_single_field_injection/owner", unrecognized, denyUnknown},
		{"future_version", unrecognized, denyUnknown},
	}
	d := fixtureDescriptor{actor: "fixture_agent", account: "fixture_account",
		item: "fixture_item", field: "fixture_field", revision: 1, destination: "FIXTURE_DESTINATION"}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			if got := classify(tt.label); got != tt.class {
				t.Fatal("class differs")
			}
			d.operation = tt.label
			transport, owner := &fixtureTransport{}, &legacyOwnerStoreSpy{}
			if got := dispatchFixture(d, transport, owner); got != tt.want || got.permitsDelivery() {
				t.Fatal("inert admission differs")
			}
			if transport.calls != 0 || owner.calls != 0 {
				t.Fatal("denial invoked a forbidden dependency")
			}
		})
	}
}

func TestAllNumericClassesAndDenialsNeverDeliver(t *testing.T) {
	for n := 0; n <= 255; n++ {
		if (inertComposition{}).evaluate(operationClass(n)).permitsDelivery() ||
			denial(n).permitsDelivery() {
			t.Fatal("unqualified numeric state permits protected delivery")
		}
	}
}

func TestInertCompositionHasNoDependencyFields(t *testing.T) {
	if reflect.TypeOf(inertComposition{}).NumField() != 0 {
		t.Fatal("unqualified composition acquired dependency custody")
	}
}
