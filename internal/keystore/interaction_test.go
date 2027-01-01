package keystore

import (
	"errors"
	"testing"
)

func TestHeadlessInteractionSuppressedAndRestored(t *testing.T) {
	for _, initiallyAllowed := range []bool{false, true} {
		t.Run(map[bool]string{false: "already-disabled", true: "restore-enabled"}[initiallyAllowed], func(t *testing.T) {
			allowed, sets := initiallyAllowed, 0
			restore, err := prepareStoreAccess("read", Diagnostic{State: "unlocked", SessionKnown: true}, interactionControl{
				get: func() (bool, int32) { return allowed, 0 },
				set: func(v bool) int32 { allowed = v; sets++; return 0 },
			})
			if err != nil || allowed {
				t.Fatal("headless operation could request UI")
			}
			// The caller uses defer, so both successful and failed item operations
			// restore exactly the prior process setting, never force-enable it.
			if err := restore(); err != nil || allowed != initiallyAllowed {
				t.Fatal("prior interaction state not restored")
			}
			want := 0
			if initiallyAllowed {
				want = 2
			}
			if sets != want {
				t.Fatalf("changed policy %d times, want %d", sets, want)
			}
		})
	}
}

func TestInteractionPolicyDoesNotTouchKnownGraphicalSessions(t *testing.T) {
	for _, d := range []Diagnostic{{State: "locked", SessionKnown: true, GraphicalAccess: true}, {State: "unlocked", SessionKnown: true, GraphicalAccess: true}} {
		// Nil hooks panic if a positively identified graphical context is modified.
		restore, err := prepareStoreAccess("read", d, interactionControl{})
		if err != nil || restore() != nil {
			t.Fatal("unexpected interaction change")
		}
	}
}

func TestAdvisoryStatusDoesNotBlockActualNonInteractiveOperation(t *testing.T) {
	for _, operation := range []string{"read", "write", "delete"} {
		for _, state := range []string{"locked", "unlocked", "unknown", "missing"} {
			for _, known := range []bool{false, true} {
				allowed := true
				restore, err := prepareStoreAccess(operation, Diagnostic{State: state, SessionKnown: known}, interactionControl{
					get: func() (bool, int32) { return allowed, 0 },
					set: func(value bool) int32 { allowed = value; return 0 },
				})
				if err != nil || allowed {
					t.Fatalf("%s/%s/known=%t: operation blocked or UI permitted: %v", operation, state, known, err)
				}
				if err := restore(); err != nil || !allowed {
					t.Fatal("policy not restored")
				}
			}
		}
	}
}

func TestInteractionSetupAndRestoreFailuresAreTyped(t *testing.T) {
	for _, phase := range []string{"get", "disable", "restore"} {
		t.Run(phase, func(t *testing.T) {
			restore, err := prepareStoreAccess("write", Diagnostic{State: "unlocked", SessionKnown: true}, interactionControl{
				get: func() (bool, int32) {
					if phase == "get" {
						return false, -25293
					}
					return true, 0
				},
				set: func(allow bool) int32 {
					if (allow && phase == "restore") || (!allow && phase == "disable") {
						return -25293
					}
					return 0
				},
			})
			if phase == "restore" {
				if err != nil {
					t.Fatal(err)
				}
				err = restore()
			}
			var access *AccessError
			if !errors.As(err, &access) || access.Code != "keychain_access_denied" || access.Operation != "write" {
				t.Fatal("untyped interaction failure")
			}
		})
	}
}
