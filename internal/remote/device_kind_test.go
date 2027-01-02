package remote

import (
	"testing"
	"time"
)

func TestListKeepsDevicesOfNewerKinds(t *testing.T) {
	device := Device{ID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", Name: "Phone", TrustState: "trusted", CreatedAt: time.Unix(1, 0)}
	for kind, valid := range map[string]bool{"ios": true, "android": true, "later_kind": true, "": false, "iOS": false, "a\x1b[31m": false} {
		device.Kind = kind
		if validListedDevice(device, device.OrganizationID) != valid {
			t.Errorf("kind %q: want %v", kind, valid)
		}
	}
	if device.Kind = "later_kind"; validNativeDevice(device) {
		t.Error("a CLI would approve a kind that it does not know")
	}
}
