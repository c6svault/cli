package command

import (
	"strings"
	"testing"
)

func TestCLIDeviceNameFitsRegistration(t *testing.T) {
	for host, want := range map[string]string{
		"buildhost":              "buildhost CLI",
		strings.Repeat("a", 60):  strings.Repeat("a", 60) + " CLI",
		strings.Repeat("가", 100): strings.Repeat("가", 60) + " CLI",
	} {
		if got := cliDeviceName(host); got != want {
			t.Errorf("%q", got)
		}
	}
}
