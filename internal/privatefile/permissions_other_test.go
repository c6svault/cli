//go:build !windows

package privatefile

import (
	"os"
	"testing"
)

func makePublicFixture(t *testing.T, path string) {
	t.Helper()
	if os.Chmod(path, 0644) != nil {
		t.Fatal("permission fixture")
	}
}
