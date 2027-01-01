//go:build !darwin && !linux

package command

import "testing"

func attachmentTestTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}
