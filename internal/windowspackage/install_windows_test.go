//go:build windows

package windowspackage

import (
	"bytes"
	"github.com/c6svault/cli/internal/privatefile"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsLockedUpdatePreservesInstallAndUninstallPreservesState(t *testing.T) {
	firstDir, _, firstHash := demoPackage(t, 1)
	first, err := Verify(firstDir, firstHash)
	if err != nil {
		t.Fatal(err)
	}
	install := filepath.Join(t.TempDir(), "Programs", "c6s-dev")
	if err = Install(install, first); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(install, "c6s-dev.exe")
	if !privatefile.IsPrivate(target) {
		t.Fatal("installed executable ACL is not private")
	}
	file, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	secondDir, _, secondHash := demoPackage(t, 2)
	second, err := Verify(secondDir, secondHash)
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	if Install(install, second) == nil {
		file.Close()
		t.Fatal("locked executable update accepted")
	}
	preserved, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(preserved, first.Executable) {
		t.Fatal("failed update changed installed bytes")
	}
	file.Close()
	if err = Install(install, second); err != nil {
		t.Fatal("update after lock release", err)
	}
	state := filepath.Join(install, "synthetic-state.keep")
	if err = privatefile.WriteNew(state, []byte("synthetic owner state")); err != nil {
		t.Fatal(err)
	}
	if Uninstall(install, Hash(first.Executable)) == nil {
		t.Fatal("uninstall ignored installed hash mismatch")
	}
	if err = Uninstall(install, Hash(second.Executable)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("executable retained")
	}
	if contents, err := privatefile.Read(state, 100, true); err != nil || string(contents) != "synthetic owner state" {
		t.Fatal("uninstall changed unrelated state")
	}
	entries, err := os.ReadDir(install)
	if err != nil || len(entries) != 2 {
		t.Fatal("staging payload leaked after update")
	}
}
