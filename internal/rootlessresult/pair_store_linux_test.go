//go:build linux

package rootlessresult

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func privateLinuxTestDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if os.Chmod(path, 0700) != nil {
		t.Fatal("private synthetic directory mode")
	}
	return path
}

func openTestLinuxPairStore(t *testing.T, p string) *linuxPairStore {
	t.Helper()
	d, err := os.Open(p)
	if err != nil {
		t.Fatal("open synthetic directory")
	}
	defer d.Close()
	s, err := newLinuxPairStore(d)
	if err != nil {
		t.Fatal("open isolated candidate store")
	}
	t.Cleanup(func() {
		if s.close() != nil {
			t.Error("close store")
		}
	})
	return s
}

func TestLinuxPairStoreCustodyAndReadback(t *testing.T) {
	path := privateLinuxTestDir(t)
	a := openTestLinuxPairStore(t, path)
	c := &pairCustody{store: a}
	if _, err := c.begin(testPairScope(), 1, 100, 400); err != nil {
		t.Fatal("begin candidate")
	}
	b := openTestLinuxPairStore(t, path)
	other := &pairCustody{store: b}
	if err := other.withRecord(func(r pairRecord, exists bool) error {
		if !exists || r.Offer.Generation != 1 {
			return errDenied
		}
		return nil
	}); err != nil {
		t.Fatal("durable admitted record unavailable")
	}
	if _, err := os.Stat(filepath.Join(path, pairLatchFile)); !os.IsNotExist(err) {
		t.Fatal("acknowledged latch retained")
	}
}

func TestLinuxPairStoreRequiresReadbackAndAcknowledgement(t *testing.T) {
	s := openTestLinuxPairStore(t, privateLinuxTestDir(t))
	unlock, err := s.lockPairing()
	if err != nil {
		t.Fatal("lock")
	}
	defer unlock()
	want := []byte("synthetic public record")
	if s.savePairing(want) != nil || s.acknowledgePairing() == nil {
		t.Fatal("premature acknowledgement")
	}
	raw, exists, err := s.loadPairing()
	if err != nil || !exists || !bytes.Equal(raw, want) {
		t.Fatal("readback")
	}
	if s.acknowledgePairing() != nil {
		t.Fatal("acknowledge exact readback")
	}
}

func TestLinuxPairStoreInterruptedChild(t *testing.T) {
	p := os.Getenv("C6S_SYNTHETIC_PAIR_TEST_DIR")
	if p == "" {
		return
	}
	s := openTestLinuxPairStore(t, p)
	_, err := s.lockPairing()
	if err != nil {
		t.Fatal("lock")
	}
	if s.savePairing([]byte("synthetic public pending record")) != nil {
		t.Fatal("save")
	}
	// Simulate interruption at the actual process boundary before readback or
	// acknowledgement. No teardown or explicit quarantine is called.
	os.Exit(0)
}

func TestLinuxPairStoreInterruptedProcessRemainsDenied(t *testing.T) {
	p := privateLinuxTestDir(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestLinuxPairStoreInterruptedChild$")
	cmd.Env = []string{"C6S_SYNTHETIC_PAIR_TEST_DIR=" + p}
	if cmd.Run() != nil {
		t.Fatal("synthetic child interrupted unexpectedly")
	}
	s := openTestLinuxPairStore(t, p)
	unlock, err := s.lockPairing()
	if err != nil {
		t.Fatal("lock after child exit")
	}
	defer unlock()
	if _, exists, err := s.loadPairing(); err == nil || exists {
		t.Fatal("unacknowledged record admitted after process exit")
	}
}

func TestLinuxPairStoreFailedMutationAndUnsafeFilesDeny(t *testing.T) {
	t.Run("interrupted staging", func(t *testing.T) {
		p := privateLinuxTestDir(t)
		if os.WriteFile(filepath.Join(p, pairTempFile), []byte("synthetic"), 0600) != nil {
			t.Fatal("fixture")
		}
		s := openTestLinuxPairStore(t, p)
		unlock, err := s.lockPairing()
		if err != nil {
			t.Fatal("lock")
		}
		if s.savePairing([]byte("synthetic replacement")) == nil {
			t.Fatal("unexpected write")
		}
		unlock()
		b := openTestLinuxPairStore(t, p)
		release, err := b.lockPairing()
		if err != nil {
			t.Fatal("lock")
		}
		defer release()
		if _, exists, err := b.loadPairing(); err == nil || exists {
			t.Fatal("uncertain write admitted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		p := privateLinuxTestDir(t)
		if os.Symlink("missing", filepath.Join(p, pairDataFile)) != nil {
			t.Fatal("fixture")
		}
		s := openTestLinuxPairStore(t, p)
		unlock, err := s.lockPairing()
		if err != nil {
			t.Fatal("lock")
		}
		defer unlock()
		if _, exists, err := s.loadPairing(); err == nil || exists {
			t.Fatal("symlink treated as absence")
		}
	})
	t.Run("nonprivate directory", func(t *testing.T) {
		p := privateLinuxTestDir(t)
		if os.Chmod(p, 0755) != nil {
			t.Fatal("fixture")
		}
		d, err := os.Open(p)
		if err != nil {
			t.Fatal("open")
		}
		defer d.Close()
		if s, err := newLinuxPairStore(d); err == nil {
			s.close()
			t.Fatal("nonprivate directory admitted")
		}
	})
}
