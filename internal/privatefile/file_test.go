package privatefile

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPrivateCiphertextPublicationAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	data := []byte("ciphertext-only-fixture")
	if err := WriteNew(path, data); err != nil {
		t.Fatal(err)
	}
	if !IsPrivate(path) {
		t.Fatal("journal not private")
	}
	if err := WriteNew(path, []byte("replacement")); err == nil {
		t.Fatal("clobbered")
	}
	got, err := Read(path, 100, true)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("read", err)
	}
	if _, err = Read(path, 2, true); err == nil {
		t.Fatal("unbounded read")
	}
	link := path + ".link"
	if linkErr := os.Symlink(path, link); linkErr == nil {
		if _, err = Read(link, 100, false); err == nil {
			t.Fatal("read symlink")
		}
		if WriteNew(link, []byte("replacement")) == nil {
			t.Fatal("overwrote symlink")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal("symlink fixture")
	}
	if _, err = Read(filepath.Dir(path), 100, false); err == nil {
		t.Fatal("read directory")
	}
	makePublicFixture(t, path)
	if _, err = Read(path, 100, true); err == nil {
		t.Fatal("public journal")
	}
	if _, err = Read(path, 100, false); err != nil {
		t.Fatal("source need not be private")
	}
}

func TestReadDetectsReplacedOrChangedSource(t *testing.T) {
	for _, kind := range []string{"changed", "replaced"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "source")
			if os.WriteFile(path, []byte("original"), 0600) != nil {
				t.Fatal("fixture")
			}
			open := func(p string) (*os.File, error) {
				if kind == "replaced" {
					if os.Rename(p, p+".old") != nil {
						t.Fatal("rename fixture")
					}
				}
				if os.WriteFile(p, []byte("changed size"), 0600) != nil {
					t.Fatal("change fixture")
				}
				return openRegular(p)
			}
			if data, err := readWithOpen(path, 100, false, open); err == nil || len(data) != 0 {
				t.Fatal("raced source accepted")
			}
		})
	}
}
