package windowspackage

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func demoPE(machine uint16, marker byte) []byte {
	data := make([]byte, 0x200)
	copy(data, "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], 0x80)
	copy(data[0x80:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(data[0x84:], machine)
	binary.LittleEndian.PutUint16(data[0x94:], 240)
	binary.LittleEndian.PutUint16(data[0x96:], 2)
	binary.LittleEndian.PutUint16(data[0x98:], 0x20b)
	binary.LittleEndian.PutUint32(data[0x98+108:], 16) // PE32+ data-directory count.
	data[len(data)-1] = marker
	return data
}

func demoPackage(t *testing.T, marker byte) (string, Manifest, string) {
	t.Helper()
	directory := t.TempDir()
	manifest := Manifest{SchemaVersion: 1, Package: "c6s-windows-dev", Channel: "dev", Architecture: "amd64", SourceCommit: strings.Repeat("1", 40), Version: "dev-111111111111", Unsigned: true}
	for _, name := range names {
		contents := []byte("DEMO PREVIEW: public development package evidence\n")
		if strings.HasSuffix(name, ".exe") {
			contents = demoPE(0x8664, marker)
		}
		if err := os.WriteFile(filepath.Join(directory, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
		manifest.Files = append(manifest.Files, File{Name: name, Size: int64(len(contents)), SHA256: Hash(contents)})
	}
	return directory, manifest, writeManifest(t, directory, manifest)
}

func writeManifest(t *testing.T, directory string, manifest Manifest) string {
	t.Helper()
	data, err := json.Marshal(manifest)
	if err != nil || os.WriteFile(filepath.Join(directory, "manifest.json"), data, 0600) != nil {
		t.Fatal("write public fixture manifest", err)
	}
	return Hash(data)
}

func TestCompleteManifestAnchorsEveryFileAndArchitecture(t *testing.T) {
	directory, manifest, hash := demoPackage(t, 1)
	verified, err := Verify(directory, hash)
	if err != nil || verified.Manifest.SourceCommit != manifest.SourceCommit || len(verified.Executable) == 0 {
		t.Fatal("valid package rejected", err)
	}
	if _, err = Verify(directory, strings.Repeat("0", 64)); err == nil {
		t.Fatal("untrusted anchor accepted")
	}
	path := filepath.Join(directory, "LICENSE.txt")
	if os.WriteFile(path, []byte("modified public fixture"), 0600) != nil {
		t.Fatal("modify fixture")
	}
	if _, err = Verify(directory, hash); err == nil {
		t.Fatal("modified license evidence accepted")
	}
	directory, manifest, _ = demoPackage(t, 2)
	manifest.Architecture = "arm64"
	if _, err = Verify(directory, writeManifest(t, directory, manifest)); err == nil {
		t.Fatal("PE architecture mismatch accepted")
	}
}

func TestRejectsTraversalDuplicatesExtrasAndReleaseClaims(t *testing.T) {
	changes := []func(*Manifest){
		func(m *Manifest) { m.Files[0].Name = "../c6s-dev.exe" },
		func(m *Manifest) { m.Files[0].Name = "C6S-DEV.EXE" },
		func(m *Manifest) { m.Files[1] = m.Files[0] },
		func(m *Manifest) { m.Files[0].Size = 64<<20 + 1 },
		func(m *Manifest) { m.Unsigned = false },
		func(m *Manifest) { m.Channel = "stable" },
		func(m *Manifest) { m.SourceCommit = "unknown" },
		func(m *Manifest) { m.Version = "release-version" },
	}
	for i, change := range changes {
		directory, manifest, _ := demoPackage(t, 1)
		change(&manifest)
		if _, err := Verify(directory, writeManifest(t, directory, manifest)); err == nil {
			t.Fatalf("invalid manifest %d accepted", i)
		}
	}
	directory, _, hash := demoPackage(t, 1)
	if os.WriteFile(filepath.Join(directory, "unlisted.exe"), nil, 0600) != nil {
		t.Fatal("write extra fixture")
	}
	if _, err := Verify(directory, hash); err == nil {
		t.Fatal("unlisted payload accepted")
	}
}
