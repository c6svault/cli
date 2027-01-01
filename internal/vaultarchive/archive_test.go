package vaultarchive

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/typedvault"
)

func TestIndependentNodeCryptoVector(t *testing.T) {
	data, err := os.ReadFile("testdata/archive-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ Password, Plaintext, RandomHex, EnvelopeHex string }
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	random, _ := hex.DecodeString(fixture.RandomHex)
	want, _ := hex.DecodeString(fixture.EnvelopeHex)
	got, err := Seal([]byte(fixture.Plaintext), []byte(fixture.Password), bytes.NewReader(random))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("independent vector mismatch", err)
	}
	plain, err := Open(want, []byte(fixture.Password))
	if err != nil || string(plain) != fixture.Plaintext {
		t.Fatal("vector open failed", err)
	}
}

func TestArchiveEnvelopeRejectsTamperingTruncationAndWrongPassword(t *testing.T) {
	p := []byte("Synthetic password with spaces")
	sealed, err := Seal([]byte("synthetic\r\n\x00binary"), p, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, len(Magic), len(Magic) + 32, len(Magic) + 44, len(sealed) - 1} {
		changed := append([]byte(nil), sealed...)
		changed[offset] ^= 1
		if _, err := Open(changed, p); err == nil {
			t.Fatal("tampering accepted", offset)
		}
	}
	for _, end := range []int{0, 10, len(Magic) + 32, len(sealed) - 1} {
		if _, err := Open(sealed[:end], p); err == nil {
			t.Fatal("truncation accepted")
		}
	}
	if _, err := Open(sealed, []byte("different synthetic password")); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := Seal(nil, []byte("short"), rand.Reader); err == nil {
		t.Fatal("short password accepted")
	}
	if _, err := Seal(nil, p, bytes.NewReader(nil)); err == nil {
		t.Fatal("random failure ignored")
	}
	other, _ := Seal([]byte("synthetic\r\n\x00binary"), p, rand.Reader)
	if bytes.Equal(other, sealed) {
		t.Fatal("salt/nonce reused")
	}
}

func fixtureBackup() Backup {
	item := typedvault.Item{ID: "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV", Title: "Synthetic", Kind: "custom", Revision: 9, Favorite: true,
		Sections: []typedvault.Section{{ID: "sec_main", Title: "Details", Fields: []typedvault.Field{{ID: "fld_key", Label: "Key", Kind: "private_key", Sensitivity: "secret", AgentPolicy: "never_agent", Role: "private_key", Value: "line 1\r\nline 2\n"}}}}}
	item.Sections[0].Fields = append(item.Sections[0].Fields, typedvault.Field{ID: "fld_otp", Label: "OTP", Kind: "totp_seed", Sensitivity: "secret", AgentPolicy: "never_agent", Value: "otpauth://totp/Example:owner?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=6&period=30"})
	data := []byte{0, 1, 2, 255, 10, 13}
	return Backup{SchemaVersion: 1, Kind: "personal_backup", ArchiveID: strings.Repeat("ab", 16), CreatedAt: "2026-09-11T00:00:00Z", Items: []typedvault.Item{item},
		Attachments: []Attachment{{ID: "att_01ARZ3NDEKTSV4RRFFQ69G5FAV", ItemID: item.ID, Revision: 3, Filename: "synthetic.bin", MediaType: "application/octet-stream", AgentPolicy: "never_agent", Data: data, SHA256: Digest(data)}}}
}

func TestBackupGraphAndBinaryNewlineRoundTrip(t *testing.T) {
	want := fixtureBackup()
	if err := want.Validate(); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(want)
	sealed, _ := Seal(encoded, []byte("Synthetic long password"), rand.Reader)
	plain, err := Open(sealed, []byte("Synthetic long password"))
	if err != nil {
		t.Fatal(err)
	}
	var got Backup
	if Decode(plain, &got) != nil || got.Validate() != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("lossy round trip")
	}
	for name, mutate := range map[string]func(*Backup){
		"duplicate item": func(b *Backup) { b.Items = append(b.Items, b.Items[0]) },
		"duplicate field": func(b *Backup) {
			b.Items[0].Sections[0].Fields = append(b.Items[0].Sections[0].Fields, b.Items[0].Sections[0].Fields[0])
		},
		"missing item":   func(b *Backup) { b.Items = nil },
		"policy":         func(b *Backup) { b.Attachments[0].AgentPolicy = "execute_anything" },
		"path traversal": func(b *Backup) { b.Attachments[0].Filename = "../secret" },
		"content digest": func(b *Backup) { b.Attachments[0].Data[0] ^= 1 },
		"seed policy": func(b *Backup) {
			f := &b.Items[0].Sections[0].Fields[0]
			f.Kind = "totp_seed"
			f.AgentPolicy = "approved_injection"
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := fixtureBackup()
			mutate(&b)
			if b.Validate() == nil {
				t.Fatal("invalid graph accepted")
			}
		})
	}
}

func TestStrictJSON(t *testing.T) {
	for _, input := range []string{`{"a":1,"a":2}`, `{"a":{"x":1,"x":2}}`, `{"a":1} {}`, `{"unexpected":1}`, `[}`, `null 1`} {
		var target struct {
			A any `json:"a"`
		}
		if Decode([]byte(input), &target) == nil {
			t.Fatal("invalid JSON accepted")
		}
	}
}

func TestBackupPreservesDerivedOTPPolicyWithoutRelaxingSeedPolicy(t *testing.T) {
	for _, policy := range []string{"", "approval_required", "allow_read", "future_policy"} {
		t.Run(policy, func(t *testing.T) {
			want := fixtureBackup()
			want.Items[0].Sections[0].Fields[1].OTPCodePolicy = policy
			encoded, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			var got Backup
			if Decode(encoded, &got) != nil || got.Validate() != nil || !reflect.DeepEqual(want, got) {
				t.Fatal("backup lost code policy or changed seed eligibility")
			}
		})
	}
	invalid := fixtureBackup()
	invalid.Items[0].Sections[0].Fields[1].OTPCodePolicy = strings.Repeat("a", 65)
	if invalid.Validate() == nil {
		t.Fatal("oversized code policy accepted")
	}
}

func TestFilesArePrivateAndNeverClobbered(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "backup.c6s")
	sealed, _ := Seal([]byte("synthetic"), []byte("Synthetic long password"), rand.Reader)
	if err := WriteNew(path, sealed); err != nil {
		t.Fatal(err)
	}
	if !privatefile.IsPrivate(path) {
		t.Fatal("permissions")
	}
	if err := WriteNew(path, sealed); err == nil {
		t.Fatal("overwrote existing file")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(path, link); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		link = path // Existing target still proves no-clobber; native reparse tests cover junctions.
	}
	if WriteNew(link, sealed) == nil {
		t.Fatal("followed output link")
	}
	if _, err := ReadFile(link); link != path && err == nil {
		t.Fatal("followed input link")
	}
	got, err := ReadFile(path)
	if err != nil || !bytes.Equal(got, sealed) {
		t.Fatal("file changed")
	}
	entries, _ := os.ReadDir(root)
	expected := 2
	if link == path {
		expected = 1
	}
	if len(entries) != expected {
		t.Fatal("scratch file leaked")
	}
}

func TestRestoreIDsAreStableDistinctAndNew(t *testing.T) {
	source := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	id := RestoredID(strings.Repeat("ab", 16), source, "itm_")
	if !ValidID(id, "itm_") || id == source || id != RestoredID(strings.Repeat("ab", 16), source, "itm_") || id == RestoredID(strings.Repeat("cd", 16), source, "itm_") {
		t.Fatal("ID contract")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"kind":"personal_backup"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		var b Backup
		if Decode(data, &b) == nil {
			_ = b.Validate()
		}
	})
}
