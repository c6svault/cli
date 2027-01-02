package secretfields

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/hybriddevice"
)

type entryVector struct {
	WriterDeviceID, SealedTitle, SealedLabel, SealedKind, Value, RecordHex string
}

type fixture struct {
	OrganizationID, VaultID, ItemID, AttachmentID, CLIDeviceID, PhoneDeviceID string
	VaultPrivateKeyHex, CLIChannelKeyHex, PhoneChannelKeyHex, PublishedKeyHex string
	ValuesHex, MetadataJSON                                                   string
	Fields                                                                    []struct {
		entryVector
		ID       string
		Previous *entryVector
	}
	File struct{ MetadataJSON, RecordHex string }
}

func load(t *testing.T) fixture {
	t.Helper()
	data, err := os.ReadFile("testdata/secret-fields-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v fixture
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// open is what a device with the root does. The CLI has no such code.
func open(t *testing.T, v fixture, channelKey []byte, domain, resourceID, writer string, record []byte) []byte {
	t.Helper()
	header := binary.BigEndian.AppendUint16([]byte(domain), KEMXWing)
	info := appendText(bytes.Clone(header), v.OrganizationID, v.VaultID, v.ItemID, resourceID, writer)
	rest, ok := bytes.CutPrefix(record, appendText(header, writer))
	if !ok {
		t.Fatal("record header")
	}
	outer, err := derivedAEAD(channelKey, writerKeyDomain)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := outer.Open(nil, rest[:nonceBytes], rest[nonceBytes:], info)
	if err != nil {
		t.Fatal(err)
	}
	private, err := hpke.MLKEM768X25519().NewPrivateKey(unhex(t, v.VaultPrivateKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := hpke.Open(private, hpke.HKDFSHA256(), hpke.AES256GCM(), info, sealed)
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}

func padded(values ...string) []byte {
	out := appendText(nil, values...)
	return append(out, make([]byte, (paddingStep-len(out)%paddingStep)%paddingStep)...)
}

func writer(t *testing.T, v fixture) *Writer {
	t.Helper()
	w, err := NewWriter(unhex(t, v.CLIChannelKeyHex), unhex(t, v.PublishedKeyHex), v.OrganizationID, v.VaultID, v.CLIDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestSharedVectors(t *testing.T) {
	v := load(t)
	channel := map[string][]byte{v.CLIDeviceID: unhex(t, v.CLIChannelKeyHex), v.PhoneDeviceID: unhex(t, v.PhoneChannelKeyHex)}
	check := func(id string, e entryVector) {
		got := open(t, v, channel[e.WriterDeviceID], fieldDomain, id, e.WriterDeviceID, unhex(t, e.RecordHex))
		if !bytes.Equal(got, padded(e.SealedTitle, e.SealedLabel, e.SealedKind, e.Value)) {
			t.Fatalf("field %s differs", id)
		}
	}
	values := unhex(t, v.ValuesHex)
	entries, err := DecodeValues(values)
	if err != nil || len(entries) != len(v.Fields) {
		t.Fatal("decode values", err)
	}
	for i, field := range v.Fields {
		check(field.ID, field.entryVector)
		if !bytes.Equal(entries[i].Record, unhex(t, field.RecordHex)) || (entries[i].Previous != nil) != (field.Previous != nil) {
			t.Fatalf("entry %d differs", i)
		}
		if field.Previous != nil {
			check(field.ID, *field.Previous)
			if !bytes.Equal(entries[i].Previous, unhex(t, field.Previous.RecordHex)) {
				t.Fatal("previous record differs")
			}
		}
	}
	if again, err := EncodeValues(entries); err != nil || !bytes.Equal(again, values) {
		t.Fatal("encode values", err)
	}
	digest := sha256.Sum256(values)
	if !strings.Contains(v.MetadataJSON, hex.EncodeToString(digest[:])) {
		t.Fatal("values digest differs")
	}
	if got := open(t, v, channel[v.CLIDeviceID], fileDomain, v.AttachmentID, v.CLIDeviceID, unhex(t, v.File.RecordHex)); !bytes.Equal(got, padded(v.File.MetadataJSON)) {
		t.Fatal("file record differs")
	}
}

func TestWriterSealsForDevicesWithTheRoot(t *testing.T) {
	v, w := load(t), writer(t, load(t))
	for _, value := range []string{"", "short", strings.Repeat("x", 200)} {
		record, err := w.SealField(v.ItemID, Field{ID: "fld_1", ItemTitle: "Title", Label: "Label", Kind: "text", Value: value}, rand.Reader)
		if err != nil || !validRecord(record) {
			t.Fatal("seal", err)
		}
		if got := open(t, v, unhex(t, v.CLIChannelKeyHex), fieldDomain, "fld_1", v.CLIDeviceID, record); !bytes.Equal(got, padded("Title", "Label", "text", value)) {
			t.Fatal("sealed value differs")
		}
	}
	record, err := w.SealFile(v.ItemID, v.AttachmentID, []byte(v.File.MetadataJSON), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := open(t, v, unhex(t, v.CLIChannelKeyHex), fileDomain, v.AttachmentID, v.CLIDeviceID, record); !bytes.Equal(got, padded(v.File.MetadataJSON)) {
		t.Fatal("sealed file differs")
	}
	if _, err := w.SealField(v.ItemID, Field{ID: "fld_1", Value: strings.Repeat("x", maxText+1)}, rand.Reader); err == nil {
		t.Fatal("oversized value was sealed")
	}
}

func TestPublishedKeyIsBoundToOneDevice(t *testing.T) {
	v := load(t)
	channel, published := unhex(t, v.CLIChannelKeyHex), unhex(t, v.PublishedKeyHex)
	if _, err := NewWriter(channel, published, v.OrganizationID, v.VaultID, v.PhoneDeviceID); err == nil {
		t.Fatal("another device accepted the key")
	}
	if _, err := NewWriter(unhex(t, v.PhoneChannelKeyHex), published, v.OrganizationID, v.VaultID, v.CLIDeviceID); err == nil {
		t.Fatal("another channel key opened the key")
	}
	for _, index := range []int{len(publishedDomain), len(published) - 1} {
		changed := bytes.Clone(published)
		changed[index] ^= 1
		if _, err := NewWriter(channel, changed, v.OrganizationID, v.VaultID, v.CLIDeviceID); err == nil {
			t.Fatal("changed key was accepted")
		}
	}
}

func TestReplaceKeepsTheFirstReplacedRecord(t *testing.T) {
	first := Entry{Record: []byte("owner")}.Replace([]byte("cli 1"))
	second := first.Replace([]byte("cli 2"))
	if string(second.Record) != "cli 2" || string(second.Previous) != "owner" {
		t.Fatalf("unexpected entry %q", second)
	}
}

func TestDecodeValuesRejectsMalformedFrames(t *testing.T) {
	v := load(t)
	values := unhex(t, v.ValuesHex)
	change := func(edit func([]byte) []byte) []byte { return edit(bytes.Clone(values)) }
	at := len(valuesDomain)
	for name, bad := range map[string][]byte{
		"empty":         nil,
		"domain":        change(func(b []byte) []byte { b[0] ^= 1; return b }),
		"truncated":     values[:len(values)-1],
		"trailing":      change(func(b []byte) []byte { return append(b, 0) }),
		"count":         change(func(b []byte) []byte { b[at+1]++; return b }),
		"entry kind":    change(func(b []byte) []byte { b[at+2] = 3; return b }),
		"length":        change(func(b []byte) []byte { b[at+3] = 0xff; return b }),
		"record suite":  change(func(b []byte) []byte { b[at+7+len(fieldDomain)] ^= 1; return b }),
		"too many":      change(func(b []byte) []byte { binary.BigEndian.PutUint16(b[at:], maxFields+1); return b }),
		"record domain": appendText(append([]byte(valuesDomain), 0, 1, 1), string(unhex(t, v.Fields[0].RecordHex)[1:])),
	} {
		if _, err := DecodeValues(bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// RFC 0039: another generation is the same vault with other keys.
func TestKeyChangeVector(t *testing.T) {
	data, err := os.ReadFile("testdata/key-change-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var changes struct {
		FieldID     string
		Generations []struct {
			VaultPrivateKeyHex, PhoneChannelKeyHex, CLIChannelKeyHex, ConfirmationKeyHex, PublishedKeyHex, RecordHex string
		}
	}
	if err := json.Unmarshal(data, &changes); err != nil || len(changes.Generations) != 2 {
		t.Fatal(err)
	}
	v := load(t)
	earlier, field := v.CLIChannelKeyHex, v.Fields[1]
	for _, keys := range changes.Generations {
		if value, err := hybriddevice.ConversionValue(unhex(t, earlier)); err != nil || !bytes.Equal(value, unhex(t, keys.ConfirmationKeyHex)) {
			t.Fatal("the value that proves the next keys differs", err)
		}
		earlier, v.VaultPrivateKeyHex = keys.CLIChannelKeyHex, keys.VaultPrivateKeyHex
		if field.ID != changes.FieldID || len(open(t, v, unhex(t, keys.PhoneChannelKeyHex), fieldDomain, field.ID, v.PhoneDeviceID, unhex(t, keys.RecordHex))) == 0 {
			t.Fatal("the record of the phone differs")
		}
		writer, err := NewWriter(unhex(t, keys.CLIChannelKeyHex), unhex(t, keys.PublishedKeyHex), v.OrganizationID, v.VaultID, v.CLIDeviceID)
		if err != nil {
			t.Fatal(err)
		}
		record, err := writer.SealFile(v.ItemID, v.AttachmentID, []byte("{}"), rand.Reader)
		if err != nil || !bytes.Equal(open(t, v, unhex(t, keys.CLIChannelKeyHex), fileDomain, v.AttachmentID, v.CLIDeviceID, record), padded("{}")) {
			t.Fatal("the CLI wrote with other keys", err)
		}
	}
}
