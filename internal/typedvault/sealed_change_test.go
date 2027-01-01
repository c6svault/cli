package typedvault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/secretfields"
)

type sealedVector struct {
	OrganizationID, VaultID, ItemID, CLIDeviceID                          string
	VaultPrivateKeyHex, MetadataKeyHex, CLIChannelKeyHex, PublishedKeyHex string
	ValuesHex, MetadataEnvelopeHex                                        string
	Revision                                                              uint64
	Fields                                                                []struct{ ID, RecordHex string }
}

func fromHex(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func readJSON(t *testing.T, path string, target any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}

func sealedFixture(t *testing.T) (sealedVector, ItemSealer) {
	t.Helper()
	var v sealedVector
	readJSON(t, "../secretfields/testdata/secret-fields-v1.json", &v)
	writer, err := secretfields.NewWriter(fromHex(t, v.CLIChannelKeyHex), fromHex(t, v.PublishedKeyHex), v.OrganizationID, v.VaultID, v.CLIDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	return v, ItemSealer{OrganizationID: v.OrganizationID, VaultID: v.VaultID, MetadataKey: fromHex(t, v.MetadataKeyHex), Writer: writer, Random: rand.Reader}
}

// ownerValue opens a CLI's record as a device with the root does.
func ownerValue(t *testing.T, v sealedVector, itemID, fieldID string, record []byte) (title, label, kind, value string) {
	t.Helper()
	text := func(out []byte, values ...string) []byte {
		for _, value := range values {
			out = append(binary.BigEndian.AppendUint32(out, uint32(len(value))), value...)
		}
		return out
	}
	header := append([]byte("c6s.vault.field.v1\x00"), 0x64, 0x7a)
	info := text(bytes.Clone(header), v.OrganizationID, v.VaultID, itemID, fieldID, v.CLIDeviceID)
	body, ok := bytes.CutPrefix(record, text(header, v.CLIDeviceID))
	if !ok {
		t.Fatal("record was not written by this CLI")
	}
	key, _ := hkdf.Key(sha256.New, fromHex(t, v.CLIChannelKeyHex), nil, "c6s.vault.field-writer.v1\x00", 32)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	sealed, err := aead.Open(nil, body[:12], body[12:], info)
	if err != nil {
		t.Fatal(err)
	}
	private, err := hpke.MLKEM768X25519().NewPrivateKey(fromHex(t, v.VaultPrivateKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := hpke.Open(private, hpke.HKDFSHA256(), hpke.AES256GCM(), info, sealed)
	if err != nil {
		t.Fatal(err)
	}
	var parts [4]string
	for i := range parts {
		length := binary.BigEndian.Uint32(plain)
		parts[i], plain = string(plain[4:4+length]), plain[4+length:]
	}
	return parts[0], parts[1], parts[2], parts[3]
}

func pointer[T any](value T) *T { return &value }

func TestSealedEditTouchesOneRecord(t *testing.T) {
	v, sealer := sealedFixture(t)
	current := SealedItem{Revision: v.Revision, MetadataEnvelope: fromHex(t, v.MetadataEnvelopeHex), Values: fromHex(t, v.ValuesHex)}
	before, _ := secretfields.DecodeValues(current.Values)
	change := actionintent.ItemChange{Op: "edit", ItemID: v.ItemID, Revision: &v.Revision, Title: pointer("Renamed"),
		Fields: []actionintent.FieldChange{{ID: v.Fields[0].ID, Value: pointer("new user")}, {ID: v.Fields[1].ID, Value: pointer("again")}}}
	next, err := sealer.Apply(&current, change)
	if err != nil {
		t.Fatal(err)
	}
	after, err := secretfields.DecodeValues(next.Values)
	if err != nil || next.Revision != v.Revision+1 || len(after) != len(before) {
		t.Fatal("unexpected result", err)
	}
	for _, i := range []int{2, 3} {
		if !reflect.DeepEqual(after[i], before[i]) {
			t.Fatalf("record %d changed", i)
		}
	}
	if !bytes.Equal(after[0].Previous, before[0].Record) || !bytes.Equal(after[1].Previous, before[1].Previous) {
		t.Fatal("the owner's last value was not kept")
	}
	if title, label, kind, value := ownerValue(t, v, v.ItemID, v.Fields[0].ID, after[0].Record); title != "Renamed" || label != "Username" || kind != "text" || value != "new user" {
		t.Fatal("sealed value differs")
	}
	metadata, err := OpenItemMetadataWithKey(sealer.MetadataKey, v.OrganizationID, v.VaultID, v.ItemID, next.Revision, next.MetadataEnvelope)
	if err != nil || metadata.Title != "Renamed" || len(metadata.Fields) != 4 {
		t.Fatal("metadata differs", err)
	}
}

func TestSealedEditRefusesOtherValues(t *testing.T) {
	v, sealer := sealedFixture(t)
	change := actionintent.ItemChange{Op: "edit", ItemID: v.ItemID, Revision: &v.Revision, Title: pointer("Renamed")}
	entries, _ := secretfields.DecodeValues(fromHex(t, v.ValuesHex))
	entries[1] = secretfields.Entry{Record: entries[1].Previous}
	older, err := secretfields.EncodeValues(entries)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealer.Apply(&SealedItem{Revision: v.Revision, MetadataEnvelope: fromHex(t, v.MetadataEnvelopeHex), Values: older}, change); !errors.Is(err, ErrValuesChanged) {
		t.Fatalf("an older record was accepted: %v", err)
	}
	if _, err := sealer.Apply(&SealedItem{Revision: v.Revision + 1, MetadataEnvelope: fromHex(t, v.MetadataEnvelopeHex), Values: fromHex(t, v.ValuesHex)}, change); err == nil {
		t.Fatal("another revision was accepted")
	}
}

// The results of RFC 0023 stay the same when a CLI writes them itself.
func TestSealedChangesMatchApprovedChanges(t *testing.T) {
	var shared struct {
		ApplyCases []struct {
			Name            string
			Current, Result *Item
			Change          actionintent.ItemChange
		}
	}
	readJSON(t, "../actionintent/testdata/item-change-request-v1.json", &shared)
	v, sealer := sealedFixture(t)
	if len(shared.ApplyCases) == 0 {
		t.Fatal("no shared cases")
	}
	for _, test := range shared.ApplyCases {
		t.Run(test.Name, func(t *testing.T) {
			var current *SealedItem
			if test.Current != nil {
				document, records := metadataDocument{SchemaVersion: 3, Title: test.Current.Title, Kind: test.Current.Kind, Favorite: test.Current.Favorite, SortIndex: test.Current.SortIndex}, map[string]secretfields.Entry{}
				for _, section := range test.Current.Sections {
					output := metadataSection{ID: section.ID, Title: section.Title, Fields: []metadataField{}}
					for _, f := range section.Fields {
						field := metadataField{ID: f.ID, Label: f.Label, Kind: f.Kind, Sensitivity: f.Sensitivity, AgentPolicy: f.AgentPolicy, OTPCodePolicy: f.OTPCodePolicy}
						if f.Role != "" {
							field.Role = &f.Role
						}
						output.Fields = append(output.Fields, field)
						record, err := sealer.Writer.SealField(test.Change.ItemID, secretfields.Field{ID: f.ID, Kind: f.Kind, Value: f.Value}, rand.Reader)
						if err != nil {
							t.Fatal(err)
						}
						records[f.ID] = secretfields.Entry{Record: record}
					}
					document.Sections = append(document.Sections, output)
				}
				item, err := sealer.seal(test.Change.ItemID, *test.Change.Revision, document, records)
				if err != nil {
					t.Fatal(err)
				}
				current = &item
			}
			next, err := sealer.Apply(current, test.Change)
			if test.Name == "the same group again" {
				// Unlike the iPhone, a CLI cannot read the stored name to compare it.
				if !errors.Is(err, ErrGroupUnavailable) {
					t.Fatal("a group that a CLI cannot read was accepted")
				}
				return
			}
			if test.Result == nil {
				if err == nil {
					t.Fatal("the change was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			document, records, err := sealer.open(test.Change.ItemID, next)
			if err != nil {
				t.Fatal(err)
			}
			got, err := document.item(test.Change.ItemID, 0)
			if err != nil {
				t.Fatal(err)
			}
			for i := range got.Sections {
				for j := range got.Sections[i].Fields {
					field := &got.Sections[i].Fields[j]
					_, _, _, field.Value = ownerValue(t, v, test.Change.ItemID, field.ID, records[field.ID].Record)
				}
			}
			want := *test.Result
			want.ID = test.Change.ItemID
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v\nwant %+v", got, want)
			}
		})
	}
}
