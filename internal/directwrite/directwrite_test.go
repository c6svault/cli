package directwrite

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/c6svault/cli/internal/sealedresult"
)

// vector is protocol/testdata/direct-writes-v1.json in the c6s repository. Its values are
// synthetic. Sealing is random, so other implementations check it by opening it.
type vector struct {
	OrganizationID, VaultID, DeviceID, ItemID, AttachmentID string
	Revision                                                uint64
	RootHex, PublicKeyHex, WriteKeyEnvelopeHex              string
	MetadataEnvelopeHex, ItemPayload, ItemEnvelopeHex       string
	FileRevision                                            uint64
	FilePayload, FileEnvelopeHex                            string
}

const vectorPath = "testdata/direct-writes-v1.json"

func unhex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func sender(t *testing.T, v vector, root []byte) Sender {
	t.Helper()
	bundle, err := sealedresult.BundleFromRoot(root, v.OrganizationID, v.VaultID, v.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	return Sender{v.OrganizationID, v.VaultID, v.DeviceID, bundle.ChannelKey}
}

func TestDirectWriteVector(t *testing.T) {
	data, err := os.ReadFile(vectorPath)
	var v vector
	if err != nil || json.Unmarshal(data, &v) != nil {
		t.Fatal("read vector", err)
	}
	root, metadata := unhex(t, v.RootHex), unhex(t, v.MetadataEnvelopeHex)
	cli := sender(t, v, root)
	key, err := cli.OpenWriteKey(unhex(t, v.WriteKeyEnvelopeHex))
	if err != nil || hex.EncodeToString(key.public.Bytes()) != v.PublicKeyHex {
		t.Fatal("write key", err)
	}
	item, err := OpenItem(root, v.OrganizationID, v.VaultID, v.ItemID, v.Revision, metadata, unhex(t, v.ItemEnvelopeHex))
	if err != nil || string(item) != v.ItemPayload {
		t.Fatal("item", err)
	}
	file, err := OpenFile(root, v.OrganizationID, v.VaultID, v.ItemID, v.AttachmentID, v.FileRevision, unhex(t, v.FileEnvelopeHex))
	if err != nil || string(file) != v.FilePayload {
		t.Fatal("file", err)
	}
}

func TestDirectWriteBindsEverything(t *testing.T) {
	v := vector{OrganizationID: "org_a", VaultID: "vlt_a", DeviceID: "dev_a", ItemID: "itm_a"}
	root, metadata := bytes.Repeat([]byte{7}, 32), []byte("metadata")
	cli := sender(t, v, root)
	published, err := cli.SealWriteKey(root, rand.Reader)
	if err != nil || len(published) != 118 {
		t.Fatal(len(published), err)
	}
	key, err := cli.OpenWriteKey(published)
	if err != nil {
		t.Fatal(err)
	}
	v.DeviceID = "dev_b"
	if _, err := sender(t, v, root).OpenWriteKey(published); err == nil {
		t.Fatal("another CLI accepted this CLI's key")
	}
	sealed, err := cli.SealItem(key, "itm_a", 3, metadata, []byte(`{"schemaVersion":2}`), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if payload, err := OpenItem(root, "org_a", "vlt_a", "itm_a", 3, metadata, sealed); err != nil || string(payload) != `{"schemaVersion":2}` {
		t.Fatal(err)
	}
	flipped := bytes.Clone(sealed)
	flipped[len(flipped)-1] ^= 1
	other := bytes.Replace(sealed, []byte("dev_a"), []byte("dev_b"), 1)
	for name, open := range map[string]func() ([]byte, error){
		"revision":     func() ([]byte, error) { return OpenItem(root, "org_a", "vlt_a", "itm_a", 4, metadata, sealed) },
		"item":         func() ([]byte, error) { return OpenItem(root, "org_a", "vlt_a", "itm_b", 3, metadata, sealed) },
		"vault":        func() ([]byte, error) { return OpenItem(root, "org_a", "vlt_b", "itm_a", 3, metadata, sealed) },
		"metadata":     func() ([]byte, error) { return OpenItem(root, "org_a", "vlt_a", "itm_a", 3, []byte("renamed"), sealed) },
		"writer":       func() ([]byte, error) { return OpenItem(root, "org_a", "vlt_a", "itm_a", 3, metadata, other) },
		"changed byte": func() ([]byte, error) { return OpenItem(root, "org_a", "vlt_a", "itm_a", 3, metadata, flipped) },
		"truncated":    func() ([]byte, error) { return OpenItem(root, "org_a", "vlt_a", "itm_a", 3, metadata, sealed[:40]) },
		"as a file":    func() ([]byte, error) { return OpenFile(root, "org_a", "vlt_a", "itm_a", "att_a", 3, sealed) },
	} {
		if _, err := open(); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}
