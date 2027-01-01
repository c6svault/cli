package teamrequest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/c6svault/cli/internal/cryptobox"
)

type itemPairFixture struct {
	SyntheticContext struct {
		OrganizationID                                                         string `json:"organizationId"`
		VaultID                                                                string `json:"vaultId"`
		ItemID                                                                 string `json:"itemId"`
		Revision                                                               uint64 `json:"revision,string"`
		MetadataKeyHex, SecretKeyHex, MetadataPlaintextHex, SecretPlaintextHex string
	}
	Vectors         []struct{ Name, MetadataEnvelope, SecretEnvelope, PreimageHex, DigestHex string }
	BoundaryRecipes []struct {
		Name                                                                           string
		MetadataLength, MetadataFillByte, SecretLength, SecretFillByte, PreimageLength int
		DigestHex                                                                      string
	}
	Reject []struct {
		Name string
		Pair struct{ MetadataEnvelope, SecretEnvelope string }
	}
}

func itemFixture(t testing.TB) itemPairFixture {
	t.Helper()
	b, e := os.ReadFile("testdata/team-request-item-ciphertext-v1-candidate.json")
	if e != nil {
		t.Fatal(e)
	}
	var x itemPairFixture
	if e = json.Unmarshal(b, &x); e != nil {
		t.Fatal(e)
	}
	return x
}
func syntheticEnvelope(size int, classification, fill byte) []byte {
	b := bytes.Repeat([]byte{fill}, size)
	copy(b, []byte("c6s.item.envelope.v1\x00"))
	if size > 21 {
		b[21] = classification
	}
	return b
}
func independentlyFramedPair(m, s []byte) []byte {
	b := []byte("c6s.team-request.item-ciphertext.v1\x00\x01\x01")
	b = binary.BigEndian.AppendUint32(b, uint32(len(m)))
	b = append(b, m...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func TestFrozenItemCiphertextPairVectors(t *testing.T) {
	f := itemFixture(t)
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			pair := ItemCiphertextPair{unhex(t, v.MetadataEnvelope), unhex(t, v.SecretEnvelope)}
			want := unhex(t, v.PreimageHex)
			b, e := EncodeItemCiphertextPair(pair)
			if e != nil || !bytes.Equal(b, want) || !bytes.Equal(b, independentlyFramedPair(pair.MetadataEnvelope, pair.SecretEnvelope)) {
				t.Fatal("exact pair preimage mismatch")
			}
			h, e := ItemCiphertextDigest(pair)
			independent := sha256.Sum256(want)
			if e != nil || !bytes.Equal(h, unhex(t, v.DigestHex)) || !bytes.Equal(h, independent[:]) {
				t.Fatal("pair digest mismatch")
			}
			got, e := ParseItemCiphertextPair(b)
			if e != nil || !reflect.DeepEqual(got, pair) {
				t.Fatal("pair parse mismatch")
			}
			clear(b)
			if !reflect.DeepEqual(got, pair) {
				t.Fatal("parsed pair aliases caller bytes")
			}
			for n := 0; n < len(want); n++ {
				if x, e := ParseItemCiphertextPair(want[:n]); e == nil || x.MetadataEnvelope != nil || x.SecretEnvelope != nil {
					t.Fatalf("truncated pair released result at %d", n)
				}
			}
			if _, e := ParseItemCiphertextPair(append(bytes.Clone(want), 0)); e == nil {
				t.Fatal("suffix accepted")
			}
		})
	}
	for _, v := range f.BoundaryRecipes {
		t.Run(v.Name, func(t *testing.T) {
			pair := ItemCiphertextPair{syntheticEnvelope(v.MetadataLength, 1, byte(v.MetadataFillByte)), syntheticEnvelope(v.SecretLength, 2, byte(v.SecretFillByte))}
			b, e := EncodeItemCiphertextPair(pair)
			if e != nil || len(b) != v.PreimageLength || !bytes.Equal(b, independentlyFramedPair(pair.MetadataEnvelope, pair.SecretEnvelope)) {
				t.Fatal("boundary preimage mismatch")
			}
			h, e := ItemCiphertextDigest(pair)
			if e != nil || !bytes.Equal(h, unhex(t, v.DigestHex)) {
				t.Fatal("boundary digest mismatch")
			}
			got, e := ParseItemCiphertextPair(b)
			if e != nil || !reflect.DeepEqual(got, pair) {
				t.Fatal("boundary parse mismatch")
			}
		})
	}
	for _, v := range f.Reject {
		t.Run(v.Name, func(t *testing.T) {
			pair := ItemCiphertextPair{unhex(t, v.Pair.MetadataEnvelope), unhex(t, v.Pair.SecretEnvelope)}
			if b, e := EncodeItemCiphertextPair(pair); e == nil || b != nil {
				t.Fatal("malformed fixture pair encoded")
			}
			if h, e := ItemCiphertextDigest(pair); e == nil || h != nil {
				t.Fatal("malformed pair produced digest")
			}
			raw := independentlyFramedPair(pair.MetadataEnvelope, pair.SecretEnvelope)
			if p, e := ParseItemCiphertextPair(raw); e == nil || p.MetadataEnvelope != nil || p.SecretEnvelope != nil {
				t.Fatal("malformed pair parsed")
			}
		})
	}
}

func TestItemPairRejectsBoundsDomainsClassesAndLengthConfusion(t *testing.T) {
	f := itemFixture(t)
	v := f.Vectors[0]
	pair := ItemCiphertextPair{unhex(t, v.MetadataEnvelope), unhex(t, v.SecretEnvelope)}
	good := unhex(t, v.PreimageHex)
	for _, n := range []int{0, 1, 21, 22, 49, 65537} {
		for field := 0; field < 2; field++ {
			p := clone(t, pair)
			if field == 0 {
				p.MetadataEnvelope = syntheticEnvelope(n, 1, 0)
			} else {
				p.SecretEnvelope = syntheticEnvelope(n, 2, 0)
			}
			if _, e := EncodeItemCiphertextPair(p); e == nil {
				t.Fatalf("accepted length %d", n)
			}
			if _, e := ParseItemCiphertextPair(independentlyFramedPair(p.MetadataEnvelope, p.SecretEnvelope)); e == nil {
				t.Fatal("malformed encoded length accepted")
			}
		}
	}
	for _, off := range []int{0, len(prefix("item-ciphertext")) - 2, len(prefix("item-ciphertext")) - 1} {
		b := bytes.Clone(good)
		b[off] ^= 1
		if _, e := ParseItemCiphertextPair(b); e == nil {
			t.Fatal("mutated pair domain/version/suite accepted")
		}
	}
	offsets := []int{len(prefix("item-ciphertext")), len(prefix("item-ciphertext")) + 4 + len(pair.MetadataEnvelope)}
	for _, off := range offsets {
		for _, n := range []uint32{0, 49, 65537, 0xffffffff} {
			b := bytes.Clone(good)
			binary.BigEndian.PutUint32(b[off:], n)
			if _, e := ParseItemCiphertextPair(b); e == nil {
				t.Fatal("malformed length framing accepted")
			}
		}
	}
	if _, e := ParseItemCiphertextPair(make([]byte, MaxItemCiphertextPairBytes+1)); e == nil {
		t.Fatal("aggregate cap bypass")
	}
	for field := 0; field < 2; field++ {
		for _, classification := range []byte{0, 3, 255} {
			p := clone(t, pair)
			if field == 0 {
				p.MetadataEnvelope[21] = classification
			} else {
				p.SecretEnvelope[21] = classification
			}
			if _, e := EncodeItemCiphertextPair(p); e == nil {
				t.Fatal("unknown item classification")
			}
		}
	}
	// Same unframed bytes admit two different structurally valid segmentations.
	// Domain+length framing must retain different immutable pair identities.
	m, s := syntheticEnvelope(50, 1, 0), syntheticEnvelope(50, 2, 0)
	a := ItemCiphertextPair{bytes.Clone(m), append(bytes.Clone(s), s...)}
	b := ItemCiphertextPair{append(bytes.Clone(m), s...), bytes.Clone(s)}
	if !bytes.Equal(append(bytes.Clone(a.MetadataEnvelope), a.SecretEnvelope...), append(bytes.Clone(b.MetadataEnvelope), b.SecretEnvelope...)) {
		t.Fatal("segmentation test setup")
	}
	ah, e := ItemCiphertextDigest(a)
	bh, failure := ItemCiphertextDigest(b)
	if e != nil || failure != nil || bytes.Equal(ah, bh) {
		t.Fatal("unframed ambiguity collapsed pair identity")
	}
}

func TestItemPairBindsBothExactEnvelopesAndRegeneratedRequest(t *testing.T) {
	f := itemFixture(t)
	v := f.Vectors[0]
	pair := ItemCiphertextPair{unhex(t, v.MetadataEnvelope), unhex(t, v.SecretEnvelope)}
	h, e := ItemCiphertextDigest(pair)
	if e != nil {
		t.Fatal(e)
	}
	for field := 0; field < 2; field++ {
		p := clone(t, pair)
		var envelope []byte
		if field == 0 {
			envelope = p.MetadataEnvelope
		} else {
			envelope = p.SecretEnvelope
		}
		for _, off := range []int{22, 33, len(envelope) - 17, len(envelope) - 1} {
			p = clone(t, pair)
			if field == 0 {
				p.MetadataEnvelope[off] ^= 1
			} else {
				p.SecretEnvelope[off] ^= 1
			}
			other, e := ItemCiphertextDigest(p)
			if e != nil || bytes.Equal(h, other) {
				t.Fatal("same-revision ciphertext/nonce/tag mutation not bound")
			}
		}
	}
	for _, incorrect := range [][]byte{pair.MetadataEnvelope, pair.SecretEnvelope, append(bytes.Clone(pair.MetadataEnvelope), pair.SecretEnvelope...), []byte(hex.EncodeToString(independentlyFramedPair(pair.MetadataEnvelope, pair.SecretEnvelope)))} {
		raw := sha256.Sum256(incorrect)
		if bytes.Equal(h, raw[:]) {
			t.Fatal("unframed/incomplete/text digest accepted")
		}
	}
	request := fixture(t)
	for _, r := range request.Projection.Resources {
		if !bytes.Equal(r.ItemCiphertextDigest, h) {
			t.Fatal("request golden did not consume exact pair digest")
		}
	}
	// Existing RFC0002 cryptobox independently authenticates the real synthetic
	// fixture. The new pair codec itself performs no decryption or GCM validation.
	c := f.SyntheticContext
	for _, x := range []struct {
		class     cryptobox.Classification
		key, want string
		envelope  []byte
	}{{cryptobox.ClassificationMetadata, c.MetadataKeyHex, c.MetadataPlaintextHex, pair.MetadataEnvelope}, {cryptobox.ClassificationSecret, c.SecretKeyHex, c.SecretPlaintextHex, pair.SecretEnvelope}} {
		context := cryptobox.ItemContext{OrganizationID: c.OrganizationID, VaultID: c.VaultID, ItemID: c.ItemID, Revision: c.Revision, Classification: x.class}
		plaintext, e := cryptobox.Open(unhex(t, x.key), context, x.envelope)
		if e != nil || !bytes.Equal(plaintext, unhex(t, x.want)) {
			t.Fatal("existing RFC0002 could not authenticate synthetic pair")
		}
		clear(plaintext)
	}
	forged := clone(t, pair)
	forged.SecretEnvelope[len(forged.SecretEnvelope)-1] ^= 1
	if _, e := ItemCiphertextDigest(forged); e != nil {
		t.Fatal("structural digest must not falsely claim to authenticate GCM")
	}
	context := cryptobox.ItemContext{OrganizationID: c.OrganizationID, VaultID: c.VaultID, ItemID: c.ItemID, Revision: c.Revision, Classification: cryptobox.ClassificationSecret}
	if _, e := cryptobox.Open(unhex(t, c.SecretKeyHex), context, forged.SecretEnvelope); e == nil {
		t.Fatal("forged tag setup")
	}
}

func FuzzItemCiphertextPair(f *testing.F) {
	for _, v := range itemFixture(f).Vectors {
		f.Add(unhex(f, v.PreimageHex))
	}
	f.Add([]byte{})
	f.Add(make([]byte, MaxItemCiphertextPairBytes+1))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxItemCiphertextPairBytes+1 {
			return
		}
		p, e := ParseItemCiphertextPair(b)
		if e != nil {
			if p.MetadataEnvelope != nil || p.SecretEnvelope != nil {
				t.Fatal("failed parse returned partial pair")
			}
			return
		}
		got, e := EncodeItemCiphertextPair(p)
		if e != nil || !bytes.Equal(got, b) {
			t.Fatal("accepted noncanonical pair")
		}
	})
}
