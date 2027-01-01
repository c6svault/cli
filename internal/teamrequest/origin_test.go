package teamrequest

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestFrozenASCIIOriginConformance(t *testing.T) {
	raw, err := os.ReadFile("testdata/team-request-origin-v1-candidate.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name, Origin, EncodedHex string
			Accept                   bool
		}
	}
	if err = json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Cases) != 81 {
		t.Fatal("unexpected frozen origin corpus size")
	}
	f := fixture(t)
	for _, v := range vectors.Cases {
		t.Run(v.Name, func(t *testing.T) {
			w := newWriter(258)
			w.origin(v.Origin)
			encoded, err := w.result()
			if (err == nil) != v.Accept {
				t.Fatal("origin classification differs from frozen contract")
			}
			if v.Accept && !bytes.Equal(encoded, unhex(t, v.EncodedHex)) {
				t.Fatal("exact origin bytes differ")
			}
			p := clone(t, f.Projection)
			p.Origin = v.Origin
			_, err = EncodeProjection(p)
			if (err == nil) != v.Accept {
				t.Fatal("P origin classification differs")
			}
			i := clone(t, f.Intent)
			i.Binding.Origin = v.Origin
			_, err = EncodeIntent(i)
			if (err == nil) != v.Accept {
				t.Fatal("I origin classification differs")
			}
			a := clone(t, f.Audience)
			a.Origin = v.Origin
			_, err = EncodeAudience(a)
			if (err == nil) != v.Accept {
				t.Fatal("A origin classification differs")
			}
		})
	}
}
