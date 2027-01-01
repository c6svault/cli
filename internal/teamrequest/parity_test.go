package teamrequest

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestExportSyntheticParity optionally writes only PUBLIC test vectors for an
// independent implementation. Production callers never invoke this test helper.
func TestExportSyntheticParity(t *testing.T) {
	path := os.Getenv("C6S_TEAM_REQUEST_PARITY_OUT")
	if path == "" {
		t.Skip("optional independent synthetic parity export")
	}
	f := fixture(t)
	pairVector := itemFixture(t).Vectors[0]
	pairBytes, err := EncodeItemCiphertextPair(ItemCiphertextPair{unhex(t, pairVector.MetadataEnvelope), unhex(t, pairVector.SecretEnvelope)})
	if err != nil {
		t.Fatal(err)
	}
	var cases []map[string]any
	for _, variant := range []string{"base", "unicode", "windows", "minimum-duration", "maximum-duration", "maximum-text", "maximum-arguments"} {
		i := clone(t, f.Intent)
		switch variant {
		case "unicode":
			i.Binding.RequestID = "요청-\ufeff-demo"
			i.Summary = "\ufeff사용자가 검토하는 데모"
			i.Arguments = []string{"🧪", "e\u0301", "é", ""}
			i.WorkingDirectory = ""
		case "windows":
			i.Executable = "C:\\Tools\\demo.exe"
			i.WorkingDirectory = "D:/demo"
		case "minimum-duration":
			i.Binding.ApprovalTTLSeconds = 1
			i.Binding.ExecutionTTLSeconds = 1
			i.Binding.ExpiresAt = i.Binding.IssuedAt + 1
		case "maximum-duration":
			i.Binding.ApprovalTTLSeconds = 86400
			i.Binding.ExecutionTTLSeconds = 86400
			i.Binding.ExpiresAt = i.Binding.IssuedAt + 86400
		case "maximum-text":
			i.Binding.RequestID = strings.Repeat("r", 128)
			i.Summary = strings.Repeat("s", 4096)
			i.Arguments = []string{strings.Repeat("a", 4096)}
		case "maximum-arguments":
			i.Arguments = make([]string, 256)
		}
		n := int64(410)
		sign := func(h []byte) ([]byte, error) { n++; return syntheticSign(h, 11, n), nil }
		created, e := Create(i, i.Binding, InitialAudience{f.Audience.AudienceGeneration, f.Audience.Recipients}, randomFixture(t), sign)
		if e != nil {
			t.Fatal(e)
		}
		c, e := ParseCreation(created.Creation)
		if e != nil {
			t.Fatal(e)
		}
		env, e := ParseEnvelope(c.Envelope)
		if e != nil {
			t.Fatal(e)
		}
		w, e := ParseDistribution(c.Distribution)
		if e != nil {
			t.Fatal(e)
		}
		ib, e := EncodeIntent(i)
		if e != nil {
			t.Fatal(e)
		}
		ab, e := EncodeAudience(w.Audience)
		if e != nil {
			t.Fatal(e)
		}
		packets := map[string]string{}
		for k, v := range map[string][]byte{"intent": ib, "projection": env.Projection, "envelope": c.Envelope, "audience": ab, "distribution": c.Distribution, "creation": created.Creation, "itemCiphertextPair": pairBytes, "sourceSignature": created.SourceSignature, "distributionSignature": created.DistributionSignature} {
			packets[k] = hex.EncodeToString(v)
		}
		cases = append(cases, map[string]any{"name": variant, "bytes": packets, "contentKey": f.CEK, "recipientScalars": []string{"1", "2"}})
	}
	b, e := json.MarshalIndent(map[string]any{"warning": "PUBLIC SYNTHETIC NON-PRODUCTION KEYS AND NONCES; not authority evidence", "cases": cases}, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, append(b, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
}
