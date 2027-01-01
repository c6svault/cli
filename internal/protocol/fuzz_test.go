package protocol

import "testing"

func FuzzDecodeApprovalFixture(f *testing.F) {
	f.Add(approvalV1Fixture)
	f.Add([]byte(`{"payload":{}}`))
	f.Add([]byte("not-json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128<<10 {
			t.Skip()
		}
		fixture, err := DecodeFixture(data)
		if err != nil {
			return
		}
		first, err := fixture.Payload.CanonicalBytes()
		if err != nil {
			t.Fatalf("decoded fixture has invalid payload: %v", err)
		}
		second, err := fixture.Payload.CanonicalBytes()
		if err != nil || string(first) != string(second) {
			t.Fatal("canonical approval encoding is not deterministic")
		}
	})
}
