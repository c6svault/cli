package actionintent

import "testing"

func FuzzOpenForChannel(f *testing.F) {
	f.Add([]byte("c6s.request.intent.v2\x00"))
	f.Add([]byte("not-an-envelope"))
	f.Fuzz(func(t *testing.T, envelope []byte) {
		if len(envelope) > maximumJSON+4<<10 {
			t.Skip()
		}
		intent, err := OpenForChannel(testChannelKey, testBinding, envelope)
		if err == nil && Validate(intent) != nil {
			t.Fatal("OpenForChannel accepted an invalid action intent")
		}
	})
}
