package endpointpolicy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOnlyExactStablePairMapsToCurrentIdentity(t *testing.T) {
	for _, input := range []string{LegacyIdentity, Identity, StableTransport} {
		logical, e := Logical(input)
		if e != nil || logical != Identity {
			t.Fatal("stable identity changed")
		}
		transport, e := Transport(input)
		if e != nil || transport != StableTransport {
			t.Fatal("wrong stable transport")
		}
	}
	for _, input := range []string{LegacyIdentity + "/", LegacyIdentity + "?query=1", Identity + "/", StableTransport + "/", "https://C6S.whitekiwi.link", "https://api.c6s.app:443", "http://api.c6s.app", "https://api.c6svault.com:443", "https://API.c6svault.com", Identity + "?query=1", StableTransport + "#fragment", "https://api.c6s.app.", "https://api.c6s。app", "https://ａｐｉ.c6s.app"} {
		if _, e := Logical(input); e == nil {
			t.Fatal("near stable alias admitted")
		}
	}
	for _, input := range []string{"https://c6s.alpha.whitekiwi.link", "https://custom.example.invalid", "http://127.0.0.1:12345"} {
		logical, e := Logical(input)
		if e != nil || logical != input {
			t.Fatal("custom/alpha identity remapped")
		}
		transport, e := Transport(input)
		if e != nil || transport != input {
			t.Fatal("custom/alpha transport remapped")
		}
	}
}
func TestCredentialTransportNeverFollowsAnyRedirect(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var sink atomic.Int32
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/sink" {
					sink.Add(1)
					return
				}
				w.Header().Set("Location", server.URL+"/sink")
				w.WriteHeader(status)
			}))
			defer server.Close()
			original := server.Client()
			original.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
			r, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/session", strings.NewReader("DEMO PREVIEW body"))
			r.Header.Set("Authorization", "Bearer DEMO PREVIEW")
			if response, e := Guard(original).Do(r); e == nil || response != nil || sink.Load() != 0 {
				t.Fatal("credential/body redirect followed")
			}
		})
	}
}
func TestSuccessfulTransportReturnsOriginalResponse(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "DEMO PREVIEW") }))
	defer s.Close()
	r, _ := http.NewRequest(http.MethodGet, s.URL+"/v1/me", nil)
	response, e := Guard(s.Client()).Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("valid response rejected")
	}
}

func TestHistoricalPlanServiceComparisonIsExactAndSymmetric(t *testing.T) {
	for _, pair := range [][2]string{{LegacyIdentity, Identity}, {Identity, LegacyIdentity}, {Identity, Identity}, {"https://custom.example.invalid", "https://custom.example.invalid"}} {
		if !SameService(pair[0], pair[1]) {
			t.Fatal("valid historical service rejected")
		}
	}
	for _, other := range []string{"", LegacyIdentity + "/", Identity + "/", "https://api.c6s.app:443", "https://API.c6s.app", "https://api.c6s.app.", "https://c6s.alpha.whitekiwi.link", "https://other.example.invalid"} {
		if SameService(other, Identity) || SameService(Identity, other) {
			t.Fatal("unreviewed service alias accepted")
		}
	}
}
