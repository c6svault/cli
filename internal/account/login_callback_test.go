package account

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginRejectsMalformedCallbacksAndAcceptsOnlyOne(t *testing.T) {
	var exchanges atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		exchanges.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	service := NewLoginService()
	service.Timeout = 3 * time.Second
	service.OpenURL = func(value string) error {
		authorization, err := url.Parse(value)
		if err != nil {
			t.Fatal(err)
		}
		callback, err := url.Parse(authorization.Query().Get("redirect_uri"))
		if err != nil {
			t.Fatal(err)
		}
		parameters := url.Values{"state": {authorization.Query().Get("app_state")}, "code": {strings.Repeat("C", 43)}}
		callback.RawQuery = parameters.Encode()
		cases := []struct {
			name   string
			change func(*http.Request)
			status int
		}{
			{"wrong-host", func(r *http.Request) { r.Host = "localhost" }, 400},
			{"duplicate-state", func(r *http.Request) { r.URL.RawQuery += "&state=other" }, 400},
			{"extra-member", func(r *http.Request) { r.URL.RawQuery += "&unexpected=value" }, 400},
			{"encoded-path", func(r *http.Request) { r.URL.RawPath = "/oauth/%63allback" }, 400},
			{"body", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")); r.ContentLength = 1 }, 400},
			{"wrong-state", func(r *http.Request) { r.URL.RawQuery = "state=wrong&code=" + strings.Repeat("C", 43) }, 400},
			{"oversized", func(r *http.Request) { r.URL.RawQuery += "&result=" + strings.Repeat("x", 600) }, 400},
			{"mixed-outcome", func(r *http.Request) { r.URL.RawQuery += "&result=cancelled" }, 400},
			{"wrong-method", func(r *http.Request) { r.Method = "POST" }, 405},
			{"head", func(r *http.Request) { r.Method = "HEAD" }, 400},
			{"accepted", func(*http.Request) {}, 200},
			{"replay", func(*http.Request) {}, 409},
		}
		for _, tc := range cases {
			req, _ := http.NewRequest("GET", callback.String(), nil)
			tc.change(req)
			response, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(tc.name, err)
			}
			_ = response.Body.Close()
			if response.StatusCode != tc.status {
				t.Fatalf("%s: status %d", tc.name, response.StatusCode)
			}
		}
		return nil
	}
	if _, err := service.Login(context.Background(), server.URL, "google"); err == nil {
		t.Fatal("rejected synthetic exchange accepted")
	}
	if exchanges.Load() != 1 {
		t.Fatal("callback replay exchanged another code")
	}
}

func TestLoginCancellationAndRedirectNeverExchangeCredentials(t *testing.T) {
	service := NewLoginService()
	ctx, cancel := context.WithCancel(context.Background())
	service.OpenURL = func(string) error { cancel(); return nil }
	if _, err := service.Login(ctx, "https://synthetic.invalid", "google"); err == nil {
		t.Fatal("cancelled login accepted")
	}
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Store(true) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	if _, err := service.Refresh(context.Background(), redirect.URL, strings.Repeat("R", 43)); err == nil {
		t.Fatal("redirect accepted")
	}
	if leaked.Load() {
		t.Fatal("refresh credential followed redirect")
	}
}
