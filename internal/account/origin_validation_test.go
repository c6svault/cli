package account

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
)

type originDeniedTransport struct{ calls int }

func (d *originDeniedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	d.calls++
	return nil, errors.New("unexpected credential transport")
}

func TestInvalidCustomOriginsRefuseBeforeCredentialsOrMetadataRepair(t *testing.T) {
	for _, origin := range []string{"https://custom.example/path", "http://custom.example", "https://owner@custom.example", "https://custom.example?query=x", "https://custom.example?", "https://custom.example#", "https://custom.example#fragment", "https:custom.example", "https://custom.example/%2f", "https://custom.example/", "https://api.c6s.app/"} {
		t.Run(origin, func(t *testing.T) {
			m, p, _ := adoptionFixture(t)
			raw, credential := rawAdoptionState(t, m, p)
			var doc Document
			if json.Unmarshal(raw, &doc) != nil {
				t.Fatal("fixture document")
			}
			doc.Profiles[0].Server = origin
			changed, _ := json.Marshal(doc)
			if err := os.WriteFile(m.Profiles.path, changed, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Profiles.Load(); err == nil {
				t.Fatal("invalid stored origin admitted")
			}
			d := &originDeniedTransport{}
			login := NewLoginService()
			login.HTTPClient = &http.Client{Transport: d}
			refreshed := NewRefreshingStore(m.Profiles, m.Tokens, login)
			if _, err := refreshed.Get(p.ID); err == nil {
				t.Fatal("invalid stored origin refreshed")
			}
			// A slash on an otherwise valid custom origin is normalized at explicit
			// login input, but is never accepted as noncanonical persisted metadata.
			if origin != "https://custom.example/" {
				if _, err := login.Refresh(context.Background(), origin, strings.Repeat("R", 43)); err == nil {
					t.Fatal("invalid refresh origin admitted")
				}
				if err := login.Revoke(context.Background(), origin, strings.Repeat("A", 43)); err == nil {
					t.Fatal("invalid revoke origin admitted")
				}
			}
			after, _ := os.ReadFile(m.Profiles.path)
			stored, _ := readStoredCredential(m.Tokens, p.ID)
			if d.calls != 0 || !bytes.Equal(after, changed) || !bytes.Equal(stored, credential) {
				t.Fatal("invalid origin caused transport or repair")
			}
		})
	}
}
func TestCustomOriginValidationRetainsSupportedOrigins(t *testing.T) {
	for _, origin := range []string{DefaultServer, "https://alpha.c6s.example", "https://custom.example:8443", "http://127.0.0.1:18273", "http://[::1]:18273"} {
		if got, err := validateServer(origin); err != nil || got != origin {
			t.Fatal("supported origin rejected", origin, err)
		}
	}
	if got, err := validateServer("https://api.c6s.app"); err != nil || got != DefaultServer {
		t.Fatal("stable logical origin changed")
	}
}
