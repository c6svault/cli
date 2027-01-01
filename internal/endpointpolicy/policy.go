// Package endpointpolicy separates the service selector from HTTP
// transport. Version2's stable pair is authorized by the reviewed release and
// ordinary HTTPS; it is not a cryptographic continuity proof.
package endpointpolicy

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

const Version = 2
const LegacyIdentity = "https://c6s.whitekiwi.link"
const Identity = "https://api.c6s.app"

// StableTransport is where stable clients connect. Identity is a permanent label
// in stored and signed records; nothing connects to it.
const StableTransport = "https://api.c6svault.com"
const ProductionServiceID = "urn:c6s:service:production"

var ErrEndpoint = errors.New("service endpoint was rejected")
var ErrTransport = errors.New("service transport failed or redirected")

func Logical(origin string) (string, error) {
	if origin == LegacyIdentity || origin == Identity || origin == StableTransport {
		return Identity, nil
	}
	u, e := url.Parse(origin)
	if e != nil {
		return "", ErrEndpoint
	}
	host := strings.TrimRight(u.Hostname(), ".")
	// net/http applies IDNA mapping; require explicit ASCII host spelling so
	// Unicode lookalikes cannot acquire a second stable profile namespace.
	for _, r := range host {
		if r > 127 {
			return "", ErrEndpoint
		}
	}
	if strings.EqualFold(host, "c6s.whitekiwi.link") || strings.EqualFold(host, "api.c6s.app") || strings.EqualFold(host, "api.c6svault.com") {
		return "", ErrEndpoint
	}
	return origin, nil // Existing alpha/custom identities are not stable aliases.
}

// SameService admits only the compiled exact production pair or an unchanged
// custom origin. It is for historical plan bindings, not a trust proof.
func SameService(a, b string) bool {
	left, err := Logical(a)
	if err != nil {
		return false
	}
	right, err := Logical(b)
	return err == nil && left != "" && left == right
}

func ServiceID(origin string) string {
	if origin == Identity {
		return ProductionServiceID
	}
	return ""
}
func Transport(origin string) (string, error) {
	logical, e := Logical(origin)
	if e != nil {
		return "", e
	}
	if logical == Identity {
		return StableTransport, nil
	}
	return logical, nil
}

type HTTPClient interface {
	Do(*http.Request) (*http.Response, error)
}
type guarded struct{ base HTTPClient }

func Guard(c HTTPClient) HTTPClient                          { return guarded{c} }
func (g guarded) Do(r *http.Request) (*http.Response, error) { return Do(g.base, r) }
func Do(c HTTPClient, r *http.Request) (*http.Response, error) {
	if c == nil {
		return nil, ErrTransport
	}
	if client, ok := c.(*http.Client); ok {
		copy := *client
		copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		c = &copy
	}
	response, e := c.Do(r)
	if e != nil {
		return nil, ErrTransport
	}
	if response == nil {
		return nil, ErrTransport
	}
	if (response.StatusCode >= 300 && response.StatusCode < 400) || (response.Request != nil && (response.Request.URL == nil || response.Request.URL.String() != r.URL.String())) {
		if response.Body != nil {
			response.Body.Close()
		}
		return nil, ErrTransport
	}
	return response, nil
}
