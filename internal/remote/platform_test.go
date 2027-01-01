package remote

import (
	"net/http"
	"testing"
)

func TestClientPlatformNamesOnlySupportedSystems(t *testing.T) {
	for goos, want := range map[string]string{"darwin": "macos", "linux": "linux", "windows": "windows", "freebsd": ""} {
		request, err := http.NewRequest(http.MethodPost, "https://example.invalid", nil)
		if err != nil {
			t.Fatal(err)
		}
		setClientPlatform(request, goos)
		if got := request.Header.Get("C6S-Client-Platform"); got != want {
			t.Fatalf("%s reported as %q", goos, got)
		}
	}
}
