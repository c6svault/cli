package command

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/endpointpolicy"
	"github.com/c6svault/cli/internal/remote"
)

type loginPublicIdentity struct{ keys deviceidentity.PublicIdentity }

func (loginPublicIdentity) Setup() (deviceidentity.SetupResult, error) {
	panic("retained login attempted identity creation")
}
func (loginPublicIdentity) Sign([]byte) ([]byte, error) {
	panic("retained login attempted an uncontracted signature")
}

func (s loginPublicIdentity) PublicIdentity() (deviceidentity.PublicIdentity, error) {
	return s.keys, nil
}
func TestExplicitLoginAdoptsOnlyAfterExistingBindingAndKeepsOriginalOwner(t *testing.T) {
	for _, name := range []string{"success", "explicit_transport_alias", "404", "409", "503", "missing_capability", "late_remove", "late_logout", "fresh_profile"} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			path := filepath.Join(t.TempDir(), "accounts.json")
			profiles := account.NewFileStore(path)
			tokens := &logoutTokens{values: map[string][]byte{}}
			manager := account.Manager{Profiles: profiles, Tokens: tokens}
			userID := "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV"
			orgID := "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
			deviceID := "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
			var p account.Profile
			var e error
			if name != "fresh_profile" {
				p, e = manager.StoreRefreshableSession(endpointpolicy.Identity, "google", "original", strings.Repeat("A", 43), strings.Repeat("R", 43), userID, orgID, now.Add(time.Hour), now.Add(24*time.Hour), now)
				if e != nil {
					t.Fatal("fixture account")
				}
			}
			before, _ := os.ReadFile(path)
			oldCredential := append([]byte(nil), tokens.values[p.ID]...)
			x1, y1 := elliptic.P256().ScalarBaseMult([]byte{1})
			x2, y2 := elliptic.P256().ScalarBaseMult([]byte{2})
			keys := deviceidentity.PublicIdentity{EncryptionPublicKey: elliptic.Marshal(elliptic.P256(), x1, y1), SigningPublicKey: elliptic.Marshal(elliptic.P256(), x2, y2)}
			registration := remote.Registration{Version: 1, ProfileID: p.ID, DeviceID: deviceID, IdempotencyKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), RegisteredAt: now}
			if name == "missing_capability" {
				registration.IdempotencyKey = ""
			}
			rawReg, _ := json.Marshal(registration)
			state := &logoutTokens{values: map[string][]byte{}}
			if name != "fresh_profile" {
				state.values["remote-device-v1:"+p.ID] = append([]byte(nil), rawReg...)
			}
			opens, posts, exchanges := 0, 0, 0
			client := &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "api.c6svault.com" {
					t.Fatal("HTTP used logical origin")
				}
				if r.URL.Path == "/v1/auth/native/token" {
					exchanges++
					return loginJSON(map[string]any{"accessToken": strings.Repeat("B", 43), "refreshToken": strings.Repeat("S", 43), "tokenType": "Bearer", "expiresAt": now.Add(2 * time.Hour), "refreshExpiresAt": now.Add(48 * time.Hour), "user": map[string]any{"id": userID, "personalOrganizationId": orgID, "state": "active", "createdAt": now}}, 200), nil
				}
				if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("B", 43) {
					t.Fatal("binding did not use fresh session")
				}
				if r.URL.Path == "/v1/me" {
					return loginJSON(remote.CurrentAccount{ID: userID, PersonalOrganizationID: orgID, State: "active", CreatedAt: now}, 200), nil
				}
				device := map[string]any{"id": deviceID, "organizationId": orgID, "name": "DEMO PREVIEW", "kind": "cli", "trustState": "trusted", "encryptionPublicKey": base64.RawURLEncoding.EncodeToString(keys.EncryptionPublicKey), "signingPublicKey": base64.RawURLEncoding.EncodeToString(keys.SigningPublicKey), "createdAt": now, "lastSeenAt": nil}
				if r.Method == http.MethodGet {
					return loginJSON(device, 200), nil
				}
				posts++
				if !strings.HasSuffix(r.URL.Path, "/session-binding") {
					t.Fatal("registration fallback")
				}
				current, _ := os.ReadFile(path)
				if !bytes.Equal(current, before) || !bytes.Equal(tokens.values[p.ID], oldCredential) {
					t.Fatal("credential/profile adopted before binding200")
				}
				status := 200
				switch name {
				case "404":
					status = 404
				case "409":
					status = 409
				case "503":
					status = 503
				}
				return loginJSON(device, status), nil
			})}
			login := account.NewLoginService()
			login.HTTPClient = client
			login.Now = func() time.Time { return now }
			login.OpenURL = func(v string) error {
				opens++
				authorization, e := url.Parse(v)
				if e != nil || authorization.Host != "api.c6svault.com" {
					t.Fatal("browser used logical origin")
				}
				if name == "late_remove" {
					if _, e = account.NewFileStore(path).Remove(p.ID); e != nil {
						t.Fatal("fixture remove")
					}
				}
				if name == "late_logout" {
					off := account.NewLoginService()
					off.HTTPClient = &http.Client{Transport: logoutTransport(func(*http.Request) (*http.Response, error) { return nil, errors.New("DEMO offline") })}
					if _, e = (account.Manager{Profiles: account.NewFileStore(path), Tokens: tokens}).Logout(context.Background(), off); e != nil {
						t.Fatal("fixture logout")
					}
				}
				callback, e := url.Parse(authorization.Query().Get("redirect_uri"))
				if e != nil {
					t.Fatal("fixture callback")
				}
				callback.RawQuery = url.Values{"state": {authorization.Query().Get("app_state")}, "code": {strings.Repeat("C", 43)}}.Encode()
				response, e := http.Get(callback.String())
				if e != nil {
					t.Fatal("fixture callback")
				}
				response.Body.Close()
				return nil
			}
			binder := remote.NewServiceForTest(client, state, bytes.NewReader(nil), func() time.Time { return now })
			args := []string{"login", "--json"}
			if name == "explicit_transport_alias" {
				args = append(args, "--server", endpointpolicy.StableTransport)
			}
			var stdout, stderr bytes.Buffer
			code := runAccount(args, &stdout, &stderr, profiles, account.NewRefreshingStore(profiles, tokens, login), login, loginPublicIdentity{keys}, binder, nil, endpointpolicy.Identity)
			success := name == "success" || name == "explicit_transport_alias" || name == "fresh_profile"
			if success {
				if code != 0 {
					t.Fatal("valid login rejected")
				}
				doc, e := profiles.List()
				if e != nil || len(doc.Profiles) != 1 || doc.Profiles[0].Server != endpointpolicy.Identity || (name != "fresh_profile" && doc.Profiles[0].ID != p.ID) {
					t.Fatal("profile identity changed")
				}
			} else {
				if code == 0 || stdout.Len() != 0 {
					t.Fatal("failed login adopted/output credential")
				}
				if name != "late_remove" && name != "late_logout" {
					after, _ := os.ReadFile(path)
					if !bytes.Equal(after, before) || !bytes.Equal(oldCredential, tokens.values[p.ID]) {
						t.Fatal("failure changed retained bytes")
					}
				}
				if name == "late_remove" || name == "late_logout" {
					if _, e = profiles.Resolve(p.ID); e == nil {
						t.Fatal("late callback recreated profile")
					}
				}
			}
			if name != "fresh_profile" && !bytes.Equal(rawReg, state.values["remote-device-v1:"+p.ID]) {
				t.Fatal("registration rewritten")
			}
			if name == "missing_capability" && (opens != 0 || exchanges != 0) {
				t.Fatal("missing capability opened OAuth")
			}
			if name == "fresh_profile" && (posts != 0 || len(state.values) != 0) {
				t.Fatal("fresh login enrolled a device")
			}
			if strings.Contains(stdout.String(), strings.Repeat("B", 43)) || strings.Contains(stderr.String(), strings.Repeat("S", 43)) {
				t.Fatal("credential leaked")
			}
		})
	}
}
func loginJSON(v any, status int) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(b))}
}
