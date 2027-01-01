package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/endpointpolicy"
)

type bindingVector struct {
	Schema          string            `json:"schema"`
	RegistrationKey string            `json:"registrationKey"`
	Request         map[string]string `json:"request"`
}
type bindingReadOnlyState struct {
	*memoryState
	mutations int
}

func (s *bindingReadOnlyState) Set(string, []byte) error {
	s.mutations++
	return errors.New("unexpected state write")
}
func (s *bindingReadOnlyState) Delete(string) error {
	s.mutations++
	return errors.New("unexpected state delete")
}
func bindingFixture(t *testing.T) (*bindingReadOnlyState, account.Profile, deviceidentity.PublicIdentity, Registration, deviceResponse, bindingVector) {
	t.Helper()
	raw, e := os.ReadFile("testdata/device-session-binding-v1.json")
	if e != nil {
		t.Fatal("public contract vector")
	}
	var vector bindingVector
	if json.Unmarshal(raw, &vector) != nil || vector.Schema != "c6s.existing-device-session-binding.v1" {
		t.Fatal("public contract schema")
	}
	enc, e := base64.RawURLEncoding.Strict().DecodeString(vector.Request["encryptionPublicKey"])
	if e != nil {
		t.Fatal("public encryption vector")
	}
	sig, e := base64.RawURLEncoding.Strict().DecodeString(vector.Request["signingPublicKey"])
	if e != nil {
		t.Fatal("public signing vector")
	}
	now := time.Now().UTC().Truncate(time.Second)
	p := account.Profile{ID: "synthetic-original", Alias: "original", Server: endpointpolicy.Identity, UserID: "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: now.Add(time.Hour)}
	r := Registration{Version: 1, ProfileID: p.ID, DeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", IdempotencyKey: vector.RegistrationKey, RegisteredAt: now}
	b, _ := json.Marshal(r)
	state := &bindingReadOnlyState{memoryState: &memoryState{values: map[string][]byte{stateAccount(p.ID): b}}, mutations: 0}
	d := deviceResponse{ID: r.DeviceID, OrganizationID: p.OrganizationID, Name: "DEMO PREVIEW original", Kind: "cli", TrustState: "trusted", EncryptionPublicKey: vector.Request["encryptionPublicKey"], SigningPublicKey: vector.Request["signingPublicKey"], CreatedAt: now}
	return state, p, deviceidentity.PublicIdentity{EncryptionPublicKey: enc, SigningPublicKey: sig}, r, d, vector
}
func bindingResponse(v any, status int) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(b))}
}
func TestRetainedBindingContractNeverRegistersOrRewritesState(t *testing.T) {
	for _, trust := range []string{"trusted", "pending"} {
		t.Run(trust, func(t *testing.T) {
			state, p, keys, reg, device, vector := bindingFixture(t)
			device.TrustState = trust
			original := append([]byte(nil), state.values[stateAccount(p.ID)]...)
			calls := []string{}
			client := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "api.c6svault.com" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("T", 43) {
					t.Fatal("transport or credential destination")
				}
				calls = append(calls, r.Method+" "+r.URL.Path)
				if r.URL.Path == "/v1/me" {
					return bindingResponse(CurrentAccount{ID: p.UserID, PersonalOrganizationID: p.OrganizationID, State: "active", CreatedAt: device.CreatedAt}, 200), nil
				}
				if r.Method == http.MethodGet {
					return bindingResponse(device, 200), nil
				}
				if r.Method != http.MethodPost || r.URL.Path != "/v1/organizations/"+p.OrganizationID+"/devices/"+reg.DeviceID+"/session-binding" || r.Header.Get("Idempotency-Key") != vector.RegistrationKey {
					t.Fatal("registration fallback or changed capability")
				}
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil || !reflect.DeepEqual(body, vector.Request) {
					t.Fatal("binding body differs from accepted contract")
				}
				return bindingResponse(device, 200), nil
			})
			s := NewServiceForTest(client, state, bytes.NewReader(nil), time.Now)
			owner, e := s.CaptureRebind(p, keys)
			if e != nil {
				t.Fatal(e)
			}
			for range 2 {
				got, e := s.RebindCaptured(context.Background(), p, strings.Repeat("T", 43), owner)
				if e != nil || got.ID != reg.DeviceID {
					t.Fatal("binding rejected", e)
				}
			}
			if len(calls) != 6 || state.mutations != 0 || !bytes.Equal(original, state.values[stateAccount(p.ID)]) || p.Server != endpointpolicy.Identity {
				t.Fatal("retained state changed")
			}
		})
	}
}
func TestRetainedBindingDenialsAndUncertainResponsesHaveNoFallback(t *testing.T) {
	for _, name := range []string{"404", "409", "503", "wrong_account", "wrong_org", "wrong_device", "wrong_kind", "revoked", "wrong_keys", "get_wrong_keys", "201", "mime", "trailing", "lost", "cancel", "forgotten_during_get", "changed_during_post"} {
		t.Run(name, func(t *testing.T) {
			state, p, keys, _, device, _ := bindingFixture(t)
			original := append([]byte(nil), state.values[stateAccount(p.ID)]...)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			posts := 0
			s := NewServiceForTest(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/v1/me" {
					current := CurrentAccount{ID: p.UserID, PersonalOrganizationID: p.OrganizationID, State: "active", CreatedAt: device.CreatedAt}
					if name == "wrong_account" {
						current.ID = "usr_01ARZ3NDEKTSV4RRFFQ69G5FAW"
					}
					return bindingResponse(current, 200), nil
				}
				if r.Method == http.MethodGet {
					value := device
					if name == "get_wrong_keys" {
						value.SigningPublicKey = value.EncryptionPublicKey
					}
					if name == "forgotten_during_get" {
						delete(state.values, stateAccount(p.ID))
					}
					return bindingResponse(value, 200), nil
				}
				posts++
				if !strings.HasSuffix(r.URL.Path, "/session-binding") {
					t.Fatal("registration fallback")
				}
				value := device
				status := 200
				switch name {
				case "404":
					status = 404
				case "409":
					status = 409
				case "503":
					status = 503
				case "wrong_org":
					value.OrganizationID = "org_01ARZ3NDEKTSV4RRFFQ69G5FAW"
				case "wrong_device":
					value.ID = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAW"
				case "wrong_kind":
					value.Kind = "ios"
				case "revoked":
					value.TrustState = "revoked"
				case "wrong_keys":
					value.SigningPublicKey = value.EncryptionPublicKey
				case "201":
					status = 201
				case "lost":
					return nil, errors.New("DEMO transport error")
				case "cancel":
					cancel()
				case "changed_during_post":
					state.values[stateAccount(p.ID)] = []byte("DEMO changed registration")
				}
				response := bindingResponse(value, status)
				if name == "mime" {
					response.Header.Set("Content-Type", "text/plain")
				}
				if name == "trailing" {
					b, _ := json.Marshal(value)
					response.Body = io.NopCloser(bytes.NewReader(append(b, []byte("{}")...)))
				}
				return response, nil
			}), state, bytes.NewReader(nil), time.Now)
			owner, e := s.CaptureRebind(p, keys)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.RebindCaptured(ctx, p, strings.Repeat("T", 43), owner); e == nil {
				t.Fatal("invalid binding accepted")
			}
			if state.mutations != 0 || posts > 1 {
				t.Fatal("binding wrote/retried")
			}
			if name != "forgotten_during_get" && name != "changed_during_post" && !bytes.Equal(original, state.values[stateAccount(p.ID)]) {
				t.Fatal("registration changed")
			}
		})
	}
}
func TestRequiredOriginalRegistrationRejectsAmbiguityBeforeNetwork(t *testing.T) {
	for _, name := range []string{"missing", "missing_key", "noncanonical", "padded", "duplicate", "case_alias", "trailing", "wrong_profile", "partial", "locked"} {
		t.Run(name, func(t *testing.T) {
			state, p, keys, r, _, _ := bindingFixture(t)
			switch name {
			case "missing":
				delete(state.values, stateAccount(p.ID))
			case "missing_key":
				r.IdempotencyKey = ""
			case "noncanonical":
				r.IdempotencyKey = strings.Repeat("A", 42) + "B"
			case "padded":
				r.IdempotencyKey += "="
			case "wrong_profile":
				r.ProfileID = "different"
			case "partial":
				r.DeviceID = ""
			}
			if name != "missing" {
				b, _ := json.Marshal(r)
				switch name {
				case "duplicate":
					b = append([]byte(`{"idempotencyKey":"duplicate",`), b[1:]...)
				case "case_alias":
					b = append([]byte(`{"IdempotencyKey":"duplicate",`), b[1:]...)
				case "trailing":
					b = append(b, []byte("{}")...)
				}
				state.values[stateAccount(p.ID)] = b
			}
			calls := 0
			s := NewServiceForTest(roundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("no network") }), state, bytes.NewReader(nil), time.Now)
			if name == "locked" {
				s.state = unreadableBindingState{}
			}
			if _, e := s.Rebind(context.Background(), p, strings.Repeat("T", 43), keys); e == nil || calls != 0 || state.mutations != 0 {
				t.Fatal("invalid capability reached network or mutation")
			}
		})
	}
}

type unreadableBindingState struct{}

func (unreadableBindingState) Get(string) ([]byte, error) { return nil, errors.New("locked DEMO") }
func (unreadableBindingState) Set(string, []byte) error   { return errors.New("no write") }
func (unreadableBindingState) Delete(string) error        { return errors.New("no write") }
func (unreadableBindingState) Protection() string         { return "DEMO PREVIEW" }
