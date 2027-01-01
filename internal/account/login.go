package account

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/c6svault/cli/internal/endpointpolicy"
)

var (
	ErrSessionRefreshRejected    = errors.New("session refresh was rejected")
	ErrSessionRefreshUnavailable = errors.New("session refresh is unavailable")
)

const DefaultServer = endpointpolicy.Identity

type LoginResult struct {
	Server           string    `json:"server"`
	Provider         string    `json:"provider"`
	UserID           string    `json:"userId"`
	OrganizationID   string    `json:"organizationId"`
	ExpiresAt        time.Time `json:"expiresAt"`
	RefreshExpiresAt time.Time `json:"-"`
	AccessToken      string    `json:"-"`
	RefreshToken     string    `json:"-"`
}

type BrowserOpener func(string) error

type LoginService struct {
	HTTPClient *http.Client
	OpenURL    BrowserOpener
	Listen     func(network, address string) (net.Listener, error)
	Random     io.Reader
	Now        func() time.Time
	Timeout    time.Duration
}

func NewLoginService() *LoginService {
	return &LoginService{
		HTTPClient: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, OpenURL: openExternalURL,
		Listen: listenLoopback, Random: rand.Reader, Now: time.Now, Timeout: 5 * time.Minute,
	}
}

type callbackResult struct {
	code string
	err  error
}

func (s *LoginService) Login(ctx context.Context, server, provider string) (LoginResult, error) {
	server, err := validateServer(server)
	if err != nil {
		return LoginResult{}, err
	}
	if provider != "google" && provider != "apple" {
		return LoginResult{}, errors.New("login provider must be google or apple")
	}
	listener, err := s.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return LoginResult{}, fmt.Errorf("bind login callback: %w", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", port)
	verifier, err := randomValue(s.Random)
	if err != nil {
		return LoginResult{}, err
	}
	appState, err := randomValue(s.Random)
	if err != nil {
		return LoginResult{}, err
	}
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	transport, err := endpointpolicy.Transport(server)
	if err != nil {
		return LoginResult{}, err
	}
	authorize, _ := url.Parse(transport + "/v1/auth/" + provider + "/authorize")
	query := authorize.Query()
	query.Set("intent", "login")
	query.Set("client", "cli")
	query.Set("code_challenge", challenge)
	query.Set("redirect_uri", redirectURI)
	query.Set("app_state", appState)
	authorize.RawQuery = query.Encode()

	resultChannel := make(chan callbackResult, 1)
	var used atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /oauth/callback", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
		parameters, queryErr := url.ParseQuery(request.URL.RawQuery)
		validQuery := queryErr == nil && len(request.URL.RawQuery) <= 512
		for key, values := range parameters {
			if len(values) != 1 || (key != "state" && key != "code" && key != "result") {
				validQuery = false
			}
		}
		if request.Method != http.MethodGet || request.Host != listener.Addr().String() || request.URL.EscapedPath() != "/oauth/callback" || request.ContentLength != 0 || len(request.TransferEncoding) > 0 || !validQuery ||
			(parameters.Get("code") != "" && parameters.Get("result") != "") {
			http.Error(writer, "c6s sign-in callback was invalid. Return to the terminal.", http.StatusBadRequest)
			return
		}
		if subtle.ConstantTimeCompare([]byte(request.URL.Query().Get("state")), []byte(appState)) != 1 {
			http.Error(writer, "c6s sign-in could not be verified. Return to the terminal.", http.StatusBadRequest)
			return
		}
		code := request.URL.Query().Get("code")
		resultCode := request.URL.Query().Get("result")
		if !used.CompareAndSwap(false, true) {
			http.Error(writer, "This sign-in callback was already used.", http.StatusConflict)
			return
		}
		if !validOpaqueValue(code) {
			if resultCode == "" {
				resultCode = "invalid"
			}
			select {
			case resultChannel <- callbackResult{err: loginOutcomeError(resultCode)}:
			default:
			}
			http.Error(writer, "c6s sign-in did not complete. Return to the terminal.", http.StatusBadRequest)
			return
		}
		select {
		case resultChannel <- callbackResult{code: code}:
			_, _ = io.WriteString(writer, "c6s sign-in complete. You can close this window.\n")
		default:
			http.Error(writer, "This sign-in callback was already used.", http.StatusConflict)
		}
	})
	serverHTTP := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 3 * time.Second, MaxHeaderBytes: 8192}
	defer serverHTTP.Close()
	go func() { _ = serverHTTP.Serve(listener) }()

	if err := s.OpenURL(authorize.String()); err != nil {
		return LoginResult{}, fmt.Errorf("open system browser: %w", err)
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	waitContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var callback callbackResult
	select {
	case callback = <-resultChannel:
	case <-waitContext.Done():
		return LoginResult{}, errors.New("login timed out or was cancelled")
	}
	if callback.err != nil {
		return LoginResult{}, callback.err
	}
	return s.exchange(waitContext, server, provider, callback.code, verifier)
}

func (s *LoginService) exchange(ctx context.Context, server, provider, code, verifier string) (LoginResult, error) {
	body, _ := json.Marshal(map[string]any{"client": "cli", "code": code, "codeVerifier": verifier, "sessionVersion": 2})
	transport, err := endpointpolicy.Transport(server)
	if err != nil {
		return LoginResult{}, ErrSessionRefreshUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, transport+"/v1/auth/native/token", bytes.NewReader(body))
	if err != nil {
		return LoginResult{}, errors.New("create token exchange")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := endpointpolicy.Do(s.HTTPClient, request)
	if err != nil {
		return LoginResult{}, errors.New("token exchange failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return LoginResult{}, errors.New("token exchange was rejected")
	}
	payload, err := decodeNativeSession(response.Body, s.Now().UTC())
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Server: server, Provider: provider, UserID: payload.User.ID,
		OrganizationID: payload.User.PersonalOrganizationID, ExpiresAt: payload.ExpiresAt.UTC(),
		RefreshExpiresAt: payload.RefreshExpiresAt.UTC(), AccessToken: payload.AccessToken,
		RefreshToken: payload.RefreshToken}, nil
}

type nativeSessionPayload struct {
	AccessToken      string    `json:"accessToken"`
	RefreshToken     string    `json:"refreshToken"`
	TokenType        string    `json:"tokenType"`
	ExpiresAt        time.Time `json:"expiresAt"`
	RefreshExpiresAt time.Time `json:"refreshExpiresAt"`
	User             struct {
		ID                     string    `json:"id"`
		PersonalOrganizationID string    `json:"personalOrganizationId"`
		State                  string    `json:"state"`
		CreatedAt              time.Time `json:"createdAt"`
	} `json:"user"`
}

func decodeNativeSession(reader io.Reader, now time.Time) (nativeSessionPayload, error) {
	var payload nativeSessionPayload
	decoder := json.NewDecoder(io.LimitReader(reader, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil || payload.TokenType != "Bearer" ||
		!validOpaqueValue(payload.AccessToken) || !validOpaqueValue(payload.RefreshToken) || payload.User.ID == "" || payload.User.PersonalOrganizationID == "" ||
		(payload.User.State != "active" && payload.User.State != "deletion_pending") || payload.User.CreatedAt.IsZero() ||
		payload.ExpiresAt.IsZero() || !payload.ExpiresAt.After(now) || !payload.RefreshExpiresAt.After(payload.ExpiresAt) {
		return nativeSessionPayload{}, errors.New("token exchange returned an invalid response")
	}
	return payload, nil
}

func (s *LoginService) Refresh(ctx context.Context, server, refreshToken string) (LoginResult, error) {
	if server == "" {
		return LoginResult{}, ErrSessionRefreshUnavailable
	}
	server, originErr := validateServer(server)
	if originErr != nil {
		return LoginResult{}, ErrSessionRefreshUnavailable
	}
	if !validOpaqueValue(refreshToken) {
		return LoginResult{}, ErrSessionRefreshRejected
	}
	body, _ := json.Marshal(map[string]string{"client": "cli", "refreshToken": refreshToken})
	transport, err := endpointpolicy.Transport(server)
	if err != nil {
		return LoginResult{}, ErrSessionRefreshUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, transport+"/v1/auth/native/refresh", bytes.NewReader(body))
	if err != nil {
		return LoginResult{}, ErrSessionRefreshUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := endpointpolicy.Do(s.HTTPClient, request)
	if err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", ErrSessionRefreshUnavailable, err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return LoginResult{}, ErrSessionRefreshRejected
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return LoginResult{}, ErrSessionRefreshUnavailable
	}
	payload, err := decodeNativeSession(response.Body, s.Now().UTC())
	if err != nil {
		return LoginResult{}, fmt.Errorf("%w: invalid response", ErrSessionRefreshUnavailable)
	}
	return LoginResult{Server: server, UserID: payload.User.ID, OrganizationID: payload.User.PersonalOrganizationID,
		ExpiresAt: payload.ExpiresAt.UTC(), RefreshExpiresAt: payload.RefreshExpiresAt.UTC(),
		AccessToken: payload.AccessToken, RefreshToken: payload.RefreshToken}, nil
}

func (s *LoginService) Revoke(ctx context.Context, server, token string) error {
	if server == "" {
		return errors.New("session revocation failed")
	}
	server, originErr := validateServer(server)
	if originErr != nil {
		return errors.New("session revocation failed")
	}
	if !validOpaqueValue(token) {
		return errors.New("account credential is invalid")
	}
	transport, err := endpointpolicy.Transport(server)
	if err != nil {
		return errors.New("session revocation failed")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, transport+"/v1/sessions/current", nil)
	if err != nil {
		return errors.New("create session revocation")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := endpointpolicy.Do(s.HTTPClient, request)
	if err != nil {
		return errors.New("session revocation failed")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode != http.StatusNoContent {
		return errors.New("session revocation failed")
	}
	return nil
}

func validateServer(value string) (string, error) {
	logical, policyErr := endpointpolicy.Logical(value)
	if policyErr != nil {
		return "", policyErr
	}
	value = logical
	if value == "" {
		value = DefaultServer
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" || parsed.ForceQuery || parsed.RawQuery != "" || strings.Contains(value, "#") ||
		(parsed.Scheme != "https" && !(parsed.Scheme == "http" && (parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "::1"))) {
		return "", errors.New("server must be an HTTPS origin or a loopback development origin")
	}
	parsed.Path = strings.TrimSuffix(parsed.EscapedPath(), "/")
	if parsed.Path != "" {
		return "", errors.New("server must not contain a path")
	}
	return strings.TrimSuffix(value, "/"), nil
}

func randomValue(source io.Reader) (string, error) {
	var value [32]byte
	if _, err := io.ReadFull(source, value[:]); err != nil {
		return "", errors.New("read login entropy")
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func validOpaqueValue(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func safeResult(value string) string {
	switch value {
	case "cancelled", "expired", "failed", "invalid", "account_exists", "account_not_found", "not_invited",
		"signup_closed", "signup_limited", "consent_required", "verified_email_required":
		return value
	default:
		return "invalid"
	}
}

func loginOutcomeError(value string) error {
	code := safeResult(value)
	hint := "run `c6s login` again"
	switch code {
	case "account_not_found":
		hint = "create your account in the c6s app on iPhone, then run `c6s login`"
	case "account_exists":
		hint = "use Log in instead of Sign up"
	case "not_invited":
		hint = "an invitation is required while signup is invitation-only"
	case "signup_closed":
		hint = "new signup is temporarily closed; existing accounts can still log in"
	case "signup_limited":
		hint = "signup is temporarily limited; try again later"
	case "consent_required":
		hint = "restart signup to review the current terms"
	case "verified_email_required":
		hint = "verify your email with the provider before restarting signup"
	}
	return fmt.Errorf("login did not complete (%s); %s", code, hint)
}

func openExternalURL(value string) error {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", value)
	case "linux":
		command = exec.Command("xdg-open", value)
	case "windows":
		return openWindowsBrowser(value)
	default:
		return errors.New("automatic browser opening is unsupported on this platform")
	}
	return command.Start()
}
