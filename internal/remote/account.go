package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/endpointpolicy"
)

// CurrentAccount is the value-free identity projection returned by GET /v1/me.
type CurrentAccount struct {
	ID                     string    `json:"id"`
	PersonalOrganizationID string    `json:"personalOrganizationId"`
	State                  string    `json:"state"`
	CreatedAt              time.Time `json:"createdAt"`
}

type AccountService struct {
	http HTTPClient
	now  func() time.Time
}

func NewAccountService() *AccountService {
	return &AccountService{http: endpointpolicy.Guard(&http.Client{Timeout: 20 * time.Second}), now: time.Now}
}

func NewAccountServiceForTest(httpClient HTTPClient, now func() time.Time) *AccountService {
	return &AccountService{http: endpointpolicy.Guard(httpClient), now: now}
}

func (s *AccountService) Current(ctx context.Context, profile account.Profile, accessToken string) (CurrentAccount, error) {
	if err := validateInputs(profile, accessToken, s.now()); err != nil {
		return CurrentAccount{}, err
	}
	endpointValue, err := endpoint(profile.Server, "/v1/me")
	if err != nil {
		return CurrentAccount{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpointValue, nil)
	if err != nil {
		return CurrentAccount{}, ErrRemoteRejected
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Accept", "application/json")
	response, err := s.http.Do(request)
	if err != nil {
		return CurrentAccount{}, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return CurrentAccount{}, ErrSessionExpired
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return CurrentAccount{}, &Rejection{StatusCode: response.StatusCode}
	}
	var current CurrentAccount
	raw, readErr := io.ReadAll(io.LimitReader(response.Body, maximumResponse+1))
	if readErr != nil || len(raw) > maximumResponse {
		return CurrentAccount{}, ErrInvalidResponse
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&current) != nil || !validIdentifier(current.ID, "usr_") ||
		!validIdentifier(current.PersonalOrganizationID, "org_") ||
		(current.State != "active" && current.State != "deletion_pending") || current.CreatedAt.IsZero() {
		return CurrentAccount{}, ErrInvalidResponse
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return CurrentAccount{}, ErrInvalidResponse
	}
	return current, nil
}
