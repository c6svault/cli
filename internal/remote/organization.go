package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/endpointpolicy"
)

const maximumOrganizationResponse = 256 << 10

// ErrOrganizationListOverflow identifies a decoded v1 directory above the row limit.
var ErrOrganizationListOverflow = fmt.Errorf("organization list exceeds 100 entries: %w", ErrInvalidResponse)

// OrganizationSummary is coordination metadata, never vault or device authority.
type OrganizationSummary struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name,omitempty"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type OrganizationMembership struct {
	OrganizationID string    `json:"organizationId"`
	UserID         string    `json:"userId"`
	Role           string    `json:"role"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

type OrganizationService struct {
	http HTTPClient
	now  func() time.Time
}

func NewOrganizationService() *OrganizationService {
	return NewOrganizationServiceForTest(endpointpolicy.Guard(&http.Client{Timeout: 20 * time.Second}), time.Now)
}

func NewOrganizationServiceForTest(client HTTPClient, now func() time.Time) *OrganizationService {
	return &OrganizationService{http: endpointpolicy.Guard(client), now: now}
}

func (s *OrganizationService) List(ctx context.Context, profile account.Profile, token string) ([]OrganizationSummary, error) {
	var response struct {
		Items []OrganizationSummary `json:"items"`
	}
	if err := s.read(ctx, profile, token, "/v1/organizations", &response); err != nil {
		return nil, err
	}
	if len(response.Items) > 100 {
		return nil, ErrOrganizationListOverflow
	}
	if response.Items == nil {
		return nil, ErrInvalidResponse
	}
	seen := make(map[string]bool)
	for _, item := range response.Items {
		if !validIdentifier(item.ID, "org_") || seen[item.ID] || !organizationRole(item.Role) ||
			item.CreatedAt.IsZero() || item.UpdatedAt.IsZero() || !utf8.ValidString(item.Name) || utf8.RuneCountInString(item.Name) > 80 {
			return nil, ErrInvalidResponse
		}
		if item.Kind == "personal" {
			if item.ID != profile.OrganizationID || item.Role != "owner" {
				return nil, ErrInvalidResponse
			}
		} else if item.Kind != "team" || item.Name == "" || item.ID == profile.OrganizationID {
			return nil, ErrInvalidResponse
		}
		seen[item.ID] = true
	}
	if ctx.Err() != nil {
		return nil, ErrRemoteRejected
	}
	return response.Items, nil
}

// Members uses an explicit coordination target. It never rewrites the profile's
// immutable Personal organization or any device/vault credential scope.
func (s *OrganizationService) Members(ctx context.Context, profile account.Profile, token, organizationID string) ([]OrganizationMembership, error) {
	if !validIdentifier(organizationID, "org_") {
		return nil, ErrRemoteRejected
	}
	var response struct {
		Items []OrganizationMembership `json:"items"`
	}
	if err := s.read(ctx, profile, token, "/v1/organizations/"+organizationID+"/members", &response); err != nil {
		return nil, err
	}
	if response.Items == nil || len(response.Items) > 500 {
		return nil, ErrInvalidResponse
	}
	seen := make(map[string]bool)
	for _, item := range response.Items {
		if item.OrganizationID != organizationID || !validIdentifier(item.UserID, "usr_") || seen[item.UserID] ||
			!organizationRole(item.Role) || item.CreatedAt.IsZero() || item.UpdatedAt.IsZero() {
			return nil, ErrInvalidResponse
		}
		seen[item.UserID] = true
	}
	if ctx.Err() != nil {
		return nil, ErrRemoteRejected
	}
	return response.Items, nil
}

func organizationRole(role string) bool {
	return role == "owner" || role == "admin" || role == "member"
}

func (s *OrganizationService) read(ctx context.Context, profile account.Profile, token, path string, result any) error {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return err
	}
	// A transport or body reader may complete after cancellation. Preserve the
	// existing value-free transport diagnostic instead of accepting late rows.
	if ctx.Err() != nil {
		return ErrRemoteRejected
	}
	url, err := endpoint(profile.Server, path)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ErrRemoteRejected
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	response, err := s.http.Do(request)
	if err != nil {
		return ErrRemoteRejected
	}
	defer response.Body.Close()
	if ctx.Err() != nil {
		return ErrRemoteRejected
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		if ctx.Err() != nil {
			return ErrRemoteRejected
		}
		if response.StatusCode == http.StatusUnauthorized {
			return ErrSessionExpired
		}
		return &Rejection{StatusCode: response.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumOrganizationResponse+1))
	if ctx.Err() != nil {
		return ErrRemoteRejected
	}
	if err != nil || len(body) > maximumOrganizationResponse || !validOrganizationJSONEncoding(body) || !uniqueOrganizationJSONMembers(body) {
		return ErrInvalidResponse
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(result) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrInvalidResponse
	}
	if ctx.Err() != nil {
		return ErrRemoteRejected
	}
	return nil
}

// encoding/json repairs malformed UTF-8 and unpaired UTF-16 escapes. Check the
// original bounded bytes first so no organization row is silently rewritten.
func validOrganizationJSONEncoding(body []byte) bool {
	if !utf8.Valid(body) || !json.Valid(body) {
		return false
	}
	for index := 0; index < len(body); index++ {
		if body[index] != '\\' {
			continue
		}
		index++
		if body[index] != 'u' {
			// Skip an escaped slash or quote rather than interpreting it again.
			continue
		}
		// json.Valid guarantees a complete four-digit escape here and keeps
		// backslashes outside strings from reaching this scanner.
		value, _ := strconv.ParseUint(string(body[index+1:index+5]), 16, 16)
		index += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		if value < 0xd800 || value > 0xdbff {
			continue
		}
		if index+6 >= len(body) || body[index+1] != '\\' || body[index+2] != 'u' {
			return false
		}
		low, _ := strconv.ParseUint(string(body[index+3:index+7]), 16, 16)
		if low < 0xdc00 || low > 0xdfff {
			return false
		}
		index += 6
	}
	return true
}

// encoding/json accepts duplicate object members (including escaped names and
// case-folded aliases) with last-value-wins semantics. Organization metadata
// determines the identity and role displayed to a caller: reject ambiguous raw
// input before typed decoding rather than silently discarding an earlier value.
func uniqueOrganizationJSONMembers(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if !uniqueOrganizationJSONValue(decoder, 0) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func uniqueOrganizationJSONValue(decoder *json.Decoder, depth int) bool {
	// The contract is an object containing an items array of scalar-field
	// objects. A small depth/member bound also prevents a malformed unknown
	// field from forcing unbounded recursion or case-folding comparisons.
	if depth > 8 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return true
	}
	if delimiter != '{' && delimiter != '[' {
		return false
	}
	var members []string
	for decoder.More() {
		if delimiter == '{' {
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || len(members) >= 16 {
				return false
			}
			for _, previous := range members {
				if strings.EqualFold(previous, key) {
					return false
				}
			}
			members = append(members, key)
		}
		if !uniqueOrganizationJSONValue(decoder, depth+1) {
			return false
		}
	}
	close, err := decoder.Token()
	return err == nil && ((delimiter == '{' && close == json.Delim('}')) || (delimiter == '[' && close == json.Delim(']')))
}
