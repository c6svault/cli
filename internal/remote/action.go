package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/endpointpolicy"
	"github.com/c6svault/cli/internal/sealedresult"
)

var (
	ErrRequestPending  = errors.New("action request is still pending")
	ErrRequestRejected = errors.New("action request was rejected")
	ErrGrantConsumed   = errors.New("one-time grant was already consumed")
)

// A list page can contain 100 encrypted intent envelopes of up to 64 KiB each.
// Base64url encoding and the surrounding resource metadata make this a bounded
// data-plane response rather than a small control-plane document.
const maximumActionResponse = 10 << 20

// A release carries at most a 1 MiB result set in base64url.
const maximumGrantResponse = 2 << 20

type ActionRequest struct {
	ID                  string     `json:"id"`
	OrganizationID      string     `json:"organizationId"`
	SourceDeviceID      string     `json:"sourceDeviceId"`
	IntentEnvelope      string     `json:"intentEnvelope"`
	IntentDigest        string     `json:"intentDigest"`
	State               string     `json:"state"`
	GrantState          string     `json:"grantState"`
	IssuedAt            time.Time  `json:"issuedAt"`
	ExpiresAt           time.Time  `json:"expiresAt"`
	ExecutionTTLSeconds int64      `json:"executionTTLSeconds"`
	DecisionDeviceID    *string    `json:"decisionDeviceId,omitempty"`
	DecidedAt           *time.Time `json:"decidedAt,omitempty"`
	CreatedAt           time.Time  `json:"createdAt"`
}

type ActionRequestPage struct {
	Items []ActionRequest `json:"items"`
}

type OneTimeGrant struct {
	RequestID  string     `json:"requestId"`
	Token      *string    `json:"token,omitempty"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	ConsumedAt *time.Time `json:"consumedAt,omitempty"`
	// ServerTime and OTPSlotEndsAt let the CLI wait for a fresh code without
	// trusting its own clock. Delivery is present only on a release.
	ServerTime    *time.Time      `json:"serverTime,omitempty"`
	OTPSlotEndsAt *time.Time      `json:"otpSlotEndsAt,omitempty"`
	Delivery      *SealedDelivery `json:"delivery,omitempty"`
}

type SealedDelivery struct {
	SealedResult string      `json:"sealedResult"`
	OTPPackets   []OTPPacket `json:"otpPackets"`
}

type OTPPacket struct {
	Binding   string    `json:"binding"`
	SlotStart time.Time `json:"slotStart"`
	SlotEnd   time.Time `json:"slotEnd"`
	Packet    string    `json:"packet"`
}

type ActionService struct {
	http     HTTPClient
	state    deviceidentity.Store
	rootKeys deviceidentity.Store
	random   io.Reader
	now      func() time.Time
	vault    keyFollower
}

type keyFollower interface {
	FollowKeys(context.Context, account.Profile, string) (bool, error)
}

// WithVault lets a request follow a change of the vault's keys.
func (s *ActionService) WithVault(vault keyFollower) *ActionService {
	s.vault = vault
	return s
}

func NewActionService(state, rootKeys deviceidentity.Store) *ActionService {
	return NewActionServiceForTest(&http.Client{Timeout: 20 * time.Second}, state, rootKeys, rand.Reader, time.Now)
}

func NewActionServiceForTest(httpClient HTTPClient, state, rootKeys deviceidentity.Store, random io.Reader, now func() time.Time) *ActionService {
	return &ActionService{http: endpointpolicy.Guard(httpClient), state: state, rootKeys: rootKeys, random: random, now: now}
}

// Create offers fresh keys for this one request, so the approver can answer
// without this CLI ever holding a key that opens the vault.
func (s *ActionService) Create(ctx context.Context, profile account.Profile, token string, connection VaultConnection, intent actionintent.Intent) (ActionRequest, error) {
	request, err := s.create(ctx, profile, token, connection, intent)
	if !keysChanged(err) || s.vault == nil {
		return request, err
	}
	followed, followErr := s.vault.FollowKeys(ctx, profile, token)
	if followErr != nil {
		return request, followErr
	}
	if !followed {
		return request, err
	}
	return s.create(ctx, profile, token, connection, intent)
}

func (s *ActionService) create(ctx context.Context, profile account.Profile, token string, connection VaultConnection, intent actionintent.Intent) (ActionRequest, error) {
	if err := validateInputs(profile, token, s.now()); err != nil || !connection.Connected || !validIdentifier(connection.DeviceID, "dev_") {
		return ActionRequest{}, ErrNotRegistered
	}
	state, err := loadHybridState(s.rootKeys, profile.ID, connection.DeviceID)
	if err != nil {
		return ActionRequest{}, err
	}
	bundle, err := loadBundle(s.rootKeys, profile.ID, profile.OrganizationID, connection.VaultID, connection.DeviceID)
	if err != nil {
		return ActionRequest{}, err
	}
	id, err := newULID("req_", s.now(), s.random)
	if err != nil {
		return ActionRequest{}, err
	}
	// An item change returns nothing, so it needs no key to receive a result.
	var private []byte
	intent.SchemaVersion = 6
	if intent.Changes == nil {
		var public []sealedresult.RecipientKey
		if private, public, err = sealedresult.NewRecipientKeys(s.random); err != nil {
			return ActionRequest{}, err
		}
		defer clear(private)
		intent.SchemaVersion = 5
		if intent.Share != nil {
			intent.SchemaVersion = 7
		}
		if intent.OrganizationActions != nil {
			intent.SchemaVersion = 8
		}
		intent.Delivery = &actionintent.Delivery{}
		for _, key := range public {
			intent.Delivery.Recipients = append(intent.Delivery.Recipients, actionintent.Recipient{KEM: key.KEM, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public)})
		}
	}
	issuedAt := s.now().UTC().Truncate(time.Second)
	executionTTL := intent.ExecutionTTLSeconds
	expiresAt := issuedAt.Add(time.Duration(intent.ApprovalTTLSeconds) * time.Second)
	binding := actionintent.Binding{OrganizationID: profile.OrganizationID, RequestID: id, SourceDeviceID: connection.DeviceID, IssuedAt: issuedAt, ExpiresAt: expiresAt, ExecutionTTLSeconds: executionTTL}
	envelope, err := actionintent.SealForChannel(bundle.ChannelKey, binding, intent, s.random)
	if err != nil {
		return ActionRequest{}, err
	}
	idempotency, err := randomToken(s.random)
	if err != nil {
		return ActionRequest{}, err
	}
	body, _ := json.Marshal(map[string]any{
		"id": id, "intentEnvelope": base64.RawURLEncoding.EncodeToString(envelope), "issuedAt": issuedAt, "expiresAt": expiresAt, "executionTTLSeconds": executionTTL,
	})
	endpointValue, err := endpoint(profile.Server, "/v1/action-requests")
	if err != nil {
		return ActionRequest{}, err
	}
	// Stored before posting: a request whose response was lost can still be used.
	keys := requestKeys{s.rootKeys, profile.ID}
	if private != nil {
		if err := keys.add(id, private, expiresAt.Add(time.Duration(executionTTL)*time.Second), s.now()); err != nil {
			return ActionRequest{}, err
		}
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpointValue, bytes.NewReader(body))
	setActionHeaders(request, token)
	setClientPlatform(request, runtime.GOOS)
	nameKeys(request, state.Generation)
	request.Header.Set("Idempotency-Key", idempotency)
	var result ActionRequest
	if err := s.sendJSON(request, &result); err != nil {
		var rejected *Rejection
		if private != nil && errors.As(err, &rejected) {
			_ = keys.remove(id)
		}
		return ActionRequest{}, err
	}
	if err := validateActionRequest(result, profile.OrganizationID); err != nil || result.ID != id || result.SourceDeviceID != connection.DeviceID || result.ExecutionTTLSeconds != executionTTL {
		return ActionRequest{}, ErrInvalidResponse
	}
	return result, nil
}

func (s *ActionService) List(ctx context.Context, profile account.Profile, token, state string) ([]ActionRequest, error) {
	if err := validateInputs(profile, token, s.now()); err != nil {
		return nil, err
	}
	if state != "" && state != "pending" && state != "approved" && state != "rejected" && state != "expired" {
		return nil, ErrRemoteRejected
	}
	path := "/v1/action-requests?limit=100"
	if state != "" {
		path += "&state=" + url.QueryEscape(state)
	}
	endpointValue, err := endpoint(profile.Server, "/v1/action-requests")
	if err != nil {
		return nil, err
	}
	endpointValue += "?" + strings.TrimPrefix(path, "/v1/action-requests?")
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpointValue, nil)
	setActionHeaders(request, token)
	var page ActionRequestPage
	if err := s.sendJSONWithLimit(request, &page, maximumActionResponse); err != nil {
		return nil, err
	}
	for _, item := range page.Items {
		if validateActionRequest(item, profile.OrganizationID) != nil {
			return nil, ErrInvalidResponse
		}
	}
	return page.Items, nil
}

func (s *ActionService) Open(profile account.Profile, request ActionRequest) (actionintent.Intent, error) {
	if validateActionRequest(request, profile.OrganizationID) != nil {
		return actionintent.Intent{}, ErrInvalidResponse
	}
	envelope, err := base64.RawURLEncoding.DecodeString(request.IntentEnvelope)
	if err != nil {
		return actionintent.Intent{}, ErrInvalidResponse
	}
	binding := actionintent.Binding{
		OrganizationID: request.OrganizationID, RequestID: request.ID, SourceDeviceID: request.SourceDeviceID,
		IssuedAt: request.IssuedAt, ExpiresAt: request.ExpiresAt, ExecutionTTLSeconds: request.ExecutionTTLSeconds,
	}
	if digest := sha256.Sum256(envelope); base64.RawURLEncoding.EncodeToString(digest[:]) != request.IntentDigest {
		return actionintent.Intent{}, ErrInvalidResponse
	}
	state, err := loadVaultState(s.state, profile.ID)
	if err != nil {
		return actionintent.Intent{}, err
	}
	bundle, err := loadBundle(s.rootKeys, profile.ID, profile.OrganizationID, state.VaultID, state.DeviceID)
	if err != nil {
		return actionintent.Intent{}, err
	}
	return actionintent.OpenForChannel(bundle.ChannelKey, binding, envelope)
}

func (s *ActionService) Grant(ctx context.Context, profile account.Profile, token, requestID string) (OneTimeGrant, error) {
	return s.grantRequest(ctx, profile, token, requestID, http.MethodGet, "/grant", "")
}

func (s *ActionService) Consume(ctx context.Context, profile account.Profile, token, requestID, grantToken string) (OneTimeGrant, error) {
	return s.grantRequest(ctx, profile, token, requestID, http.MethodPost, "/grant/consume", grantToken)
}

// ReadOTP returns the current code's packet without consuming the session.
func (s *ActionService) ReadOTP(ctx context.Context, profile account.Profile, token, requestID, grantToken string) (OneTimeGrant, error) {
	return s.grantRequest(ctx, profile, token, requestID, http.MethodPost, "/grant/otp", grantToken)
}

// End stops every further release of an approved request and forgets its key.
func (s *ActionService) End(ctx context.Context, profile account.Profile, token, requestID string) error {
	if err := validateInputs(profile, token, s.now()); err != nil || !validIdentifier(requestID, "req_") {
		return ErrRemoteRejected
	}
	endpointValue, err := endpoint(profile.Server, "/v1/action-requests/"+requestID+"/grant")
	if err != nil {
		return err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodDelete, endpointValue, nil)
	setActionHeaders(request, token)
	if err := s.sendJSON(request, nil); err != nil {
		return err
	}
	return s.Forget(profile.ID, requestID)
}

// Forget deletes the request's private key. Nothing sealed to it opens again.
func (s *ActionService) Forget(profileID, requestID string) error {
	return requestKeys{s.rootKeys, profileID}.remove(requestID)
}

// CanOpen reports whether this CLI still holds the request's private key, so a
// caller can stop before consuming an approval it could not use.
func (s *ActionService) CanOpen(profileID, requestID string) error {
	private, err := requestKeys{s.rootKeys, profileID}.get(requestID)
	clear(private)
	return err
}

func (s *ActionService) grantRequest(ctx context.Context, profile account.Profile, token, requestID, method, suffix, grantToken string) (OneTimeGrant, error) {
	if err := validateInputs(profile, token, s.now()); err != nil || !validIdentifier(requestID, "req_") {
		return OneTimeGrant{}, ErrRemoteRejected
	}
	var body io.Reader
	if method == http.MethodPost {
		if !canonicalGrantToken(grantToken) {
			return OneTimeGrant{}, ErrRemoteRejected
		}
		encoded, _ := json.Marshal(map[string]string{"token": grantToken})
		body = bytes.NewReader(encoded)
	}
	endpointValue, err := endpoint(profile.Server, "/v1/action-requests/"+requestID+suffix)
	if err != nil {
		return OneTimeGrant{}, err
	}
	request, _ := http.NewRequestWithContext(ctx, method, endpointValue, body)
	setActionHeaders(request, token)
	var grant OneTimeGrant
	if err := s.sendJSONWithLimit(request, &grant, maximumGrantResponse); err != nil {
		return OneTimeGrant{}, err
	}
	valid := grant.ValidAvailable(requestID, s.now()) && (grant.Delivery != nil) == (suffix == "/grant/otp")
	if suffix == "/grant/consume" {
		valid = grant.validConsumed(requestID, grantToken) && grant.Delivery != nil
	}
	if !valid || (method == http.MethodPost && (grant.ServerTime == nil || *grant.Token != grantToken)) {
		return OneTimeGrant{}, ErrInvalidResponse
	}
	return grant, nil
}

// ReleasedResult is what one approval delivered to this CLI.
type ReleasedResult struct {
	Values      map[string]string
	Attachments map[string]sealedresult.AttachmentKey
	Codes       map[string]ReleasedCode
}

type ReleasedCode struct {
	Code      string
	SlotStart time.Time
	SlotEnd   time.Time
}

// OpenDelivery opens a release with the request's private key and requires its
// contents to equal the reviewed references exactly.
func (s *ActionService) OpenDelivery(profile account.Profile, request ActionRequest, intent actionintent.Intent, grant OneTimeGrant) (ReleasedResult, error) {
	if grant.Delivery == nil || grant.ServerTime == nil || request.DecisionDeviceID == nil || !validIdentifier(*request.DecisionDeviceID, "dev_") {
		return ReleasedResult{}, ErrInvalidResponse
	}
	digest, digestErr := base64.RawURLEncoding.Strict().DecodeString(request.IntentDigest)
	sealed, sealedErr := base64.RawURLEncoding.Strict().DecodeString(grant.Delivery.SealedResult)
	if digestErr != nil || sealedErr != nil {
		return ReleasedResult{}, ErrInvalidResponse
	}
	private, err := requestKeys{s.rootKeys, profile.ID}.get(request.ID)
	if err != nil {
		return ReleasedResult{}, err
	}
	defer clear(private)
	binding := sealedresult.Binding{OrganizationID: request.OrganizationID, RequestID: request.ID, SourceDeviceID: request.SourceDeviceID,
		ApproverDeviceID: *request.DecisionDeviceID, IntentDigest: digest}
	opened, err := sealedresult.Open(private, binding, sealed)
	if err != nil {
		return ReleasedResult{}, err
	}
	values, codes, files := intent.ResultBindings()
	if !sameNames(opened.Values, values) || !sameNames(opened.OTPKeys, codes) || !sameNames(opened.Attachments, files) || len(grant.Delivery.OTPPackets) != len(codes) {
		return ReleasedResult{}, ErrInvalidResponse
	}
	released := ReleasedResult{Values: opened.Values, Attachments: opened.Attachments, Codes: map[string]ReleasedCode{}}
	for _, packet := range grant.Delivery.OTPPackets {
		ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(packet.Packet)
		if err != nil || grant.ServerTime.Before(packet.SlotStart) || !grant.ServerTime.Before(packet.SlotEnd) {
			return ReleasedResult{}, ErrInvalidResponse
		}
		code, err := sealedresult.OpenPacket(opened.OTPKeys[packet.Binding], binding, sealedresult.Packet{
			Binding: packet.Binding, SlotStart: packet.SlotStart, SlotEnd: packet.SlotEnd, Ciphertext: ciphertext})
		if err != nil {
			return ReleasedResult{}, err
		}
		released.Codes[packet.Binding] = ReleasedCode{Code: code, SlotStart: packet.SlotStart, SlotEnd: packet.SlotEnd}
	}
	if len(released.Codes) != len(codes) {
		return ReleasedResult{}, ErrInvalidResponse
	}
	return released, nil
}

func sameNames[Value any](got map[string]Value, want map[string]bool) bool {
	if len(got) != len(want) {
		return false
	}
	for name := range got {
		if !want[name] {
			return false
		}
	}
	return true
}

// Validate existing legacy grant receipts; this is not a new grant authority or
// a replacement for server-side atomic consumption.
func canonicalGrantToken(token string) bool {
	if len(token) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == token
}

func (g OneTimeGrant) ValidAvailable(requestID string, now time.Time) bool {
	return requestID != "" && g.RequestID == requestID && g.Token != nil && canonicalGrantToken(*g.Token) &&
		g.ConsumedAt == nil && !g.ExpiresAt.IsZero() && g.ExpiresAt.After(now)
}

func (g OneTimeGrant) validConsumed(requestID, token string) bool {
	return requestID != "" && g.RequestID == requestID && canonicalGrantToken(token) && g.Token != nil && *g.Token == token &&
		g.ConsumedAt != nil && g.ConsumedAt.After(time.Unix(0, 0)) && g.ExpiresAt.After(*g.ConsumedAt)
}

// MatchesConsumption additionally binds the positive receipt to the exact
// preceding available grant. Expiry is the server-owned grant deadline, never
// the earlier request-review deadline; do not extend it or infer child TTL.
func (g OneTimeGrant) MatchesConsumption(requestID string, available OneTimeGrant) bool {
	return available.RequestID == requestID && available.Token != nil && available.ConsumedAt == nil &&
		g.validConsumed(requestID, *available.Token) && g.ExpiresAt.Equal(available.ExpiresAt)
}

// OneTimeGrant is a closed OpenAPI response with four required members. Reject ambiguous raw
// members (including escaped duplicates), missing required fields and trailing
// JSON before a successful HTTP response can become a consume receipt.
func decodeOneTimeGrant(body []byte) (OneTimeGrant, error) {
	if !utf8.Valid(body) {
		return OneTimeGrant{}, ErrInvalidResponse
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return OneTimeGrant{}, ErrInvalidResponse
	}
	var grant OneTimeGrant
	seen, required := make(map[string]bool, 7), 0
	for decoder.More() {
		member, err := decoder.Token()
		key, ok := member.(string)
		if err != nil || !ok || seen[key] {
			return OneTimeGrant{}, ErrInvalidResponse
		}
		seen[key] = true
		required++
		var field any
		switch key {
		case "requestId":
			field = &grant.RequestID
		case "token":
			field = &grant.Token
		case "expiresAt":
			field = &grant.ExpiresAt
		case "consumedAt":
			field = &grant.ConsumedAt
		case "serverTime":
			field, required = &grant.ServerTime, required-1
		case "otpSlotEndsAt":
			field, required = &grant.OTPSlotEndsAt, required-1
		case "delivery":
			var delivery json.RawMessage
			if decoder.Decode(&delivery) != nil ||
				jsonv2.Unmarshal(delivery, &grant.Delivery, jsonv2.RejectUnknownMembers(true)) != nil || grant.Delivery == nil || grant.Delivery.OTPPackets == nil {
				return OneTimeGrant{}, ErrInvalidResponse
			}
			required--
			continue
		default:
			return OneTimeGrant{}, ErrInvalidResponse
		}
		if decoder.Decode(field) != nil {
			return OneTimeGrant{}, ErrInvalidResponse
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || required != 4 {
		return OneTimeGrant{}, ErrInvalidResponse
	}
	if _, err := decoder.Token(); err != io.EOF {
		return OneTimeGrant{}, ErrInvalidResponse
	}
	return grant, nil
}

func (s *ActionService) sendJSON(request *http.Request, target any) error {
	return s.sendJSONWithLimit(request, target, maximumResponse)
}

func (s *ActionService) sendJSONWithLimit(request *http.Request, target any, maximumBytes int64) error {
	response, err := s.http.Do(request)
	if err != nil {
		if request.Context().Err() != nil {
			return request.Context().Err()
		}
		return newActionTransportError(err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized:
		return ErrSessionExpired
	case http.StatusConflict:
		var problem struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(io.LimitReader(response.Body, maximumResponse)).Decode(&problem)
		if changed := (&Rejection{StatusCode: response.StatusCode, Code: problem.Code}); keysChanged(changed) {
			return changed
		}
		return ErrGrantConsumed
	case http.StatusGone:
		return ErrRequestRejected
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maximumBytes))
		return &Rejection{StatusCode: response.StatusCode, RetryAfter: parseActionRetryAfter(response.Header.Get("Retry-After"), s.now())}
	}
	if target == nil {
		return nil
	}
	if targetGrant, ok := target.(*OneTimeGrant); ok {
		// The existing grant endpoints specify 200, not a provisional 202.
		if response.StatusCode != http.StatusOK {
			return ErrInvalidResponse
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, maximumBytes+1))
		if err != nil || int64(len(body)) > maximumBytes {
			return ErrInvalidResponse
		}
		grant, err := decodeOneTimeGrant(body)
		if err != nil {
			return err
		}
		*targetGrant = grant
		return nil
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, maximumBytes+1))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return ErrInvalidResponse
	}
	return nil
}

func validateActionRequest(value ActionRequest, organizationID string) error {
	if value.ExecutionTTLSeconds < 0 || value.ExecutionTTLSeconds > 86400 {
		return ErrInvalidResponse
	}
	if !validIdentifier(value.ID, "req_") || value.OrganizationID != organizationID || !validIdentifier(value.SourceDeviceID, "dev_") ||
		value.IntentEnvelope == "" || value.IntentDigest == "" || (value.State != "pending" && value.State != "approved" && value.State != "rejected" && value.State != "expired") ||
		(value.GrantState != "none" && value.GrantState != "available" && value.GrantState != "consumed" && value.GrantState != "expired") ||
		value.IssuedAt.IsZero() || !value.ExpiresAt.After(value.IssuedAt) || value.CreatedAt.IsZero() {
		return ErrInvalidResponse
	}
	return nil
}

func setActionHeaders(request *http.Request, token string) {
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if request.Body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
}

// NewItemID chooses the ID of an item that an approved request will create.
func NewItemID(now time.Time, source io.Reader) (string, error) { return newULID("itm_", now, source) }

func newULID(prefix string, now time.Time, source io.Reader) (string, error) {
	var value [16]byte
	milliseconds := uint64(now.UnixMilli())
	binary.BigEndian.PutUint64(value[:8], milliseconds)
	copy(value[:6], value[2:8])
	if _, err := io.ReadFull(source, value[6:]); err != nil {
		return "", errors.New("generate action request identifier")
	}
	encoding := base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)
	return prefix + encoding.EncodeToString(value[:]), nil
}
