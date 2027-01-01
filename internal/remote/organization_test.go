package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
)

const testPersonalOrg = "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
const testTeamOrg = "org_01ARZ3NDEKTSV4RRFFQ69G5FAW"
const testOrganizationJSON = `{"id":"org_01ARZ3NDEKTSV4RRFFQ69G5FAW","kind":"team","name":"Team","role":"member","createdAt":"2026-09-01T00:00:00Z","updatedAt":"2026-09-01T00:00:00Z"}`
const testMembershipJSON = `{"organizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAW","userId":"usr_01ARZ3NDEKTSV4RRFFQ69G5FAV","role":"member","createdAt":"2026-09-01T00:00:00Z","updatedAt":"2026-09-01T00:00:00Z"}`

func organizationProfile() account.Profile {
	return account.Profile{ID: "acc_test", Server: "https://c6s.example", OrganizationID: testPersonalOrg, ExpiresAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func organizationService(body string, status int, check func(*http.Request)) *OrganizationService {
	return NewOrganizationServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if check != nil {
			check(request)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	}), func() time.Time { return time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC) })
}

func TestOrganizationMetadataReadsUseExplicitScope(t *testing.T) {
	profile := organizationProfile()
	for _, members := range []bool{false, true} {
		body, path := `{"items":[`+testOrganizationJSON+`]}`, "/v1/organizations"
		if members {
			body, path = `{"items":[`+testMembershipJSON+`]}`, "/v1/organizations/"+testTeamOrg+"/members"
		}
		service := organizationService(body, 200, func(request *http.Request) {
			if request.Method != http.MethodGet || request.URL.Path != path || request.Body != nil ||
				request.Header.Get("Authorization") != "Bearer "+strings.Repeat("A", 43) {
				t.Fatal("unexpected metadata request")
			}
		})
		if members {
			items, err := service.Members(context.Background(), profile, strings.Repeat("A", 43), testTeamOrg)
			if err != nil || len(items) != 1 || items[0].OrganizationID != testTeamOrg {
				t.Fatalf("members result: %v", err)
			}
		} else {
			items, err := service.List(context.Background(), profile, strings.Repeat("A", 43))
			if err != nil || len(items) != 1 || items[0].ID != testTeamOrg {
				t.Fatalf("organization result: %v", err)
			}
		}
	}
	if profile.OrganizationID != testPersonalOrg {
		t.Fatal("coordination read changed Personal scope")
	}
}

func TestOrganizationResponsesFailClosed(t *testing.T) {
	valid := `{"items":[` + testOrganizationJSON + `]}`
	cases := map[string]string{
		"unknown field":      strings.Replace(valid, `"name":"Team"`, `"name":"Team","secret":"hidden"`, 1),
		"unknown role":       strings.Replace(valid, `"member"`, `"superuser"`, 1),
		"unknown kind":       strings.Replace(valid, `"team"`, `"shared"`, 1),
		"wrong Personal":     strings.Replace(valid, `"team"`, `"personal"`, 1),
		"Team uses Personal": strings.ReplaceAll(valid, testTeamOrg, testPersonalOrg),
		"invalid id":         strings.ReplaceAll(valid, testTeamOrg, "../unexpected"),
		"missing timestamp":  strings.Replace(valid, `"createdAt":"2026-09-01T00:00:00Z",`, "", 1),
		"long name":          strings.Replace(valid, `"Team"`, `"`+strings.Repeat("a", 81)+`"`, 1),
		"duplicate":          `{"items":[` + testOrganizationJSON + `,` + testOrganizationJSON + `]}`,
		"over bound":         `{"items":[` + strings.Repeat(testOrganizationJSON+",", 100) + testOrganizationJSON + `]}`,
		"null":               `{"items":null}`,
		"missing":            `{}`,
		"trailing":           valid + `{}`,
		"oversized":          strings.Repeat(" ", maximumOrganizationResponse) + valid,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			items, err := organizationService(body, 200, nil).List(context.Background(), organizationProfile(), strings.Repeat("A", 43))
			if !errors.Is(err, ErrInvalidResponse) || items != nil {
				t.Fatalf("invalid response accepted: %v", err)
			}
		})
	}
}

func TestMembershipResponsesFailClosed(t *testing.T) {
	valid := `{"items":[` + testMembershipJSON + `]}`
	for name, body := range map[string]string{
		"cross org":     strings.ReplaceAll(valid, testTeamOrg, testPersonalOrg),
		"bad user":      strings.Replace(valid, "usr_", "dev_", 1),
		"bad role":      strings.Replace(valid, `"member"`, `"unknown"`, 1),
		"unknown field": strings.Replace(valid, `"role":"member"`, `"role":"member","email":"hidden@example.test"`, 1),
		"duplicate":     `{"items":[` + testMembershipJSON + `,` + testMembershipJSON + `]}`,
		"over bound":    `{"items":[` + strings.Repeat(testMembershipJSON+",", 500) + testMembershipJSON + `]}`,
		"null":          `{"items":null}`,
		"missing time":  strings.Replace(valid, `"updatedAt":"2026-09-01T00:00:00Z"`, `"updatedAt":null`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			items, err := organizationService(body, 200, nil).Members(context.Background(), organizationProfile(), strings.Repeat("A", 43), testTeamOrg)
			if !errors.Is(err, ErrInvalidResponse) || items != nil {
				t.Fatalf("invalid membership accepted: %v", err)
			}
		})
	}
}

func TestOrganizationErrorsAndInputValidation(t *testing.T) {
	for _, status := range []int{401, 403, 404, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			_, err := organizationService("secret backend diagnostic", status, nil).List(context.Background(), organizationProfile(), strings.Repeat("A", 43))
			if err == nil || strings.Contains(err.Error(), "secret") || (status == 401 && !errors.Is(err, ErrSessionExpired)) {
				t.Fatal("status was accepted or backend body leaked")
			}
		})
	}
	service := organizationService("", 200, func(*http.Request) { t.Fatal("invalid input contacted server") })
	for _, id := range []string{"", "../members", testTeamOrg + "/members", "org_invalid"} {
		if _, err := service.Members(context.Background(), organizationProfile(), strings.Repeat("A", 43), id); err == nil {
			t.Fatal("invalid organization accepted")
		}
	}
	if _, err := service.List(context.Background(), organizationProfile(), "short"); err == nil {
		t.Fatal("invalid token accepted")
	}
	for _, members := range []bool{false, true} {
		service := organizationService(`{"items":[]}`, 200, nil)
		if members {
			items, err := service.Members(context.Background(), organizationProfile(), strings.Repeat("A", 43), testTeamOrg)
			if err != nil || items == nil {
				t.Fatal("empty members rejected")
			}
		} else {
			items, err := service.List(context.Background(), organizationProfile(), strings.Repeat("A", 43))
			if err != nil || items == nil {
				t.Fatal("empty organizations rejected")
			}
		}
	}
}

// Use distinct valid rows so uniqueness cannot mask a missing count guard.
func TestOrganizationDirectoryDistinctRowBounds(t *testing.T) {
	for _, count := range []int{100, 101} {
		t.Run(fmt.Sprintf("organizations/%d", count), func(t *testing.T) {
			rows := make([]string, count)
			for i := range rows {
				rows[i] = strings.Replace(testOrganizationJSON, testTeamOrg, fmt.Sprintf("org_%026d", i), 1)
			}
			body := `{"items":[` + strings.Join(rows, ",") + `]}`
			items, err := organizationService(body, 200, nil).List(context.Background(), organizationProfile(), strings.Repeat("A", 43))
			if count == 101 {
				if !errors.Is(err, ErrInvalidResponse) || items != nil {
					t.Fatal("distinct organization overflow was not rejected completely")
				}
				return
			}
			if err != nil || len(items) != count {
				t.Fatal("complete bounded organization directory rejected")
			}
			for i, item := range items {
				if item.ID != fmt.Sprintf("org_%026d", i) {
					t.Fatal("bounded organization directory changed order or identity")
				}
			}
		})
	}
	t.Run("members/501", func(t *testing.T) {
		rows := make([]string, 501)
		for i := range rows {
			rows[i] = strings.Replace(testMembershipJSON, "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", fmt.Sprintf("usr_%026d", i), 1)
		}
		body := `{"items":[` + strings.Join(rows, ",") + `]}`
		items, err := organizationService(body, 200, nil).Members(context.Background(), organizationProfile(), strings.Repeat("A", 43), testTeamOrg)
		if !errors.Is(err, ErrInvalidResponse) || items != nil {
			t.Fatal("distinct membership overflow was not rejected completely")
		}
	})
}

func TestMembershipMaximumBoundFitsResponseBudget(t *testing.T) {
	rows := make([]string, 500)
	for index := range rows {
		rows[index] = strings.Replace(testMembershipJSON, "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", fmt.Sprintf("usr_%026d", index), 1)
	}
	body := `{"items":[` + strings.Join(rows, ",") + `]}`
	items, err := organizationService(body, 200, nil).Members(context.Background(), organizationProfile(), strings.Repeat("A", 43), testTeamOrg)
	if err != nil || len(items) != 500 {
		t.Fatalf("valid bounded list rejected: %v", err)
	}
}

// A synthetic transport/body may complete after the caller abandons its read.
type cancelingOrganizationBody struct {
	io.Reader
	cancel  context.CancelFunc
	readErr error
	closed  bool
}

func (b *cancelingOrganizationBody) Read(p []byte) (int, error) {
	if b.cancel != nil {
		b.cancel()
	}
	if b.readErr != nil {
		return 0, b.readErr
	}
	return b.Reader.Read(p)
}

func (b *cancelingOrganizationBody) Close() error { b.closed = true; return nil }

func TestOrganizationReadCancellationAndTransportErrorsAreRedacted(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC) }
	token := strings.Repeat("A", 43)
	for _, tc := range []struct {
		name    string
		members bool
		row     string
	}{
		{"organizations", false, testOrganizationJSON},
		{"members", true, testMembershipJSON},
	} {
		for _, phase := range []string{"already canceled", "transport error", "late response", "body cancellation", "body cancellation error", "normal"} {
			t.Run(tc.name+"/"+phase, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if phase == "already canceled" {
					cancel()
				}
				body := &cancelingOrganizationBody{Reader: strings.NewReader(`{"items":[` + tc.row + `]}`)}
				if phase == "body cancellation" || phase == "body cancellation error" {
					body.cancel = cancel
				}
				if phase == "body cancellation error" {
					body.readErr = errors.New("secret body transport diagnostic")
				}
				calls := 0
				service := NewOrganizationServiceForTest(roundTripFunc(func(request *http.Request) (*http.Response, error) {
					calls++
					if request.Context() != ctx {
						t.Fatal("request lost caller context")
					}
					if phase == "transport error" {
						return nil, errors.New("secret transport diagnostic")
					}
					if phase == "late response" {
						cancel()
					}
					if phase == "already canceled" {
						return nil, errors.New("secret canceled transport diagnostic")
					}
					return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
				}), now)
				var rows int
				var err error
				var nilRows bool
				if tc.members {
					items, e := service.Members(ctx, organizationProfile(), token, testTeamOrg)
					rows, err, nilRows = len(items), e, items == nil
				} else {
					items, e := service.List(ctx, organizationProfile(), token)
					rows, err, nilRows = len(items), e, items == nil
				}
				if phase == "normal" {
					if err != nil || rows != 1 || calls != 1 || !body.closed {
						t.Fatal("normal metadata response was not returned and closed")
					}
					return
				}
				if !nilRows || !errors.Is(err, ErrRemoteRejected) || strings.Contains(err.Error(), "secret") {
					t.Fatal("cancellation or transport failure returned data or wrong diagnostic")
				}
				if phase == "already canceled" {
					if calls != 0 {
						t.Fatal("already canceled read contacted the transport")
					}
				} else if calls != 1 {
					t.Fatal("unexpected transport call count")
				}
				if (phase == "late response" || phase == "body cancellation" || phase == "body cancellation error") && !body.closed {
					t.Fatal("abandoned response body left open")
				}
			})
		}
	}
}

func TestOrganizationNamesRejectMalformedEncodingBeforeNormalization(t *testing.T) {
	for name, encoded := range map[string]string{
		"invalid UTF-8 byte":        "\"Team\xff\"",
		"truncated UTF-8 sequence":  "\"Team\xe2\x82\"",
		"overlong UTF-8 sequence":   "\"Team\xc0\xaf\"",
		"UTF-8 encoded surrogate":   "\"Team\xed\xa0\x80\"",
		"unpaired high surrogate":   `"\ud800"`,
		"unpaired low surrogate":    `"\udc00"`,
		"high followed by high":     `"\ud800\udbff"`,
		"high followed by non-low":  `"\ud800\u0041"`,
		"reversed surrogate pair":   `"\udc00\ud800"`,
		"high followed by literal":  `"\ud800name"`,
		"escaped low is not a pair": `"\ud800\\udc00"`,
		"escaped slash before high": `"\\\ud800"`,
	} {
		t.Run(name, func(t *testing.T) {
			invalid := strings.Replace(testOrganizationJSON, `"Team"`, encoded, 1)
			valid := strings.Replace(testOrganizationJSON, testTeamOrg, "org_01ARZ3NDEKTSV4RRFFQ69G5FAX", 1)
			body := `{"items":[` + valid + `,` + invalid + `]}`
			items, err := organizationService(body, 200, nil).List(context.Background(), organizationProfile(), strings.Repeat("A", 43))
			if !errors.Is(err, ErrInvalidResponse) || items != nil {
				t.Fatal("malformed name encoding returned rows or the wrong error")
			}
		})
	}
}

func TestOrganizationNamesPreserveValidUnicodeAndLiteralEscapes(t *testing.T) {
	for _, test := range []struct {
		encoded string
		name    string
	}{
		{`"팀 café"`, "팀 café"},
		{`"\ud83d\ude00"`, "😀"},
		{`"\uD83D\uDE00"`, "😀"},
		{`"\\ud800"`, `\ud800`},
		{`"\u005cud800"`, `\ud800`},
		{`"\ufffd"`, "�"},
		{`"�"`, "�"},
	} {
		body := `{"items":[` + strings.Replace(testOrganizationJSON, `"Team"`, test.encoded, 1) + `]}`
		items, err := organizationService(body, 200, nil).List(context.Background(), organizationProfile(), strings.Repeat("A", 43))
		if err != nil || len(items) != 1 || items[0].Name != test.name {
			t.Fatal("valid Unicode name was rejected or changed")
		}
	}
}

func TestOrganizationRejectsDuplicateJSONMembers(t *testing.T) {
	valid := testOrganizationJSON
	member := testMembershipJSON
	cases := []struct {
		name    string
		body    string
		members bool
	}{
		{"duplicate items", `{"items":[` + valid + `],"items":[]}`, false},
		{"case-folded items", `{"items":[],"ITEMS":[` + valid + `]}`, false},
		{"duplicate role", `{"items":[` + strings.Replace(valid, `"role":"member"`, `"role":"owner","role":"member"`, 1) + `]}`, false},
		{"case-folded role", `{"items":[` + strings.Replace(member, `"role":"member"`, `"ROLE":"owner","role":"member"`, 1) + `]}`, true},
		{"escaped duplicate id", `{"items":[` + strings.Replace(valid, `"id":"`+testTeamOrg+`"`, `"id":"`+testPersonalOrg+`","\u0069d":"`+testTeamOrg+`"`, 1) + `]}`, false},
		{"case-folded org scope", `{"items":[` + strings.Replace(member, `"organizationId":"`+testTeamOrg+`"`, `"OrganizationID":"`+testPersonalOrg+`","organizationId":"`+testTeamOrg+`"`, 1) + `]}`, true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			service := organizationService(test.body, http.StatusOK, nil)
			if test.members {
				items, err := service.Members(context.Background(), organizationProfile(), strings.Repeat("A", 43), testTeamOrg)
				if !errors.Is(err, ErrInvalidResponse) || items != nil {
					t.Fatal("ambiguous membership JSON was accepted")
				}
			} else {
				items, err := service.List(context.Background(), organizationProfile(), strings.Repeat("A", 43))
				if !errors.Is(err, ErrInvalidResponse) || items != nil {
					t.Fatal("ambiguous organization JSON was accepted")
				}
			}
		})
	}
}
