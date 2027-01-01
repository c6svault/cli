package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/typedvault"
)

func runRemoteSetFixture(t *testing.T, service *remoteEditService, value string, args ...string) (int, string, string) {
	t.Helper()
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := profiles.Upsert("https://c6s.example", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic-session-token")}}
	var out, diagnostic bytes.Buffer
	code := runRemoteItemsWithInput(args, strings.NewReader(value), &out, &diagnostic, profiles, tokens, service)
	for _, secret := range []string{"super-secret", "synthetic-seed-value", "synthetic-token-value", "synthetic-session-token", "private-provider-error"} {
		if strings.Contains(out.String()+diagnostic.String(), secret) {
			t.Fatal("output exposed protected data")
		}
	}
	return code, out.String(), diagnostic.String()
}

func remoteSetFixture() typedvault.Item {
	item := remoteEditFixture()
	item.ID = commandUploadItem
	return item
}

func TestRemoteSetPreservesStateAndExactBytes(t *testing.T) {
	for _, tc := range []struct {
		name, value, expected string
		flags                 []string
		changed               bool
	}{
		{"replace", "replacement-secret", "replacement-secret", nil, true},
		{"exact", " replacement-secret\x00\r\n\n", " replacement-secret\x00\r\n\n", nil, true},
		{"strip", "replacement-secret\n\r\n", "replacement-secret\n", []string{"--strip-final-newline"}, true},
		{"unchanged", "super-secret", "super-secret", nil, false},
		{"policy", "super-secret", "super-secret", []string{"--agent-policy", "never_agent"}, true},
	} {
		for _, machine := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{true: "/json", false: "/human"}[machine], func(t *testing.T) {
				source := remoteSetFixture()
				original, _ := json.Marshal(source)
				service := &remoteEditService{items: []typedvault.Item{source}}
				args := append([]string{"set", source.ID, "--remote", "--field", "private key", "--value-stdin"}, tc.flags...)
				if machine {
					args = append(args, "--json")
				}
				code, out, diagnostic := runRemoteSetFixture(t, service, tc.value, args...)
				writes := 0
				if tc.changed {
					writes = 1
				}
				if code != 0 || diagnostic != "" || service.reads != 1 || len(service.puts) != writes {
					t.Fatalf("code=%d reads=%d writes=%d diagnostic=%q", code, service.reads, len(service.puts), diagnostic)
				}
				if strings.Contains(out+diagnostic, "replacement-secret") {
					t.Fatal("set leaked input")
				}
				revision := source.Revision + uint64(writes)
				if machine {
					var result remoteSetResult
					if json.Unmarshal([]byte(out), &result) != nil || result != (remoteSetResult{ID: source.ID, FieldID: "fld_key", FieldLabel: "Private Key", Revision: revision, Changed: tc.changed}) {
						t.Fatal("wrong result metadata")
					}
				} else if !strings.Contains(out, "fld_key (Private Key)") || !strings.Contains(out, "changed=") {
					t.Fatal("missing field identity or status")
				}
				if writes == 1 {
					expected := remoteSetFixture()
					expected.Revision = revision
					expected.Sections[0].Fields[0].Value = tc.expected
					if tc.name == "policy" {
						expected.Sections[0].Fields[0].AgentPolicy = "never_agent"
					}
					if !reflect.DeepEqual(service.puts[0], expected) {
						t.Fatal("unrelated state changed or exact input bytes lost")
					}
				}
				after, _ := json.Marshal(source)
				if !bytes.Equal(original, after) {
					t.Fatal("source mutated before CAS")
				}
			})
		}
	}
}

func TestRemoteSetCreateField(t *testing.T) {
	for _, empty := range []bool{false, true} {
		source := remoteSetFixture()
		if empty {
			source.Sections = nil
		}
		service := &remoteEditService{items: []typedvault.Item{source}}
		code, _, diagnostic := runRemoteSetFixture(t, service, "replacement-secret", "set", source.ID, "--remote", "--field", "New token", "--value-stdin", "--create-field", "--kind", "concealed", "--json")
		if code != 0 || len(service.puts) != 1 {
			t.Fatalf("creation failed: %d %s", code, diagnostic)
		}
		updated := service.puts[0]
		fields := updated.Sections[0].Fields
		field := fields[len(fields)-1]
		if field.ID == "" || field.Label != "New token" || field.Kind != "concealed" || field.Sensitivity != "secret" || field.AgentPolicy != "reference_only" || field.Value != "replacement-secret" || updated.Revision != source.Revision+1 {
			t.Fatal("invalid created field")
		}
		if !empty && !reflect.DeepEqual(fields[:len(fields)-1], source.Sections[0].Fields) {
			t.Fatal("creation modified existing fields")
		}
	}
}

func TestRemoteSetFailures(t *testing.T) {
	for _, name := range []string{"missing-field", "ambiguous", "missing-item", "conflict", "read", "overflow", "otp-invalid", "otp-policy", "otp-kind"} {
		t.Run(name, func(t *testing.T) {
			source := remoteSetFixture()
			field := "fld_key"
			var flags []string
			service := &remoteEditService{}
			id := source.ID
			switch name {
			case "missing-field":
				field = "absent"
			case "ambiguous":
				source.Sections = append(source.Sections, typedvault.Section{ID: "sec_other", Fields: []typedvault.Field{{ID: "fld_other", Label: "Private Key"}}})
				field = "private key"
			case "missing-item":
				id = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAA"
			case "conflict":
				service.putErr = errors.New("private-provider-error")
			case "read":
				service.readErr = errors.New("private-provider-error")
			case "overflow":
				source.Revision = ^uint64(0)
			case "otp-invalid":
				field = "fld_otp"
			case "otp-policy":
				field = "fld_otp"
				flags = []string{"--agent-policy", "reference_only"}
			case "otp-kind":
				field = "fld_otp"
				flags = []string{"--kind", "text"}
			}
			service.items = []typedvault.Item{source}
			args := append([]string{"set", id, "--remote", "--field", field, "--value-stdin", "--json"}, flags...)
			code, out, diagnostic := runRemoteSetFixture(t, service, "replacement-secret", args...)
			writes := 0
			if name == "conflict" {
				writes = 1
			}
			if code != 1 || out != "" || diagnostic == "" || service.reads != 1 || len(service.puts) != writes {
				t.Fatalf("code=%d reads=%d writes=%d", code, service.reads, len(service.puts))
			}
			if strings.Contains(diagnostic, "replacement-secret") {
				t.Fatal("diagnostic leaked value")
			}
		})
	}
}

func TestRemoteSetValidatesBeforeDependencies(t *testing.T) {
	base := []string{"set", commandUploadItem, "--remote", "--field", "Token", "--value-stdin"}
	cases := [][]string{
		{"set"}, {"set", commandUploadItem, "--field", "Token"},
		{"set", "itm_0123456789abcdef01234567", "--field", "Token", "--value-stdin"},
		append(append([]string{}, base...), "--create-field"),
		append(append([]string{}, base...), "--kind", "invalid"),
		append(append([]string{}, base...), "--agent-policy", "invalid"),
		append(append([]string{}, base...), "--value", "replacement-secret"),
		append(append([]string{}, base...), "--value-stdin"),
		append(append([]string{}, base...), "--text"),
		{"set", commandUploadItem, "--field", string([]byte{0xff}), "--value-stdin"},
	}
	for i, args := range cases {
		var out, diagnostic bytes.Buffer
		if code := runRemoteItemsWithInput(args, strings.NewReader("replacement-secret"), &out, &diagnostic, nil, nil, nil); code != 2 || out.Len() != 0 || diagnostic.Len() == 0 {
			t.Fatalf("invalid input case %d", i)
		}
	}
	for _, value := range []string{string([]byte{0xff}), strings.Repeat("x", 65_537), strings.Repeat("x", maxStdinValue+1)} {
		var out, diagnostic bytes.Buffer
		if code := runRemoteItemsWithInput(base, strings.NewReader(value), &out, &diagnostic, nil, nil, nil); code == 0 || out.Len() != 0 {
			t.Fatal("invalid value reached dependencies")
		}
	}
}

func TestHostedSetRequiresRemoteBeforeLocalDependencies(t *testing.T) {
	var out, diagnostic bytes.Buffer
	code := runItem([]string{"set", commandUploadItem, "--field", "Token", "--value-stdin"}, strings.NewReader("replacement-secret"), &out, &diagnostic, nil)
	if code != 2 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "requires --remote") {
		t.Fatal("hosted ID was routed to local set")
	}
}

func TestRemoteSetOTPValuePreservesCodePolicy(t *testing.T) {
	source := remoteSetFixture()
	service := &remoteEditService{items: []typedvault.Item{source}}
	seed := "JBSWY3DPEHPK3PXP"
	code, out, diagnostic := runRemoteSetFixture(t, service, seed, "set", source.ID, "--remote", "--field", "fld_otp", "--value-stdin", "--json")
	if code != 0 || diagnostic != "" || len(service.puts) != 1 || strings.Contains(out, seed) {
		t.Fatal("OTP update failed or exposed value")
	}
	expected := remoteSetFixture()
	expected.Revision++
	expected.Sections[0].Fields[3].Value = seed
	if !reflect.DeepEqual(service.puts[0], expected) {
		t.Fatal("OTP update changed policy or unrelated state")
	}
}

func TestChangeRemoteSetKindAndRandomness(t *testing.T) {
	source := remoteSetFixture()
	updated, result, err := changeRemoteFieldValue([]typedvault.Item{source}, source.ID, itemSetOptions{field: "fld_key", kind: "text", hasKind: true}, "replacement-secret", nil)
	if err != nil || !result.Changed || updated.Sections[0].Fields[0].Sensitivity != "secret" || updated.Sections[0].Fields[0].Kind != "text" {
		t.Fatal("explicit kind change failed or reduced sensitivity")
	}
	options := itemSetOptions{field: "New", kind: "concealed", hasKind: true, createField: true}
	if _, _, err := changeRemoteFieldValue([]typedvault.Item{source}, source.ID, options, "replacement-secret", strings.NewReader("")); err == nil {
		t.Fatal("randomness failure accepted")
	}
}
