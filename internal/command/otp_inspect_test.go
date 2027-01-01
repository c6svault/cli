package command

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/typedvault"
)

func TestRemoteOTPInspectionReportsPermissionWithoutSecretsOrWrites(t *testing.T) {
	for _, tc := range []struct {
		name, policy, sensitivity, agentPolicy string
	}{
		{"absent", "", "secret", "never_agent"},
		{"required", "approval_required", "secret", "never_agent"},
		{"unknown", "future_policy", "secret", "never_agent"},
		{"allowed", "allow_read", "secret", "never_agent"},
		{"wrong_sensitivity", "allow_read", "protected", "never_agent"},
		{"wrong_seed_policy", "allow_read", "secret", "approved_injection"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
			profile, err := profiles.Upsert("https://c6s.example.invalid", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic-token")}}
			source := remotePolicyFixture()
			source.Sections[0].Fields[0] = typedvault.Field{
				ID: "fld_otp", Label: "Synthetic OTP", Kind: "totp_seed", Sensitivity: tc.sensitivity,
				AgentPolicy: tc.agentPolicy, OTPCodePolicy: tc.policy, Value: otpSyntheticURI,
			}
			service := &remotePolicyService{items: []typedvault.Item{source}}
			var stdout, stderr bytes.Buffer
			if runRemoteItems([]string{"inspect", source.ID, "--remote", "--json"}, &stdout, &stderr, profiles, tokens, service) != 0 {
				t.Fatal("inspection failed", stderr.String())
			}
			var view remoteItemView
			if err := json.Unmarshal(stdout.Bytes(), &view); err != nil || len(view.Fields) != 2 {
				t.Fatal("invalid metadata result", err)
			}
			if view.Fields[0].OTPCodeReadAllowed == nil || *view.Fields[0].OTPCodeReadAllowed || view.Fields[0].OTPCodePolicy != tc.policy {
				t.Fatal("direct code access was advertised or raw policy lost")
			}
			if view.Fields[1].OTPCodeReadAllowed != nil {
				t.Fatal("ordinary field incorrectly advertised OTP access")
			}
			if strings.Contains(stdout.String()+stderr.String(), "GEZDG") || strings.Contains(stdout.String(), "otpauth://") || strings.Contains(stdout.String(), `"value"`) {
				t.Fatal("inspection exposed protected content")
			}
			if service.puts != 0 || service.fullReads != 0 || service.metadataReads != 1 || !reflect.DeepEqual(service.items[0], source) || string(tokens.values[profile.ID]) != "synthetic-token" {
				t.Fatal("inspection changed permission, content or credentials")
			}
		})
	}
}
