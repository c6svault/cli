package command

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/localvault"
)

type fakeVault struct {
	status      localvault.Status
	items       []localvault.ItemSummary
	item        localvault.Item
	field       localvault.Field
	created     localvault.ItemSummary
	set         localvault.ItemSummary
	setInput    localvault.FieldInput
	policy      string
	policyField string
	editKind    *string
	imported    []localvault.CreateInput
	err         error
}

func (v *fakeVault) Init() (localvault.Status, error)   { return v.status, v.err }
func (v *fakeVault) Status() (localvault.Status, error) { return v.status, v.err }
func (v *fakeVault) List() ([]localvault.ItemSummary, error) {
	return v.items, v.err
}
func (v *fakeVault) Inspect(string) (localvault.Item, error) { return v.item, v.err }
func (v *fakeVault) Reveal(string, string) (localvault.Field, error) {
	return v.field, v.err
}
func (v *fakeVault) Create(localvault.CreateInput) (localvault.ItemSummary, error) {
	return v.created, v.err
}
func (v *fakeVault) Import(inputs []localvault.CreateInput) ([]localvault.ItemSummary, error) {
	v.imported = inputs
	return []localvault.ItemSummary{v.created}, v.err
}
func (v *fakeVault) Set(_ string, input localvault.FieldInput) (localvault.ItemSummary, error) {
	v.setInput = input
	return v.set, v.err
}
func (v *fakeVault) SetAgentPolicy(_ string, field, policy string) (localvault.ItemSummary, error) {
	v.policyField = field
	v.policy = policy
	return v.set, v.err
}
func (v *fakeVault) Edit(_ string, _ *string, kind *string, _ *bool) (localvault.ItemSummary, error) {
	v.editKind = kind
	return v.set, v.err
}
func (v *fakeVault) RemoveField(string, string) (localvault.ItemSummary, error) {
	return v.set, v.err
}
func (v *fakeVault) Delete(string) error { return v.err }

func TestRunItemSetReadsSecretOnlyFromStdin(t *testing.T) {
	service := &fakeVault{set: localvault.ItemSummary{ID: "itm_1", Revision: 2}}
	var stdout, stderr bytes.Buffer
	code := runItem(
		[]string{"set", "itm_1", "--field", "Token", "--value-stdin", "--json"},
		strings.NewReader("super-secret"), &stdout, &stderr, service,
	)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if service.setInput.Value != "super-secret" || service.setInput.Kind != "concealed" || service.setInput.AgentPolicy != "reference_only" {
		t.Fatalf("input = %#v", service.setInput)
	}
	if strings.Contains(stdout.String(), "super-secret") {
		t.Fatalf("set output exposed value: %q", stdout.String())
	}
}

func TestRunItemSetPreservesAllNewlinesByDefault(t *testing.T) {
	service := &fakeVault{set: localvault.ItemSummary{ID: "itm_1", Revision: 2}}
	var stdout, stderr bytes.Buffer
	value := "line one\r\nline two\n"
	code := runItem(
		[]string{"set", "itm_1", "--field", "Private key", "--value-stdin", "--kind", "private_key"},
		strings.NewReader(value), &stdout, &stderr, service,
	)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if service.setInput.Value != value {
		t.Fatalf("value was changed: %q", service.setInput.Value)
	}
}

func TestRunItemSetCanStripExactlyOneFinalNewline(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "lf", in: "token\n", want: "token"},
		{name: "crlf", in: "token\r\n", want: "token"},
		{name: "one only", in: "token\n\n", want: "token\n"},
		{name: "none", in: "token", want: "token"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &fakeVault{set: localvault.ItemSummary{ID: "itm_1", Revision: 2}}
			var stdout, stderr bytes.Buffer
			code := runItem(
				[]string{"set", "itm_1", "--field", "Token", "--value-stdin", "--strip-final-newline"},
				strings.NewReader(test.in), &stdout, &stderr, service,
			)
			if code != 0 || stderr.Len() != 0 {
				t.Fatalf("code=%d stderr=%q", code, stderr.String())
			}
			if service.setInput.Value != test.want {
				t.Fatalf("value=%q want=%q", service.setInput.Value, test.want)
			}
		})
	}
}

func TestRunItemEditChangesKindWithoutReadingAValue(t *testing.T) {
	service := &fakeVault{set: localvault.ItemSummary{ID: "itm_1", Kind: "api_credential", Revision: 2}}
	var stdout, stderr bytes.Buffer
	code := runItem([]string{"edit", "itm_1", "--kind", "api_credential", "--json"}, strings.NewReader(""), &stdout, &stderr, service)
	if code != 0 || stderr.Len() != 0 || service.editKind == nil || *service.editKind != "api_credential" {
		t.Fatalf("code=%d kind=%v stderr=%q", code, service.editKind, stderr.String())
	}
}

func TestRunItemPolicyChangesMetadataWithoutReadingAValue(t *testing.T) {
	service := &fakeVault{set: localvault.ItemSummary{ID: "itm_1", Revision: 3}}
	var stdout, stderr bytes.Buffer
	code := runItem(
		[]string{"policy", "itm_1", "--field", "fld_token", "--agent-policy", "approved_injection", "--json"},
		strings.NewReader("must-not-be-read"), &stdout, &stderr, service,
	)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if service.policyField != "fld_token" || service.policy != "approved_injection" {
		t.Fatalf("field=%q policy=%q", service.policyField, service.policy)
	}
	if strings.Contains(stdout.String(), "must-not-be-read") {
		t.Fatalf("policy output exposed stdin: %q", stdout.String())
	}
}

func TestRunBitwardenImportDefaultsToDryRunAndRedactsValues(t *testing.T) {
	input := `[{"type":2,"name":"Note","notes":"super-secret"}]`
	service := &fakeVault{}
	var stdout, stderr bytes.Buffer
	if code := runImport([]string{"bitwarden", "--json"}, strings.NewReader(input), &stdout, &stderr, service); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if len(service.imported) != 0 || strings.Contains(stdout.String(), "super-secret") {
		t.Fatalf("dry run wrote or exposed a secret: %#v %q", service.imported, stdout.String())
	}
	stdout.Reset()
	if code := runImport([]string{"bitwarden", "--yes", "--json"}, strings.NewReader(input), &stdout, &stderr, service); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if len(service.imported) != 1 || strings.Contains(stdout.String(), "super-secret") {
		t.Fatalf("import failed or exposed a secret: %#v %q", service.imported, stdout.String())
	}
}

func TestRunItemRevealRequiresExplicitShow(t *testing.T) {
	service := &fakeVault{field: localvault.Field{Label: "Token", Value: "super-secret"}}
	var stdout, stderr bytes.Buffer
	code := runItem([]string{"reveal", "itm_1", "--field", "Token"}, strings.NewReader(""), &stdout, &stderr, service)
	if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--show") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = runItem([]string{"reveal", "itm_1", "--field", "Token", "--show"}, strings.NewReader(""), &stdout, &stderr, service)
	if code != 0 || stdout.String() != "super-secret" || stderr.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestRunVaultRedactsUnexpectedErrors(t *testing.T) {
	service := &fakeVault{err: errors.New("backend contained super-secret")}
	var stdout, stderr bytes.Buffer
	code := runVault([]string{"status"}, &stdout, &stderr, service)
	if code != 1 || strings.Contains(stderr.String(), "super-secret") {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}

func TestRunItemSetAcceptsSemanticKindAndAgentPolicy(t *testing.T) {
	service := &fakeVault{set: localvault.ItemSummary{ID: "itm_1", Revision: 2}}
	var stdout, stderr bytes.Buffer
	code := runItem(
		[]string{"set", "itm_1", "--field", "Private key", "--value-stdin", "--kind", "private_key", "--agent-policy", "never_agent"},
		strings.NewReader("private-material"), &stdout, &stderr, service,
	)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if service.setInput.Kind != "private_key" || !service.setInput.Sensitive || service.setInput.AgentPolicy != "never_agent" {
		t.Fatalf("input = %#v", service.setInput)
	}
}

func TestRunItemSetDefaultsTOTPToNeverAgentSecret(t *testing.T) {
	service := &fakeVault{set: localvault.ItemSummary{ID: "itm_1", Revision: 2}}
	var stdout, stderr bytes.Buffer
	code := runItem(
		[]string{"set", "itm_1", "--field", "One-time password seed", "--value-stdin", "--kind", "totp_seed"},
		strings.NewReader("JBSWY3DPEHPK3PXP"), &stdout, &stderr, service,
	)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if !service.setInput.Sensitive || service.setInput.AgentPolicy != "never_agent" {
		t.Fatalf("input = %#v", service.setInput)
	}
}
