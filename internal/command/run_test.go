package command

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/endpointpolicy"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
)

func TestRemoteItemReadErrorDistinguishesAuthenticatedDecryptionFailure(t *testing.T) {
	err := &remote.ItemDecryptionError{ItemID: "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV", Revision: 7}
	var human bytes.Buffer
	writeRemoteItemReadError(&human, false, err)
	if !strings.Contains(human.String(), err.ItemID) || !strings.Contains(human.String(), "revision 7") ||
		strings.Contains(human.String(), "unavailable") {
		t.Fatalf("human diagnostic = %q", human.String())
	}

	var machine bytes.Buffer
	writeRemoteItemReadError(&machine, true, err)
	var result remoteItemReadErrorOutput
	if decodeErr := json.Unmarshal(machine.Bytes(), &result); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if result.Code != "vault_item_decryption_failed" || result.HostedItemID != err.ItemID ||
		result.HostedRevision != 7 || result.WritesApplied != 0 {
		t.Fatalf("machine diagnostic = %#v", result)
	}
}

func TestRemoteItemReadErrorDistinguishesTypedDocumentFailure(t *testing.T) {
	err := &remote.ItemDocumentError{ItemID: "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV", Revision: 8}
	var machine bytes.Buffer
	writeRemoteItemReadError(&machine, true, err)
	var result remoteItemReadErrorOutput
	if decodeErr := json.Unmarshal(machine.Bytes(), &result); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if result.Code != "vault_item_document_invalid" || result.HostedItemID != err.ItemID || result.HostedRevision != 8 || result.WritesApplied != 0 {
		t.Fatalf("machine diagnostic = %#v", result)
	}
}

func TestRemoteTransportDiagnosticDoesNotClaimServerRejection(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{endpointpolicy.ErrTransport, "the remote service is unavailable"},
		{&remote.Rejection{StatusCode: 503}, "the server rejected the request (HTTP 503)"},
		{remote.ErrSessionExpired, "session expired; run `c6s login` again"},
	} {
		if got := remoteDeviceError(tc.err); got != tc.want {
			t.Fatalf("diagnostic = %q, want %q", got, tc.want)
		}
	}
}

func TestVaultConnectionKeyMismatchIsTypedAndReportsNoChanges(t *testing.T) {
	var human bytes.Buffer
	writeVaultConnectionError(&human, false, remote.ErrVaultKeyMismatch)
	if !strings.Contains(human.String(), "nothing was changed") {
		t.Fatalf("human diagnostic = %q", human.String())
	}

	var machine bytes.Buffer
	writeVaultConnectionError(&machine, true, remote.ErrVaultKeyMismatch)
	var result vaultKeyMismatchOutput
	if err := json.Unmarshal(machine.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Code != "vault_key_mismatch" || result.KeyChanged || result.ConnectionChanged {
		t.Fatalf("machine diagnostic = %#v", result)
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"version"}, &stdout, &stderr, "test"); code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if stdout.String() != "c6s test\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

type fakeDeviceService struct {
	setup  deviceidentity.SetupResult
	status deviceidentity.StatusResult
	err    error
}

func (s fakeDeviceService) Setup() (deviceidentity.SetupResult, error)   { return s.setup, s.err }
func (s fakeDeviceService) Status() (deviceidentity.StatusResult, error) { return s.status, s.err }

func TestRunDeviceSetupJSONDoesNotContainPrivateKeys(t *testing.T) {
	identity := deviceidentity.Identity{
		EncryptionFingerprint: "aaaa:bbbb",
		SigningFingerprint:    "cccc:dddd",
		ShortIdentifier:       "cli_1234",
		Protection:            "memory_test",
	}
	var stdout, stderr bytes.Buffer
	code := runDevice(
		[]string{"setup", "--json"},
		&stdout,
		&stderr,
		fakeDeviceService{setup: deviceidentity.SetupResult{Configured: true, Created: true, Identity: identity}},
	)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"shortIdentifier":"cli_1234"`) ||
		strings.Contains(strings.ToLower(stdout.String()), "private") {
		t.Fatalf("unsafe JSON output: %q", stdout.String())
	}
}

func TestRunDeviceStatusReportsUnconfiguredAsStableState(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runDevice(
		[]string{"status", "--json"},
		&stdout,
		&stderr,
		fakeDeviceService{status: deviceidentity.StatusResult{Configured: false}},
	)
	if code != 0 || stdout.String() != "{\"configured\":false,\"identity\":null}\n" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestRunUnknownCommandUsesStderr(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"nope"}, &stdout, &stderr, "test"); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
}

func TestRunDoesNotExposeDemoCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"demo"}, &stdout, &stderr, "test"); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestRunMCPUsesInjectedStdio(t *testing.T) {
	t.Setenv("C6S_PROFILE", "")
	path := filepath.Join(t.TempDir(), "accounts.json")
	if err := account.NewFileStore(path).Save(account.Document{
		Version: 3, DefaultProfileID: "test-profile",
		Profiles: []account.Profile{{
			ID: "test-profile", Alias: "test", Server: "https://example.invalid",
			UserID: "test-user", OrganizationID: "test-org", ExpiresAt: time.Now().Add(time.Hour),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	stdin, client := io.Pipe()
	defer stdin.Close()
	defer client.Close()
	go func() { _, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}`+"\n") }()
	// Keep the session alive until its response; EOF cancels pending work.
	stdout := mcpClosingWriter{closeInput: client.Close}
	var stderr bytes.Buffer
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pathCalls := 0
	resolvePath := func(channel releasechannel.Channel) (string, error) {
		pathCalls++
		if channel != releasechannel.Stable {
			t.Fatal("wrong channel")
		}
		return path, nil
	}

	if code := runWithProfilePath([]string{"mcp"}, stdin, &stdout, &stderr, "test", releasechannel.Stable, resolvePath); code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if stdout.String() != "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "MCP stdio server ready") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || pathCalls != 1 || !bytes.Equal(before, after) {
		t.Fatal("MCP did not preserve the injected profile file")
	}
}

func TestRunMCPRequiresAnExplicitlyAvailableProfile(t *testing.T) {
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	var stdout, stderr bytes.Buffer
	code := runMCPWithProfiles(strings.NewReader(""), &stdout, &stderr, "test", releasechannel.Stable, "", profiles)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "no account is configured") {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
}

type mcpClosingWriter struct {
	bytes.Buffer
	closeInput func() error
}

func (writer *mcpClosingWriter) Write(value []byte) (int, error) {
	n, err := writer.Buffer.Write(value)
	_ = writer.closeInput()
	return n, err
}
