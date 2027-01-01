package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/actionintent"
)

func TestServeLifecycleDiscoveryAndReadOnlyCalls(t *testing.T) {
	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"c6s_get_capabilities","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"c6s_verify_protocol_fixture","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/list","params":{}}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"c6s://protocol/approval-v1"}}`,
	}
	var stdout, stderr bytes.Buffer

	if err := serveTranscript(t, strings.Join(requests, "\n")+"\n", &stdout, &stderr, runCurrentCLI); err != nil {
		t.Fatalf("Serve() error = %v", err)
	}

	responses := decodeResponses(t, stdout.String())
	if len(responses) != 6 {
		t.Fatalf("response count = %d, want 6; stdout = %q", len(responses), stdout.String())
	}
	if responses[0]["result"].(map[string]any)["protocolVersion"] != protocolVersion {
		t.Fatalf("initialize result = %#v", responses[0]["result"])
	}

	tools := responses[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 10 {
		t.Fatalf("tool count = %d", len(tools))
	}
	for _, rawTool := range tools {
		if strings.Contains(rawTool.(map[string]any)["name"].(string), "demo") {
			t.Fatalf("demo tool remains discoverable: %#v", rawTool)
		}
	}
	for _, rawTool := range tools[:8] {
		annotations := rawTool.(map[string]any)["annotations"].(map[string]any)
		if annotations["readOnlyHint"] != true || annotations["destructiveHint"] != false {
			t.Fatalf("unsafe annotations = %#v", annotations)
		}
	}

	capabilities := responses[2]["result"].(map[string]any)["structuredContent"].(map[string]any)
	if capabilities["version"] != "test" || capabilities["secretReveal"] != false ||
		capabilities["vaultScope"] != "encrypted_local_and_connected_personal" || capabilities["actionRequest"] != true {
		t.Fatalf("capabilities = %#v", capabilities)
	}
	verified := responses[3]["result"].(map[string]any)["structuredContent"].(map[string]any)
	if verified["verified"] != true {
		t.Fatalf("verified = %#v", verified)
	}
	resources := responses[4]["result"].(map[string]any)["resources"].([]any)
	if len(resources) != 3 {
		t.Fatalf("resource count = %d", len(resources))
	}
	for _, rawResource := range resources {
		if strings.Contains(rawResource.(map[string]any)["uri"].(string), "demo") {
			t.Fatalf("demo resource remains discoverable: %#v", rawResource)
		}
	}
	contents := responses[5]["result"].(map[string]any)["contents"].([]any)
	if !strings.Contains(contents[0].(map[string]any)["text"].(string), "canonicalHex") {
		t.Fatalf("resource contents = %#v", contents)
	}
	if !strings.Contains(stderr.String(), "ready") || !strings.Contains(stderr.String(), "closed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatalf("stdout contains non-JSON frame: %q", line)
		}
	}
}

func TestRequestToolsUseExactArgumentVectorsAndSafeAnnotations(t *testing.T) {
	requestID := "req_00000000000000000000000000"
	itemID := "itm_00000000000000000000000000"
	fieldID := "fld_00000000000000000000000000"
	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"c6s_list_requests","arguments":{"state":"pending"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"c6s_inspect_request","arguments":{"requestId":"` + requestID + `"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"c6s_create_request","arguments":{"summary":"Deploy exact revision","approvalTTL":"30m","executionTTL":"20m","secretBindings":[{"itemId":"` + itemID + `","fieldId":"` + fieldID + `","revision":7,"environment":"API_TOKEN"}],"process":{"executable":"/usr/bin/env","arguments":["$(never-a-shell)"],"workingDirectory":"/tmp"}}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"c6s_execute_approved_request","arguments":{"requestId":"` + requestID + `"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"c6s_execute_approved_request","arguments":{"requestId":"not-a-request"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"c6s_create_request","arguments":{"summary":"Unsafe","secretBindings":[{"itemId":"` + itemID + `","fieldId":"` + fieldID + `","revision":7,"environment":"bad-name"}],"process":{"executable":"relative-command"}}}}`,
	}
	var calls [][]string
	runner := func(_ context.Context, arguments []string) ([]byte, error) {
		calls = append(calls, append([]string(nil), arguments...))
		return []byte(`{"id":"` + requestID + `","effectiveState":"pending"}`), nil
	}
	var stdout, stderr bytes.Buffer
	if err := serveTranscript(t, strings.Join(requests, "\n")+"\n", &stdout, &stderr, runner); err != nil {
		t.Fatalf("serveWithRunner() error = %v", err)
	}
	responses := decodeResponses(t, stdout.String())
	if len(responses) != 8 {
		t.Fatalf("response count = %d", len(responses))
	}
	for _, index := range []int{6, 7} {
		if responses[index]["error"].(map[string]any)["code"] != float64(-32602) {
			t.Fatalf("invalid call %d response = %#v", index, responses[index])
		}
	}
	tools := responses[1]["result"].(map[string]any)["tools"].([]any)
	annotations := map[string]map[string]any{}
	for _, raw := range tools {
		tool := raw.(map[string]any)
		annotations[tool["name"].(string)] = tool["annotations"].(map[string]any)
	}
	if annotations["c6s_create_request"]["idempotentHint"] != false ||
		annotations["c6s_create_request"]["destructiveHint"] != false ||
		annotations["c6s_execute_approved_request"]["destructiveHint"] != true {
		t.Fatalf("unsafe request annotations = %#v", annotations)
	}
	want := [][]string{
		{"request", "list", "--json", "--state", "pending"},
		{"request", "inspect", requestID, "--json"},
		{"request", "create", "--summary", "Deploy exact revision", "--json", "--approval-ttl", "30m", "--execution-ttl", "20m", "--cwd", "/tmp", "--inject", itemID + ":" + fieldID + ":7:API_TOKEN", "--", "/usr/bin/env", "$(never-a-shell)"},
		{"request", "execute", requestID, "--json"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("runner calls = %#v, want %#v", calls, want)
	}
}

func TestRequestToolFailureDoesNotForwardSubprocessDiagnostics(t *testing.T) {
	requests := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"c6s_list_requests","arguments":{}}}` + "\n"
	runner := func(context.Context, []string) ([]byte, error) {
		return nil, errors.New("sensitive backend and filesystem detail")
	}
	var stdout, stderr bytes.Buffer
	if err := serveTranscript(t, requests, &stdout, &stderr, runner); err != nil {
		t.Fatalf("serveWithRunner() error = %v", err)
	}
	if strings.Contains(stdout.String(), "sensitive") || strings.Contains(stdout.String(), "filesystem") {
		t.Fatalf("subprocess diagnostics leaked: %q", stdout.String())
	}
	responses := decodeResponses(t, stdout.String())
	result := responses[0]["result"].(map[string]any)
	if result["isError"] != true {
		t.Fatalf("tool failure = %#v", result)
	}
}

func TestRequestToolForwardsOnlyClosedInputDiagnostics(t *testing.T) {
	diagnostic := actionintent.NewInputError("request_input_empty", actionintent.SecretReference{
		ItemID: "itm_synthetic", FieldID: "fld_synthetic", Revision: 5, Environment: "TOKEN",
	})
	diagnostic.Operation = "execute"
	runner := func(context.Context, []string) ([]byte, error) { return nil, diagnostic }
	response := runRequestTool(context.Background(), json.RawMessage(`1`), runner, []string{"request", "execute"}, "Execution failed")
	result := response.Result.(map[string]any)
	if result["isError"] != true || result["structuredContent"].(*actionintent.InputError).Code != "request_input_empty" {
		t.Fatal("safe diagnostic was not preserved")
	}
	diagnostic.Message = "synthetic-private-child-output"
	response = runRequestTool(context.Background(), json.RawMessage(`1`), runner, nil, "Execution failed")
	encoded, _ := json.Marshal(response)
	if strings.Contains(string(encoded), "synthetic-private") || strings.Contains(string(encoded), "structuredContent") {
		t.Fatal("unvalidated diagnostic was forwarded")
	}
}

func TestRequestToolPreservesSuppressedOutputExecutionState(t *testing.T) {
	runner := func(context.Context, []string) ([]byte, error) {
		return []byte(`{"grantState":"consumed","exitCode":7,"stdout":"","stderr":"","outputSuppressed":true,"outputSuppressionReason":"short_protected_input"}`), nil
	}
	response := runRequestTool(context.Background(), json.RawMessage(`1`), runner, nil, "Execution failed")
	result := response.Result.(map[string]any)["structuredContent"].(map[string]any)
	if result["grantState"] != "consumed" || result["outputSuppressed"] != true || result["exitCode"].(json.Number).String() != "7" {
		t.Fatal("suppressed output was treated as a retryable failure")
	}
}

func TestCreateRequestToolForwardsApprovedPrivateFileBinding(t *testing.T) {
	itemID := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	attachmentID := "att_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	requestID := "req_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	request := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"c6s_create_request","arguments":{"summary":"Sign build","secretBindings":[{"vault":{"organizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV","vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"},"itemId":"` + itemID + `","fieldId":"password","revision":3,"environment":"TEAM_TOKEN"}],"attachmentBindings":[{"itemId":"` + itemID + `","attachmentId":"` + attachmentID + `","revision":2,"environment":"ASC_KEY_FILE"}],"process":{"executable":"/usr/bin/true"}}}}` + "\n"
	var call []string
	runner := func(_ context.Context, arguments []string) ([]byte, error) {
		call = append([]string(nil), arguments...)
		return []byte(`{"id":"` + requestID + `","effectiveState":"pending"}`), nil
	}
	var stdout, stderr bytes.Buffer
	if err := serveTranscript(t, request, &stdout, &stderr, runner); err != nil {
		t.Fatal(err)
	}
	want := []string{"request", "create", "--summary", "Sign build", "--json",
		"--inject", "org_01ARZ3NDEKTSV4RRFFQ69G5FAV/vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV/" + itemID + ":password:3:TEAM_TOKEN", "--inject-file", itemID + ":" + attachmentID + ":2:ASC_KEY_FILE", "--", "/usr/bin/true"}
	if !reflect.DeepEqual(call, want) {
		t.Fatalf("runner call = %#v, want %#v", call, want)
	}
	// An explicit null never becomes a Personal item.
	call = nil
	const vault = `{"organizationId":"org_01ARZ3NDEKTSV4RRFFQ69G5FAV","vaultId":"vlt_01ARZ3NDEKTSV4RRFFQ69G5FAV"}`
	if err := serveTranscript(t, strings.Replace(request, vault, "null", 1), &stdout, &stderr, runner); err != nil || call != nil {
		t.Fatalf("null vault: %v, %v", call, err)
	}
}

func TestServeRejectsMalformedUnknownAndArgumentBearingCalls(t *testing.T) {
	requests := []string{
		`not-json`,
		`{"jsonrpc":"2.0","id":1,"method":"unknown"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"c6s_get_capabilities","arguments":{"unexpected":true}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"c6s://unknown"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"c6s_get_capabilities","arguments":null}}`,
		`{"jsonrpc":"2.0","id":5,"method":"initialize","params":{}}`,
	}
	var stdout, stderr bytes.Buffer

	if err := serveTranscript(t, strings.Join(requests, "\n")+"\n", &stdout, &stderr, runCurrentCLI); err != nil {
		t.Fatalf("Serve() error = %v", err)
	}

	responses := decodeResponses(t, stdout.String())
	wantCodes := []float64{-32700, -32601, -32602, -32602, -32602, -32602}
	if len(responses) != len(wantCodes) {
		t.Fatalf("response count = %d", len(responses))
	}
	for index, want := range wantCodes {
		got := responses[index]["error"].(map[string]any)["code"]
		if got != want {
			t.Fatalf("response %d error code = %v, want %v", index, got, want)
		}
	}
}

func decodeResponses(t *testing.T, output string) []map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	responses := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		var response map[string]any
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("decode response %q: %v", line, err)
		}
		responses = append(responses, response)
	}
	return responses
}
