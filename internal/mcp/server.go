package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/application"
	"github.com/c6svault/cli/internal/keystore"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/requestsettings"
)

const protocolVersion = "2025-06-18"

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type resourceRead struct {
	URI string `json:"uri"`
}

type itemInspectArguments struct {
	ItemID string `json:"itemId"`
}

type requestListArguments struct {
	State string `json:"state,omitempty"`
}

type requestIDArguments struct {
	RequestID string `json:"requestId"`
}

// requestVault is an organization's vault, or nothing for the Personal one. An explicit
// null is refused, so it never turns into a Personal item.
type requestVault struct{ *actionintent.VaultReference }

func (v *requestVault) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&v.VaultReference); err != nil {
		return err
	}
	if v.VaultReference == nil || !v.Valid() {
		return errors.New("invalid vault")
	}
	return nil
}

var fieldID = regexp.MustCompile(fieldIDPattern)

// A field's ID starts with "fld_" or is a word, such as "password".
const fieldIDPattern = "^[A-Za-z0-9_-]{1,128}$"

type requestSecretBinding struct {
	Vault       requestVault `json:"vault,omitzero"`
	ItemID      string       `json:"itemId"`
	FieldID     string       `json:"fieldId"`
	Revision    uint64       `json:"revision"`
	Environment string       `json:"environment"`
}

type requestAttachmentBinding struct {
	ItemID       string `json:"itemId"`
	AttachmentID string `json:"attachmentId"`
	Revision     uint64 `json:"revision"`
	Environment  string `json:"environment"`
}

type requestProcess struct {
	Executable       string   `json:"executable"`
	Arguments        []string `json:"arguments,omitempty"`
	WorkingDirectory string   `json:"workingDirectory,omitempty"`
}

type requestCreateArguments struct {
	ApprovalTTL        string                     `json:"approvalTTL,omitempty"`
	ExecutionTTL       string                     `json:"executionTTL,omitempty"`
	Summary            string                     `json:"summary"`
	SecretBindings     []requestSecretBinding     `json:"secretBindings"`
	AttachmentBindings []requestAttachmentBinding `json:"attachmentBindings,omitempty"`
	Process            requestProcess             `json:"process"`
}

type cliRunner func(context.Context, []string) ([]byte, error)

type initializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ClientInfo      implementation `json:"clientInfo"`
	Meta            map[string]any `json:"_meta,omitempty"`
}

type implementation struct {
	Name    string `json:"name"`
	Title   string `json:"title,omitempty"`
	Version string `json:"version"`
}

func Serve(stdin io.Reader, stdout, stderr io.Writer, version string) error {
	return ServeForChannel(stdin, stdout, stderr, version, releasechannel.Stable)
}

func ServeForChannel(stdin io.Reader, stdout, stderr io.Writer, version string, channel releasechannel.Channel) error {
	return serveWithRunner(stdin, stdout, stderr, version, channel, runCurrentCLI)
}

// ServeForChannelProfile pins every child CLI invocation to one profile for
// the lifetime of the MCP process. Tool callers cannot change this binding.
func ServeForChannelProfile(stdin io.Reader, stdout, stderr io.Writer, version string, channel releasechannel.Channel, profile string) error {
	runner := runCurrentCLI
	if profile != "" {
		runner = func(ctx context.Context, arguments []string) ([]byte, error) {
			bound := make([]string, 0, len(arguments)+2)
			bound = append(bound, "--profile", profile)
			bound = append(bound, arguments...)
			return runCurrentCLI(ctx, bound)
		}
	}
	return serveWithRunner(stdin, stdout, stderr, version, channel, runner)
}

func handle(ctx context.Context, req request, version string, channel releasechannel.Channel, runner cliRunner) response {
	if req.JSONRPC != "2.0" || req.Method == "" {
		return errorResponse(req.ID, -32600, "Invalid Request")
	}

	switch req.Method {
	case "initialize":
		var params initializeParams
		if err := decodeStrict(req.Params, &params); err != nil ||
			params.ProtocolVersion == "" || params.Capabilities == nil ||
			params.ClientInfo.Name == "" || params.ClientInfo.Version == "" {
			return errorResponse(req.ID, -32602, "Invalid initialize params")
		}
		return successResponse(req.ID, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities": map[string]any{
				"tools":     map[string]bool{"listChanged": false},
				"resources": map[string]bool{"subscribe": false, "listChanged": false},
			},
			"serverInfo": map[string]string{"name": "c6s", "version": version},
		})
	case "ping":
		return successResponse(req.ID, map[string]any{})
	case "tools/list":
		return successResponse(req.ID, map[string]any{"tools": toolDefinitions()})
	case "tools/call":
		return handleToolCall(ctx, req.ID, req.Params, version, channel, runner)
	case "resources/list":
		return successResponse(req.ID, map[string]any{"resources": resourceDefinitions()})
	case "resources/read":
		return handleResourceRead(req.ID, req.Params, version, channel)
	default:
		return errorResponse(req.ID, -32601, "Method not found")
	}
}

func toolDefinitions() []map[string]any {
	emptySchema := map[string]any{
		"type":                 "object",
		"properties":           map[string]any{},
		"additionalProperties": false,
	}
	readOnly := map[string]bool{
		"readOnlyHint":    true,
		"destructiveHint": false,
		"idempotentHint":  true,
		"openWorldHint":   false,
	}
	remoteReadOnly := map[string]bool{
		"readOnlyHint": true, "destructiveHint": false,
		"idempotentHint": true, "openWorldHint": true,
	}
	requestCreate := map[string]bool{
		"readOnlyHint": false, "destructiveHint": false,
		"idempotentHint": false, "openWorldHint": true,
	}
	requestExecute := map[string]bool{
		"readOnlyHint": false, "destructiveHint": true,
		"idempotentHint": false, "openWorldHint": true,
	}
	return []map[string]any{
		{
			"name":        "c6s_get_capabilities",
			"title":       "Get c6s capabilities",
			"description": "Report the non-sensitive capabilities available in this c6s build.",
			"inputSchema": emptySchema,
			"annotations": readOnly,
		},
		{
			"name":        "c6s_verify_protocol_fixture",
			"title":       "Verify approval fixture",
			"description": "Verify the public synthetic approval-v1 interoperability fixture.",
			"inputSchema": emptySchema,
			"annotations": readOnly,
		},
		{
			"name":        "c6s_inspect_protocol_fixture",
			"title":       "Inspect approval fixture",
			"description": "Return canonical and digest hex for the public synthetic approval-v1 fixture.",
			"inputSchema": emptySchema,
			"annotations": readOnly,
		},
		{
			"name":        "c6s_vault_status",
			"title":       "Get local vault status",
			"description": "Report whether the encrypted local vault is initialized without exposing its filesystem path.",
			"inputSchema": emptySchema,
			"annotations": readOnly,
		},
		{
			"name":        "c6s_list_items",
			"title":       "List local vault items",
			"description": "List decrypted local item metadata. Secret field values are never returned.",
			"inputSchema": emptySchema,
			"annotations": readOnly,
		},
		{
			"name":        "c6s_inspect_item",
			"title":       "Inspect a local vault item",
			"description": "Inspect one local item's encrypted metadata and field descriptors. Values remain redacted.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"properties":           map[string]any{"itemId": map[string]string{"type": "string"}},
				"required":             []string{"itemId"},
				"additionalProperties": false,
			},
			"annotations": readOnly,
		},
		{
			"name":        "c6s_list_requests",
			"title":       "List c6s approval requests",
			"description": "List value-redacted requests for the current c6s account. This never approves, executes, or extends a request.",
			"inputSchema": map[string]any{
				"type": "object", "properties": map[string]any{
					"state": map[string]any{"type": "string", "enum": []string{"pending", "approved", "rejected", "expired"}},
				}, "additionalProperties": false,
			},
			"annotations": remoteReadOnly,
		},
		{
			"name":        "c6s_inspect_request",
			"title":       "Inspect a c6s approval request",
			"description": "Inspect one immutable request and grant state without returning secret values.",
			"inputSchema": requestIDSchema(),
			"annotations": remoteReadOnly,
		},
		{
			"name":        "c6s_create_request",
			"title":       "Create a c6s approval request",
			"description": "Create one exact process-and-secret request for trusted-device review. This does not approve or execute it.",
			"inputSchema": createRequestSchema(),
			"annotations": requestCreate,
		},
		{
			"name":        "c6s_execute_approved_request",
			"title":       "Execute an approved c6s request",
			"description": "Atomically consume the available one-time grant and run only the immutable approved process. Output is bounded and secret-redacted.",
			"inputSchema": requestIDSchema(),
			"annotations": requestExecute,
		},
	}
}

func resourceDefinitions() []map[string]any {
	return []map[string]any{
		{
			"uri":         "c6s://capabilities",
			"name":        "c6s capabilities",
			"description": "Non-sensitive capability state for this c6s build.",
			"mimeType":    "application/json",
		},
		{
			"uri":         "c6s://protocol/approval-v1",
			"name":        "approval-v1 fixture",
			"description": "Canonical and digest hex for the public synthetic approval fixture.",
			"mimeType":    "application/json",
		},
		{
			"uri":         "c6s://vault/items",
			"name":        "Local vault item metadata",
			"description": "Decrypted local item metadata and field counts with no secret values.",
			"mimeType":    "application/json",
		},
	}
}

func handleToolCall(ctx context.Context, id, params json.RawMessage, version string, channel releasechannel.Channel, runner cliRunner) response {
	var call toolCall
	if err := decodeStrict(params, &call); err != nil || call.Name == "" {
		return errorResponse(id, -32602, "Invalid tools/call params")
	}
	var result any
	switch call.Name {
	case "c6s_get_capabilities":
		if !emptyArguments(call.Arguments) {
			return errorResponse(id, -32602, "This tool accepts no arguments")
		}
		result = capabilities(version)
	case "c6s_verify_protocol_fixture":
		if !emptyArguments(call.Arguments) {
			return errorResponse(id, -32602, "This tool accepts no arguments")
		}
		if err := application.VerifyProtocolFixture(); err != nil {
			return toolError(id, "Protocol fixture verification failed")
		}
		result = map[string]any{"fixture": "approval-v1", "verified": true}
	case "c6s_inspect_protocol_fixture":
		if !emptyArguments(call.Arguments) {
			return errorResponse(id, -32602, "This tool accepts no arguments")
		}
		inspection, err := application.InspectProtocolFixture()
		if err != nil {
			return toolError(id, "Protocol fixture inspection failed")
		}
		result = inspection
	case "c6s_vault_status":
		if !emptyArguments(call.Arguments) {
			return errorResponse(id, -32602, "This tool accepts no arguments")
		}
		vault, err := openLocalVault(channel)
		if err != nil {
			return toolError(id, "Local vault is unavailable")
		}
		status, err := vault.Status()
		if err != nil {
			return toolError(id, "Local vault status is unavailable")
		}
		result = map[string]any{"initialized": status.Initialized, "protection": status.Protection, "itemCount": status.ItemCount}
	case "c6s_list_items":
		if !emptyArguments(call.Arguments) {
			return errorResponse(id, -32602, "This tool accepts no arguments")
		}
		vault, err := openLocalVault(channel)
		if err != nil {
			return toolError(id, "Local vault is unavailable")
		}
		items, err := vault.List()
		if err != nil {
			return toolError(id, "Local vault items are unavailable")
		}
		result = items
	case "c6s_inspect_item":
		var arguments itemInspectArguments
		if err := decodeStrict(call.Arguments, &arguments); err != nil || arguments.ItemID == "" {
			return errorResponse(id, -32602, "Invalid local item arguments")
		}
		vault, err := openLocalVault(channel)
		if err != nil {
			return toolError(id, "Local vault is unavailable")
		}
		item, err := vault.Inspect(arguments.ItemID)
		if err != nil {
			return toolError(id, "Local vault item is unavailable")
		}
		result = item
	case "c6s_list_requests":
		var arguments requestListArguments
		if err := decodeStrict(call.Arguments, &arguments); err != nil ||
			(arguments.State != "" && arguments.State != "pending" && arguments.State != "approved" &&
				arguments.State != "rejected" && arguments.State != "expired") {
			return errorResponse(id, -32602, "Invalid request-list arguments")
		}
		argv := []string{"request", "list", "--json"}
		if arguments.State != "" {
			argv = append(argv, "--state", arguments.State)
		}
		return runRequestTool(ctx, id, runner, argv, "Approval requests are unavailable")
	case "c6s_inspect_request":
		var arguments requestIDArguments
		if err := decodeStrict(call.Arguments, &arguments); err != nil || !validOpaqueID(arguments.RequestID, "req_") {
			return errorResponse(id, -32602, "Invalid request-inspection arguments")
		}
		return runRequestTool(ctx, id, runner, []string{"request", "inspect", arguments.RequestID, "--json"}, "Approval request is unavailable")
	case "c6s_create_request":
		var arguments requestCreateArguments
		if err := decodeStrict(call.Arguments, &arguments); err != nil || !validRequestCreate(arguments) {
			return errorResponse(id, -32602, "Invalid request-creation arguments")
		}
		argv := []string{"request", "create", "--summary", arguments.Summary, "--json"}
		if arguments.ApprovalTTL != "" {
			argv = append(argv, "--approval-ttl", arguments.ApprovalTTL)
		}
		if arguments.ExecutionTTL != "" {
			argv = append(argv, "--execution-ttl", arguments.ExecutionTTL)
		}
		if arguments.Process.WorkingDirectory != "" {
			argv = append(argv, "--cwd", arguments.Process.WorkingDirectory)
		}
		for _, binding := range arguments.SecretBindings {
			argv = append(argv, "--inject", fmt.Sprintf("%s:%s:%d:%s", actionintent.ItemPath(binding.Vault.VaultReference, binding.ItemID), binding.FieldID, binding.Revision, binding.Environment))
		}
		for _, binding := range arguments.AttachmentBindings {
			argv = append(argv, "--inject-file", fmt.Sprintf("%s:%s:%d:%s", binding.ItemID, binding.AttachmentID, binding.Revision, binding.Environment))
		}
		argv = append(argv, "--", arguments.Process.Executable)
		argv = append(argv, arguments.Process.Arguments...)
		return runRequestTool(ctx, id, runner, argv, "Approval request creation failed")
	case "c6s_execute_approved_request":
		var arguments requestIDArguments
		if err := decodeStrict(call.Arguments, &arguments); err != nil || !validOpaqueID(arguments.RequestID, "req_") {
			return errorResponse(id, -32602, "Invalid approved-execution arguments")
		}
		return runRequestTool(ctx, id, runner, []string{"request", "execute", arguments.RequestID, "--json"}, "Approved request execution failed")
	default:
		return errorResponse(id, -32602, "Unknown tool")
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		return toolError(id, "Result encoding failed")
	}
	return successResponse(id, map[string]any{
		"content":           []map[string]string{{"type": "text", "text": string(encoded)}},
		"structuredContent": result,
		"isError":           false,
	})
}

func handleResourceRead(id, params json.RawMessage, version string, channel releasechannel.Channel) response {
	var read resourceRead
	if err := decodeStrict(params, &read); err != nil || read.URI == "" {
		return errorResponse(id, -32602, "Invalid resources/read params")
	}

	var value any
	switch read.URI {
	case "c6s://capabilities":
		value = capabilities(version)
	case "c6s://protocol/approval-v1":
		inspection, err := application.InspectProtocolFixture()
		if err != nil {
			return errorResponse(id, -32603, "Protocol fixture inspection failed")
		}
		value = inspection
	case "c6s://vault/items":
		vault, err := openLocalVault(channel)
		if err != nil {
			return errorResponse(id, -32603, "Local vault is unavailable")
		}
		items, err := vault.List()
		if err != nil {
			return errorResponse(id, -32603, "Local vault items are unavailable")
		}
		value = items
	default:
		return errorResponse(id, -32602, "Unknown resource")
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return errorResponse(id, -32603, "Result encoding failed")
	}
	return successResponse(id, map[string]any{
		"contents": []map[string]string{{
			"uri":      read.URI,
			"mimeType": "application/json",
			"text":     string(encoded),
		}},
	})
}

func capabilities(version string) map[string]any {
	return map[string]any{
		"version":            version,
		"network":            true,
		"vault":              true,
		"vaultScope":         "encrypted_local_and_connected_personal",
		"secretReveal":       false,
		"approvalSigning":    false,
		"actionRequest":      true,
		"actionExecution":    true,
		"protocolInspection": true,
	}
}

func requestIDSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"requestId": map[string]any{"type": "string", "pattern": "^req_[0-9A-HJKMNP-TV-Z]{26}$"},
		},
		"required":             []string{"requestId"},
		"additionalProperties": false,
	}
}

func createRequestSchema() map[string]any {
	identifier := func(prefix string) map[string]any {
		return map[string]any{"type": "string", "pattern": "^" + prefix + "[0-9A-HJKMNP-TV-Z]{26}$"}
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"approvalTTL":  map[string]any{"type": "string", "maxLength": 32, "description": "Approval window, whole seconds 1s–24h; omitted uses configured default (built-in 15m)"},
			"executionTTL": map[string]any{"type": "string", "maxLength": 32, "description": "Signed execution window, whole seconds 1s–24h; omitted uses configured default (built-in 15m)"},
			"summary":      map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
			"secretBindings": map[string]any{
				"type": "array", "maxItems": 16,
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"vault": map[string]any{"type": "object", "description": "The organization's vault that holds the item; omitted for the Personal vault",
							"properties": map[string]any{"organizationId": identifier("org_"), "vaultId": identifier("vlt_")},
							"required":   []string{"organizationId", "vaultId"}, "additionalProperties": false},
						"itemId": identifier("itm_"), "fieldId": map[string]any{"type": "string", "pattern": fieldIDPattern},
						"revision":    map[string]any{"type": "integer", "minimum": 1},
						"environment": map[string]any{"type": "string", "pattern": "^[A-Z_][A-Z0-9_]{0,127}$"},
					},
					"required": []string{"itemId", "fieldId", "revision", "environment"}, "additionalProperties": false,
				},
			},
			"attachmentBindings": map[string]any{
				"type": "array", "maxItems": 8,
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"itemId": identifier("itm_"), "attachmentId": identifier("att_"),
						"revision":    map[string]any{"type": "integer", "minimum": 1},
						"environment": map[string]any{"type": "string", "pattern": "^[A-Z_][A-Z0-9_]{0,127}$"},
					},
					"required": []string{"itemId", "attachmentId", "revision", "environment"}, "additionalProperties": false,
				},
			},
			"process": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"executable":       map[string]any{"type": "string", "minLength": 1, "maxLength": 4096},
					"arguments":        map[string]any{"type": "array", "maxItems": 64, "items": map[string]any{"type": "string", "maxLength": 4096}},
					"workingDirectory": map[string]any{"type": "string", "maxLength": 4096},
				},
				"required": []string{"executable"}, "additionalProperties": false,
			},
		},
		"required": []string{"summary", "secretBindings", "process"}, "additionalProperties": false,
	}
}

func validRequestCreate(arguments requestCreateArguments) bool {
	for _, value := range []string{arguments.ApprovalTTL, arguments.ExecutionTTL} {
		if len(value) > 32 {
			return false
		}
		if value != "" {
			if _, err := requestsettings.Parse(value); err != nil {
				return false
			}
		}
	}
	if len(arguments.Summary) == 0 || len(arguments.Summary) > 200 ||
		(len(arguments.SecretBindings) == 0 && len(arguments.AttachmentBindings) == 0) ||
		len(arguments.SecretBindings) > 16 || len(arguments.AttachmentBindings) > 8 ||
		len(arguments.Process.Executable) == 0 || len(arguments.Process.Executable) > 4096 ||
		!actionintent.IsAbsolutePath(arguments.Process.Executable) || len(arguments.Process.Arguments) > 64 ||
		(len(arguments.Process.WorkingDirectory) > 0 && !actionintent.IsAbsolutePath(arguments.Process.WorkingDirectory)) {
		return false
	}
	for _, argument := range arguments.Process.Arguments {
		if len(argument) > 4096 || strings.IndexByte(argument, 0) >= 0 {
			return false
		}
	}
	for _, binding := range arguments.SecretBindings {
		if !validOpaqueID(binding.ItemID, "itm_") || !fieldID.MatchString(binding.FieldID) ||
			binding.Revision == 0 || !validEnvironment(binding.Environment) {
			return false
		}
	}
	destinations := make(map[string]struct{}, len(arguments.SecretBindings)+len(arguments.AttachmentBindings))
	for _, binding := range arguments.SecretBindings {
		if _, duplicate := destinations[binding.Environment]; duplicate {
			return false
		}
		destinations[binding.Environment] = struct{}{}
	}
	for _, binding := range arguments.AttachmentBindings {
		if !validOpaqueID(binding.ItemID, "itm_") || !validOpaqueID(binding.AttachmentID, "att_") ||
			binding.Revision == 0 || !validEnvironment(binding.Environment) {
			return false
		}
		if _, duplicate := destinations[binding.Environment]; duplicate {
			return false
		}
		destinations[binding.Environment] = struct{}{}
	}
	return true
}

func validOpaqueID(value, prefix string) bool {
	if len(value) != len(prefix)+26 || value[:len(prefix)] != prefix {
		return false
	}
	for _, character := range value[len(prefix):] {
		if !bytes.ContainsRune([]byte("0123456789ABCDEFGHJKMNPQRSTVWXYZ"), character) {
			return false
		}
	}
	return true
}

func validEnvironment(value string) bool {
	if len(value) == 0 || len(value) > 128 || !((value[0] >= 'A' && value[0] <= 'Z') || value[0] == '_') {
		return false
	}
	for _, character := range value[1:] {
		if !((character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || character == '_') {
			return false
		}
	}
	return true
}

func runRequestTool(parent context.Context, id json.RawMessage, runner cliRunner, arguments []string, failureMessage string) response {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	if ctx.Err() != nil {
		return toolError(id, failureMessage)
	}
	output, err := runner(ctx, arguments)
	if err != nil {
		var input *actionintent.InputError
		if errors.As(err, &input) {
			encoded, marshalErr := json.Marshal(input)
			if diagnostic, valid := actionintent.ParseInputError(encoded); marshalErr == nil && valid {
				return successResponse(id, map[string]any{
					"content":           []map[string]string{{"type": "text", "text": string(encoded)}},
					"structuredContent": diagnostic, "isError": true,
				})
			}
		}
		return toolError(id, failureMessage)
	}
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.UseNumber()
	var result any
	if err := decoder.Decode(&result); err != nil || result == nil {
		return toolError(id, failureMessage)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return toolError(id, failureMessage)
	}
	return toolSuccess(id, result)
}

func runCurrentCLI(ctx context.Context, arguments []string) ([]byte, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	command := exec.Command(executable, arguments...)
	command.Env = os.Environ()
	var stdout, stderr boundedBuffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err = runCLIProcess(ctx, command)
	if err != nil || stdout.overflow || stderr.overflow {
		if err != nil && !stdout.overflow && !stderr.overflow && stdout.Len() == 0 {
			if diagnostic, valid := actionintent.ParseInputError(stderr.Bytes()); valid {
				return nil, diagnostic
			}
		}
		return nil, fmt.Errorf("c6s request command failed")
	}
	return stdout.Bytes(), nil
}

type boundedBuffer struct {
	bytes.Buffer
	overflow bool
}

func (buffer *boundedBuffer) Write(value []byte) (int, error) {
	const maximum = 2 << 20
	written := len(value)
	remaining := maximum - buffer.Len()
	if remaining <= 0 {
		buffer.overflow = true
		return written, nil
	}
	if len(value) > remaining {
		value = value[:remaining]
		buffer.overflow = true
	}
	_, _ = buffer.Buffer.Write(value)
	return written, nil
}

func toolSuccess(id json.RawMessage, result any) response {
	encoded, err := json.Marshal(result)
	if err != nil {
		return toolError(id, "Result encoding failed")
	}
	return successResponse(id, map[string]any{
		"content":           []map[string]string{{"type": "text", "text": string(encoded)}},
		"structuredContent": result,
		"isError":           false,
	})
}

func openLocalVault(channel releasechannel.Channel) (*localvault.Service, error) {
	path, err := localvault.DefaultPath(channel)
	if err != nil {
		return nil, err
	}
	return localvault.New(path, keystore.NewVaultStore(channel)), nil
}

func emptyArguments(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	var arguments map[string]json.RawMessage
	return json.Unmarshal(raw, &arguments) == nil && arguments != nil && len(arguments) == 0
}

func decodeStrict(raw json.RawMessage, value any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("missing params")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func successResponse(id json.RawMessage, result any) response {
	return response{JSONRPC: "2.0", ID: id, Result: result}
}

func errorResponse(id json.RawMessage, code int, message string) response {
	return response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}}
}

func toolError(id json.RawMessage, message string) response {
	return successResponse(id, map[string]any{
		"content": []map[string]string{{"type": "text", "text": message}},
		"isError": true,
	})
}
