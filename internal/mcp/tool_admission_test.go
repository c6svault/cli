package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/releasechannel"
)

// This is an admission tripwire, not authorization policy. New tools require
// review against the accepted MCP integration contract before
// this accepted surface changes. In particular, adding a mutation requires
// its accepted CLI command, shared authorization, preview/dry-run,
// idempotency, rate-limit and audit evidence. A new entry here is not evidence.
// Existing create/execute tools retain their accepted non-idempotent semantics.
func acceptedToolAnnotations() map[string]map[string]bool {
	localRead := map[string]bool{
		"readOnlyHint": true, "destructiveHint": false,
		"idempotentHint": true, "openWorldHint": false,
	}
	remoteRead := map[string]bool{
		"readOnlyHint": true, "destructiveHint": false,
		"idempotentHint": true, "openWorldHint": true,
	}
	return map[string]map[string]bool{
		"c6s_get_capabilities":         localRead,
		"c6s_verify_protocol_fixture":  localRead,
		"c6s_inspect_protocol_fixture": localRead,
		"c6s_vault_status":             localRead,
		"c6s_list_items":               localRead,
		"c6s_inspect_item":             localRead,
		"c6s_list_requests":            remoteRead,
		"c6s_inspect_request":          remoteRead,
		"c6s_create_request": {
			"readOnlyHint": false, "destructiveHint": false,
			"idempotentHint": false, "openWorldHint": true,
		},
		"c6s_execute_approved_request": {
			"readOnlyHint": false, "destructiveHint": true,
			"idempotentHint": false, "openWorldHint": true,
		},
	}
}

// These independent JSON fixtures freeze the accepted schemas, including nested
// objects and required fields. Merely checking type == object would miss an
// unconstrained {} schema or a union that admits additional object properties.
func acceptedToolSchemas() map[string]string {
	empty := `{"type":"object","properties":{},"additionalProperties":false}`
	requestID := `{"type":"object","properties":{"requestId":{"type":"string","pattern":"^req_[0-9A-HJKMNP-TV-Z]{26}$"}},"required":["requestId"],"additionalProperties":false}`
	return map[string]string{
		"c6s_get_capabilities":         empty,
		"c6s_verify_protocol_fixture":  empty,
		"c6s_inspect_protocol_fixture": empty,
		"c6s_vault_status":             empty,
		"c6s_list_items":               empty,
		"c6s_inspect_item":             `{"type":"object","properties":{"itemId":{"type":"string"}},"required":["itemId"],"additionalProperties":false}`,
		"c6s_list_requests":            `{"type":"object","properties":{"state":{"type":"string","enum":["pending","approved","rejected","expired"]}},"additionalProperties":false}`,
		"c6s_inspect_request":          requestID,
		"c6s_create_request":           acceptedCreateRequestSchema,
		"c6s_execute_approved_request": requestID,
	}
}

const acceptedCreateRequestSchema = `{
 "type":"object","additionalProperties":false,
 "required":["summary","secretBindings","process"],
 "properties":{
  "approvalTTL":{"type":"string","maxLength":32,"description":"Approval window, whole seconds 1s–24h; omitted uses configured default (built-in 15m)"},
  "executionTTL":{"type":"string","maxLength":32,"description":"Signed execution window, whole seconds 1s–24h; omitted uses configured default (built-in 15m)"},
  "summary":{"type":"string","minLength":1,"maxLength":200},
  "secretBindings":{"type":"array","maxItems":16,"items":{
   "type":"object","additionalProperties":false,
   "required":["itemId","fieldId","revision","environment"],
   "properties":{
    "vault":{"type":"object","description":"The organization's vault that holds the item; omitted for the Personal vault","additionalProperties":false,
     "required":["organizationId","vaultId"],"properties":{
      "organizationId":{"type":"string","pattern":"^org_[0-9A-HJKMNP-TV-Z]{26}$"},
      "vaultId":{"type":"string","pattern":"^vlt_[0-9A-HJKMNP-TV-Z]{26}$"}}},
    "itemId":{"type":"string","pattern":"^itm_[0-9A-HJKMNP-TV-Z]{26}$"},
    "fieldId":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,128}$"},
    "revision":{"type":"integer","minimum":1},
    "environment":{"type":"string","pattern":"^[A-Z_][A-Z0-9_]{0,127}$"}
   }
  }},
  "attachmentBindings":{"type":"array","maxItems":8,"items":{
   "type":"object","additionalProperties":false,
   "required":["itemId","attachmentId","revision","environment"],
   "properties":{
    "itemId":{"type":"string","pattern":"^itm_[0-9A-HJKMNP-TV-Z]{26}$"},
    "attachmentId":{"type":"string","pattern":"^att_[0-9A-HJKMNP-TV-Z]{26}$"},
    "revision":{"type":"integer","minimum":1},
    "environment":{"type":"string","pattern":"^[A-Z_][A-Z0-9_]{0,127}$"}
   }
  }},
  "process":{"type":"object","additionalProperties":false,"required":["executable"],
   "properties":{
    "executable":{"type":"string","minLength":1,"maxLength":4096},
    "arguments":{"type":"array","maxItems":64,"items":{"type":"string","maxLength":4096}},
    "workingDirectory":{"type":"string","maxLength":4096}
   }
  }
 }
}`

func admissionJSON(value any) (any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var normalized any
	err = json.Unmarshal(encoded, &normalized)
	return normalized, err
}

func checkToolAdmission(definitions []map[string]any) error {
	annotations, schemas := acceptedToolAnnotations(), acceptedToolSchemas()
	seen := make(map[string]bool)
	for _, definition := range definitions {
		name, ok := definition["name"].(string)
		if !ok || name == "" || seen[name] {
			return fmt.Errorf("missing or duplicate tool name: %v", definition["name"])
		}
		seen[name] = true
		expected, accepted := annotations[name]
		if !accepted {
			return fmt.Errorf("unaccepted tool %s; review the MCP admission rules before expanding the surface", name)
		}
		gotAnnotations, err := admissionJSON(definition["annotations"])
		if err != nil {
			return err
		}
		wantAnnotations, err := admissionJSON(expected)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(gotAnnotations, wantAnnotations) {
			return fmt.Errorf("tool %s safety annotations changed", name)
		}
		gotSchema, err := admissionJSON(definition["inputSchema"])
		if err != nil {
			return err
		}
		var wantSchema any
		if err := json.Unmarshal([]byte(schemas[name]), &wantSchema); err != nil {
			return fmt.Errorf("accepted schema fixture for %s: %w", name, err)
		}
		if !reflect.DeepEqual(gotSchema, wantSchema) {
			return fmt.Errorf("tool %s input schema changed; review admission contract", name)
		}
	}
	for name := range annotations {
		if !seen[name] {
			return fmt.Errorf("accepted tool %s is missing", name)
		}
	}
	return nil
}

func TestToolAdmissionDiscoveryMatchesAcceptedSurface(t *testing.T) {
	if err := checkToolAdmission(toolDefinitions()); err != nil {
		t.Fatal(err)
	}
}

func TestToolAdmissionRejectsDiscoveryMutations(t *testing.T) {
	mutations := map[string]func([]map[string]any) []map[string]any{
		"extra tool": func(d []map[string]any) []map[string]any {
			return append(d, map[string]any{"name": "c6s_unaccepted_mutation"})
		},
		"duplicate tool": func(d []map[string]any) []map[string]any { return append(d, d[0]) },
		"missing tool":   func(d []map[string]any) []map[string]any { return d[1:] },
		"unsafe annotation": func(d []map[string]any) []map[string]any {
			d[0]["annotations"].(map[string]any)["readOnlyHint"] = false
			return d
		},
		"missing annotations": func(d []map[string]any) []map[string]any {
			delete(d[0], "annotations")
			return d
		},
		"unconstrained root": func(d []map[string]any) []map[string]any {
			d[0]["inputSchema"] = map[string]any{}
			return d
		},
		"union admits object": func(d []map[string]any) []map[string]any {
			d[0]["inputSchema"] = map[string]any{"type": []any{"object", "null"}}
			return d
		},
		"open root": func(d []map[string]any) []map[string]any {
			d[0]["inputSchema"].(map[string]any)["additionalProperties"] = true
			return d
		},
		"unconstrained nested object": func(d []map[string]any) []map[string]any {
			for _, definition := range d {
				if definition["name"] == "c6s_create_request" {
					properties := definition["inputSchema"].(map[string]any)["properties"].(map[string]any)
					properties["process"] = map[string]any{}
				}
			}
			return d
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			encoded, err := json.Marshal(toolDefinitions())
			if err != nil {
				t.Fatal(err)
			}
			var definitions []map[string]any
			if err := json.Unmarshal(encoded, &definitions); err != nil {
				t.Fatal(err)
			}
			// JSON-equivalent annotation maps must pass before the mutation.
			if err := checkToolAdmission(definitions); err != nil {
				t.Fatal(err)
			}
			if err := checkToolAdmission(mutate(definitions)); err == nil {
				t.Fatal("admission check accepted the negative control")
			}
		})
	}
}

// Freeze the dispatch envelope independently of individual accepted handlers.
// Canonical Go formatting makes this insensitive to source whitespace. Changes
// to the preamble, default path, signature, or postamble require explicit review,
// so an if/secondary dispatch cannot silently introduce a hidden tool there.
// This is a maintenance tripwire, not a proof about behavior inside accepted
// handler bodies, helper functions, or other RPC entry points.
const acceptedDispatchEnvelope = `package mcp
func handleToolCall(ctx context.Context, id, params json.RawMessage, version string, channel releasechannel.Channel, runner cliRunner) response {
 var call toolCall
 if err := decodeStrict(params, &call); err != nil || call.Name == "" {
  return errorResponse(id, -32602, "Invalid tools/call params")
 }
 var result any
 switch call.Name {
 default:
  return errorResponse(id, -32602, "Unknown tool")
 }
 encoded, err := json.Marshal(result)
 if err != nil {
  return toolError(id, "Result encoding failed")
 }
 return successResponse(id, map[string]any{
  "content": []map[string]string{{"type":"text", "text":string(encoded)}},
  "structuredContent":result,
  "isError":false,
 })
}`

func dispatchEnvelope(source []byte, checkNames bool) ([]byte, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "server.go", source, 0)
	if err != nil {
		return nil, err
	}
	var function *ast.FuncDecl
	for _, declaration := range file.Decls {
		candidate, ok := declaration.(*ast.FuncDecl)
		if ok && candidate.Name.Name == "handleToolCall" {
			if function != nil {
				return nil, fmt.Errorf("duplicate handleToolCall declaration")
			}
			function = candidate
		}
	}
	if function == nil || function.Body == nil || len(function.Body.List) != 7 {
		return nil, fmt.Errorf("tool dispatcher envelope changed")
	}
	dispatcher, ok := function.Body.List[3].(*ast.SwitchStmt)
	if !ok {
		return nil, fmt.Errorf("explicit tool dispatcher moved or changed")
	}
	want := acceptedToolAnnotations()
	seen := make(map[string]bool)
	var fallback ast.Stmt
	for _, statement := range dispatcher.Body.List {
		clause, ok := statement.(*ast.CaseClause)
		if !ok {
			return nil, fmt.Errorf("unexpected dispatcher statement")
		}
		if clause.List == nil {
			if fallback != nil {
				return nil, fmt.Errorf("duplicate default dispatch")
			}
			fallback = clause
		}
		for _, expression := range clause.List {
			literal, ok := expression.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return nil, fmt.Errorf("tool dispatch must enumerate literal names")
			}
			name, err := strconv.Unquote(literal.Value)
			if err != nil {
				return nil, err
			}
			if _, accepted := want[name]; !accepted || seen[name] {
				return nil, fmt.Errorf("unaccepted or duplicate dispatch: %s", name)
			}
			seen[name] = true
		}
	}
	if fallback == nil {
		return nil, fmt.Errorf("missing unknown-tool fallback")
	}
	if checkNames {
		for name := range want {
			if !seen[name] {
				return nil, fmt.Errorf("missing accepted dispatch: %s", name)
			}
		}
	}
	dispatcher.Body.List = []ast.Stmt{fallback}
	// Formatting observes original line positions. Discard positions before
	// printing so the comparison checks structure, not source line layout.
	ast.Inspect(function, func(node ast.Node) bool {
		if node == nil {
			return false
		}
		value := reflect.ValueOf(node).Elem()
		positionType := reflect.TypeOf(token.NoPos)
		for index := 0; index < value.NumField(); index++ {
			field := value.Field(index)
			if field.CanSet() && field.Type() == positionType {
				field.SetInt(0)
			}
		}
		return true
	})
	var normalized bytes.Buffer
	if err := format.Node(&normalized, token.NewFileSet(), function); err != nil {
		return nil, err
	}
	return normalized.Bytes(), nil
}

func checkDispatchAdmission(source []byte) error {
	got, err := dispatchEnvelope(source, true)
	if err != nil {
		return err
	}
	want, err := dispatchEnvelope([]byte(acceptedDispatchEnvelope), false)
	if err != nil {
		return fmt.Errorf("invalid expected dispatcher fixture: %w", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("dispatcher envelope changed; review this admission guard explicitly")
	}
	return nil
}

func TestToolAdmissionDispatcherMatchesAcceptedSurface(t *testing.T) {
	source, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDispatchAdmission(source); err != nil {
		t.Fatal(err)
	}
}

func TestToolAdmissionRejectsDispatcherMutations(t *testing.T) {
	source, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	mutations := []struct{ name, before, after string }{
		{"hidden case", `case "c6s_get_capabilities":`, `case "c6s_unaccepted_mutation": return toolError(id, "hidden")
case "c6s_get_capabilities":`},
		{"preamble bypass", "var result any\n\tswitch call.Name {", "if call.Name == \"c6s_unaccepted_mutation\" { return toolError(id, \"hidden\") }\nvar result any\n\tswitch call.Name {"},
		{"default nested dispatch", `return errorResponse(id, -32602, "Unknown tool")`, `if call.Name == "c6s_unaccepted_mutation" { return toolError(id, "hidden") }; return errorResponse(id, -32602, "Unknown tool")`},
		{"default handler replacement", `return errorResponse(id, -32602, "Unknown tool")`, `return runRequestTool(ctx, id, runner, nil, "hidden")`},
		{"preamble condition change", `call.Name == ""`, `call.Name == "c6s_unaccepted_mutation"`},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			if strings.Count(string(source), mutation.before) != 1 {
				t.Fatal("negative control target changed; update the mutation explicitly")
			}
			changed := strings.Replace(string(source), mutation.before, mutation.after, 1)
			if err := checkDispatchAdmission([]byte(changed)); err == nil {
				t.Fatal("dispatcher guard accepted the negative control")
			}
		})
	}
}

func TestToolAdmissionRejectsUnsupportedCallsBeforeCLI(t *testing.T) {
	for _, name := range []string{
		"c6s_delete_item", "c6s_update_item", "c6s_approve_request",
		"c6s_reject_request", "c6s_execute", "c6s_otp_policy", "c6s_otp_get",
		"c6s_create_request_dry_run", "C6S_CREATE_REQUEST", "c6s_create_request ",
	} {
		t.Run(name, func(t *testing.T) {
			runner := func(context.Context, []string) ([]byte, error) {
				t.Fatal("unsupported tool reached CLI runner")
				return nil, nil
			}
			params, err := json.Marshal(toolCall{Name: name, Arguments: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			response := handleToolCall(context.Background(), json.RawMessage(`1`), params, "test", releasechannel.Stable, runner)
			if response.Error == nil || response.Error.Code != -32602 || response.Error.Message != "Unknown tool" || response.Result != nil {
				t.Fatalf("unsupported tool response = %#v", response)
			}
		})
	}
}
