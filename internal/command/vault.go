package command

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/c6svault/cli/internal/localvault"
)

const maxStdinValue = 1 << 20

type vaultService interface {
	Init() (localvault.Status, error)
	Status() (localvault.Status, error)
	List() ([]localvault.ItemSummary, error)
	Inspect(string) (localvault.Item, error)
	Reveal(string, string) (localvault.Field, error)
	Create(localvault.CreateInput) (localvault.ItemSummary, error)
	Import([]localvault.CreateInput) ([]localvault.ItemSummary, error)
	Set(string, localvault.FieldInput) (localvault.ItemSummary, error)
	SetAgentPolicy(string, string, string) (localvault.ItemSummary, error)
	Edit(string, *string, *string, *bool) (localvault.ItemSummary, error)
	RemoveField(string, string) (localvault.ItemSummary, error)
	Delete(string) error
}

func runVault(args []string, stdout, stderr io.Writer, service vaultService) int {
	machineReadable, args := takeFlag(args, "--json")
	if len(args) != 1 || (args[0] != "init" && args[0] != "status") {
		fmt.Fprintln(stderr, "usage: c6s vault <init|status> [--json]")
		return 2
	}
	var (
		status localvault.Status
		err    error
	)
	if args[0] == "init" {
		status, err = service.Init()
	} else {
		status, err = service.Status()
	}
	if err != nil {
		writeVaultError(stderr, err, machineReadable)
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, status)
	}
	if !status.Initialized {
		fmt.Fprintln(stdout, "Local vault is not initialized")
		return 0
	}
	fmt.Fprintf(stdout, "Local vault ready (%d items)\n", status.ItemCount)
	fmt.Fprintf(stdout, "  Encrypted file: %s\n", status.Path)
	fmt.Fprintf(stdout, "  Root key protection: %s\n", status.Protection)
	return 0
}

func runItem(args []string, stdin io.Reader, stdout, stderr io.Writer, service vaultService) int {
	machineReadable, args := takeFlag(args, "--json")
	if len(args) == 0 {
		writeItemUsage(stderr)
		return 2
	}

	switch args[0] {
	case "group":
		fmt.Fprintln(stderr, "local legacy vault has no item group role; use the connected Personal vault --remote or native Group editor")
		return 2
	case "list":
		if containsArgument(args[1:], "--group-state") || containsArgument(args[1:], "--ungrouped") {
			fmt.Fprintln(stderr, "local legacy vault has no item group role; grouping metadata is available only --remote")
			return 2
		}
		if len(args) != 1 {
			writeItemUsage(stderr)
			return 2
		}
		items, err := service.List()
		if err != nil {
			writeVaultError(stderr, err, machineReadable)
			return 1
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, items)
		}
		if len(items) == 0 {
			fmt.Fprintln(stdout, "No items in the local vault")
			return 0
		}
		for _, item := range items {
			fmt.Fprintf(stdout, "%s  %s · %s · %d fields · r%d\n", item.ID, item.Kind, item.Title, item.FieldCount, item.Revision)
		}
		return 0
	case "create":
		return runItemCreate(args[1:], machineReadable, stdout, stderr, service)
	case "inspect":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: c6s item inspect <item-id> [--json]")
			return 2
		}
		item, err := service.Inspect(args[1])
		if err != nil {
			writeVaultError(stderr, err, machineReadable)
			return 1
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, item)
		}
		writeItem(stdout, item)
		return 0
	case "set":
		return runItemSet(args[1:], machineReadable, stdin, stdout, stderr, service)
	case "policy":
		return runItemPolicy(args[1:], machineReadable, stdout, stderr, service)
	case "edit":
		return runItemEdit(args[1:], machineReadable, stdout, stderr, service)
	case "remove-field":
		return runItemRemoveField(args[1:], machineReadable, stdout, stderr, service)
	case "reveal":
		return runItemReveal(args[1:], machineReadable, stdout, stderr, service)
	case "delete":
		if len(args) != 3 || args[2] != "--yes" {
			fmt.Fprintln(stderr, "usage: c6s item delete <item-id> --yes [--json]")
			return 2
		}
		if err := service.Delete(args[1]); err != nil {
			writeVaultError(stderr, err, machineReadable)
			return 1
		}
		result := map[string]any{"deleted": true, "id": args[1]}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, result)
		}
		fmt.Fprintf(stdout, "Deleted %s\n", args[1])
		return 0
	default:
		writeItemUsage(stderr)
		return 2
	}
}

func runItemPolicy(args []string, machineReadable bool, stdout, stderr io.Writer, service vaultService) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: c6s item policy <item-id> --field <label-or-id> --agent-policy <policy> [--json]")
		return 2
	}
	id := args[0]
	field, rest, okField := takeOption(args[1:], "--field")
	policy, rest, okPolicy := takeOption(rest, "--agent-policy")
	if !okField || !okPolicy || len(rest) != 0 {
		fmt.Fprintln(stderr, "usage: c6s item policy <item-id> --field <label-or-id> --agent-policy <policy> [--json]")
		return 2
	}
	item, err := service.SetAgentPolicy(id, field, policy)
	if err != nil {
		writeVaultError(stderr, err, machineReadable)
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, item)
	}
	fmt.Fprintf(stdout, "Updated field policy in %s at revision %d; the field value was preserved and not printed\n", item.ID, item.Revision)
	return 0
}

func parseCreateInput(args []string) (localvault.CreateInput, bool) {
	kind, args, okKind := takeOption(args, "--kind")
	title, args, okTitle := takeOption(args, "--title")
	favorite, args := takeFlag(args, "--favorite")
	return localvault.CreateInput{Title: title, Kind: kind, Favorite: favorite}, okKind && okTitle && len(args) == 0
}

func runItemCreate(args []string, machineReadable bool, stdout, stderr io.Writer, service vaultService) int {
	input, ok := parseCreateInput(args)
	if !ok {
		fmt.Fprintln(stderr, "usage: c6s item create --kind <kind> --title <title> [--favorite] [--json]")
		return 2
	}
	item, err := service.Create(input)
	if err != nil {
		writeVaultError(stderr, err, machineReadable)
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, item)
	}
	fmt.Fprintf(stdout, "Created %s (%s)\n", item.Title, item.ID)
	return 0
}

func runItemSet(args []string, machineReadable bool, stdin io.Reader, stdout, stderr io.Writer, service vaultService) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: c6s item set <item-id> --field <label> --value-stdin [--strip-final-newline] [--text] [--json]")
		return 2
	}
	id := args[0]
	if hostedItemID(id) {
		fmt.Fprintln(stderr, "hosted item ID requires --remote")
		return 2
	}
	options, ok := parseItemSetOptions(args[1:])
	if !ok || options.createField {
		fmt.Fprintln(stderr, "usage: c6s item set <item-id> --field <label> --value-stdin [--strip-final-newline] [--kind <kind>|--text] [--agent-policy <policy>] [--json]")
		return 2
	}
	label, kind, policy := options.field, options.kind, options.policy
	hasKind, hasPolicy, plainText := options.hasKind, options.hasPolicy, options.plainText
	value, err := readItemSetValue(stdin, options.stripFinalNewline)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !hasKind {
		kind = "concealed"
	}
	if plainText && hasKind {
		fmt.Fprintln(stderr, "choose either --text or --kind, not both")
		return 2
	}
	if plainText {
		kind = "text"
	}
	if !hasPolicy {
		policy = "reference_only"
		if kind == "totp_seed" {
			policy = "never_agent"
		}
	}
	sensitive := kind == "concealed" || kind == "private_key" || kind == "totp_seed"
	item, err := service.Set(id, localvault.FieldInput{Label: label, Value: string(value), Kind: kind, Sensitive: sensitive, AgentPolicy: policy})
	if err != nil {
		writeVaultError(stderr, err, machineReadable)
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, item)
	}
	fmt.Fprintf(stdout, "Updated %s at revision %d; the field value was not printed\n", item.ID, item.Revision)
	return 0
}

func stripOneFinalNewline(value []byte) []byte {
	if bytes.HasSuffix(value, []byte("\r\n")) {
		return value[:len(value)-2]
	}
	if bytes.HasSuffix(value, []byte("\n")) {
		return value[:len(value)-1]
	}
	return value
}

func runItemEdit(args []string, machineReadable bool, stdout, stderr io.Writer, service vaultService) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: c6s item edit <item-id> [--title <title>] [--kind <kind>] [--favorite <true|false>] [--json]")
		return 2
	}
	id := args[0]
	title, rest, hasTitle := takeOption(args[1:], "--title")
	kind, rest, hasKind := takeOption(rest, "--kind")
	favoriteValue, rest, hasFavorite := takeOption(rest, "--favorite")
	if len(rest) != 0 || (!hasTitle && !hasKind && !hasFavorite) {
		fmt.Fprintln(stderr, "usage: c6s item edit <item-id> [--title <title>] [--kind <kind>] [--favorite <true|false>] [--json]")
		return 2
	}
	var titlePointer *string
	if hasTitle {
		titlePointer = &title
	}
	var kindPointer *string
	if hasKind {
		kindPointer = &kind
	}
	var favoritePointer *bool
	if hasFavorite {
		favorite, err := strconv.ParseBool(favoriteValue)
		if err != nil {
			fmt.Fprintln(stderr, "favorite must be true or false")
			return 2
		}
		favoritePointer = &favorite
	}
	item, err := service.Edit(id, titlePointer, kindPointer, favoritePointer)
	if err != nil {
		writeVaultError(stderr, err, machineReadable)
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, item)
	}
	fmt.Fprintf(stdout, "Updated %s at revision %d\n", item.ID, item.Revision)
	return 0
}

func runItemRemoveField(args []string, machineReadable bool, stdout, stderr io.Writer, service vaultService) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: c6s item remove-field <item-id> --field <label-or-id> --yes [--json]")
		return 2
	}
	id := args[0]
	field, rest, okField := takeOption(args[1:], "--field")
	yes, rest := takeFlag(rest, "--yes")
	if !okField || !yes || len(rest) != 0 {
		fmt.Fprintln(stderr, "usage: c6s item remove-field <item-id> --field <label-or-id> --yes [--json]")
		return 2
	}
	item, err := service.RemoveField(id, field)
	if err != nil {
		writeVaultError(stderr, err, machineReadable)
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, item)
	}
	fmt.Fprintf(stdout, "Removed field from %s at revision %d\n", item.ID, item.Revision)
	return 0
}

func runItemReveal(args []string, machineReadable bool, stdout, stderr io.Writer, service vaultService) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: c6s item reveal <item-id> --field <label-or-id> --show [--json]")
		return 2
	}
	id := args[0]
	field, rest, okField := takeOption(args[1:], "--field")
	show, rest := takeFlag(rest, "--show")
	if !okField || !show || len(rest) != 0 {
		fmt.Fprintln(stderr, "usage: c6s item reveal <item-id> --field <label-or-id> --show [--json]")
		fmt.Fprintln(stderr, "warning: --show writes the raw value to stdout")
		return 2
	}
	revealed, err := service.Reveal(id, field)
	if err != nil {
		writeVaultError(stderr, err, machineReadable)
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, revealed)
	}
	fmt.Fprint(stdout, revealed.Value)
	return 0
}

func writeItem(stdout io.Writer, item localvault.Item) {
	fmt.Fprintf(stdout, "Title: %s\nKind: %s\nID: %s\nRevision: %d\nFields:\n", item.Title, item.Kind, item.ID, item.Revision)
	for _, field := range item.Fields {
		visibility := "visible"
		if field.Sensitive {
			visibility = "concealed"
		}
		fmt.Fprintf(stdout, "  %s  %s · %s · %s\n", field.ID, field.Label, field.Kind, visibility)
	}
	if len(item.Fields) == 0 {
		fmt.Fprintln(stdout, "  (none)")
	}
}

func writeVaultError(stderr io.Writer, err error, jsonOutput ...bool) {
	if writeCredentialStoreError(stderr, err, len(jsonOutput) > 0 && jsonOutput[0]) {
		return
	}
	switch {
	case errors.Is(err, localvault.ErrNotInitialized):
		fmt.Fprintln(stderr, "local vault is not initialized; run `c6s vault init`")
	case errors.Is(err, localvault.ErrAlreadyExists):
		fmt.Fprintln(stderr, "local vault is already initialized")
	case errors.Is(err, localvault.ErrItemNotFound):
		fmt.Fprintln(stderr, "vault item or field was not found")
	default:
		fmt.Fprintln(stderr, "local vault operation failed; no secret value was printed")
	}
}

func takeFlag(args []string, target string) (bool, []string) {
	result := make([]string, 0, len(args))
	found := false
	for _, argument := range args {
		if argument == target && !found {
			found = true
			continue
		}
		result = append(result, argument)
	}
	return found, result
}

func takeOption(args []string, target string) (string, []string, bool) {
	for index := 0; index < len(args); index++ {
		if args[index] != target {
			continue
		}
		if index+1 >= len(args) || strings.HasPrefix(args[index+1], "--") {
			return "", args, false
		}
		remaining := append([]string{}, args[:index]...)
		remaining = append(remaining, args[index+2:]...)
		return args[index+1], remaining, true
	}
	return "", args, false
}

func writeItemUsage(stderr io.Writer) {
	fmt.Fprintln(stderr, "usage: c6s item <list|create|inspect|set|policy|edit|group|remove-field|reveal|delete> ...")
}
