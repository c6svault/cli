package command

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

const itemChangeUsage = "usage: c6s item change --remote [--vault <vault>] --input-stdin [--no-wait] [--json]"

// The signed decision needs to stay valid only while the phone sends it.
const itemChangeDecisionTTL = 60

// Leaves room for the envelope around the JSON in the server's 64 KiB limit.
const maximumItemChangeJSON = 64<<10 - 256

// itemChangeInput is what an agent writes on standard input. The CLI adds item and
// field IDs and current revisions.
type itemChangeInput struct {
	Summary string           `json:"summary,omitempty"`
	Changes []itemChangeSpec `json:"changes"`
}

// itemIDs names the items that exist already.
func (i itemChangeInput) itemIDs() []string {
	var ids []string
	for _, change := range i.Changes {
		if change.ItemID != "" {
			ids = append(ids, change.ItemID)
		}
	}
	return ids
}

// itemChangeSpec creates an item when ItemID is empty.
type itemChangeSpec struct {
	ItemID   string            `json:"itemId,omitempty"`
	Revision uint64            `json:"revision,omitempty"`
	Title    *string           `json:"title,omitempty"`
	Kind     *string           `json:"kind,omitempty"`
	Group    *string           `json:"group,omitempty"`
	Fields   []fieldChangeSpec `json:"fields,omitempty"`
}

// fieldChangeSpec edits the field that Field names by label or ID, or adds one.
type fieldChangeSpec struct {
	Field       string  `json:"field,omitempty"`
	Label       *string `json:"label,omitempty"`
	Kind        *string `json:"kind,omitempty"`
	AgentPolicy *string `json:"agentPolicy,omitempty"`
	Value       *string `json:"value,omitempty"`
	create      bool
}

type itemChangeResult struct {
	RequestID string              `json:"requestId,omitempty"`
	Vault     string              `json:"vault,omitempty"`
	State     string              `json:"state"`
	Items     []changedItemResult `json:"items"`
}

type changedItemResult struct {
	ID       string               `json:"id"`
	Revision uint64               `json:"revision"`
	Created  bool                 `json:"created"`
	Changed  bool                 `json:"changed"`
	Fields   []changedFieldResult `json:"fields,omitempty"`
}

type changedFieldResult struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// itemChangeVault is the Personal vault, or an organizationItemVault.
type itemChangeVault interface {
	ItemMetadata(context.Context, account.Profile, string, []string) ([]typedvault.ItemMetadata, error)
	Status(string) (remote.VaultConnection, error)
	PutDirect(context.Context, account.Profile, string, []typedvault.Item) (int, error)
	Converted(string) (bool, error)
	ApplyChanges(context.Context, account.Profile, string, []actionintent.ItemChange) (int, error)
}

type itemChangeRuntime struct {
	profiles    *account.FileStore
	tokens      deviceidentity.Store
	vault       itemChangeVault
	actions     remoteActionService
	defaults    requestsettings.Defaults
	wait        approvalWaitRuntime
	random      io.Reader
	settingsErr error
}

func newItemChangeRuntime(profiles *account.FileStore, tokens deviceidentity.Store, vault itemChangeVault, actions remoteActionService, defaults requestsettings.Defaults) itemChangeRuntime {
	return itemChangeRuntime{profiles: profiles, tokens: tokens, vault: vault, actions: actions, defaults: defaults, wait: defaultApprovalWaitRuntime(), random: rand.Reader}
}

// runItemChange handles `item change`, and the other writing commands on a CLI that
// holds no vault root. It writes without approval where directItems allows that. It reports false when the caller should write directly.
func (r itemChangeRuntime) runItemChange(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	command := args[0]
	switch command {
	case "change":
	case "create", "set", "edit", "policy", "group":
		profile, err := r.profiles.Resolve("")
		if err != nil {
			return 0, false
		}
		if connection, err := r.vault.Status(profile.ID); err != nil || !connection.Rootless {
			return 0, false
		}
	default:
		return 0, false
	}
	machine, rest := takeFlag(args[1:], "--json")
	_, rest = takeFlag(rest, "--remote")
	noWait, rest := takeFlag(rest, "--no-wait")
	input, usage, err := parseItemChange(command, rest, stdin)
	if err != nil {
		if usage != "" {
			fmt.Fprintln(stderr, usage)
		} else {
			fmt.Fprintln(stderr, err)
		}
		return 2, true
	}
	return r.request(input, !noWait, machine, stdout, stderr), true
}

var errItemChangeUsage = errors.New("invalid arguments")

func parseItemChange(command string, args []string, stdin io.Reader) (itemChangeInput, string, error) {
	one := func(spec itemChangeSpec) (itemChangeInput, string, error) {
		return itemChangeInput{Changes: []itemChangeSpec{spec}}, "", nil
	}
	switch command {
	case "create":
		_, args = takeFlag(args, "--yes")
		input, ok := parseCreateInput(args)
		if !ok {
			return itemChangeInput{}, "usage: c6s item create --remote [--vault <vault>] --kind <kind> --title <title> [--no-wait] [--json]", errItemChangeUsage
		}
		if input.Favorite {
			return itemChangeInput{}, "", errors.New("mark a favorite in the c6s app on a trusted device")
		}
		return one(itemChangeSpec{Title: &input.Title, Kind: &input.Kind})
	case "set":
		if len(args) == 0 || !hostedItemID(args[0]) {
			return itemChangeInput{}, remoteItemSetUsage, errItemChangeUsage
		}
		o, ok := parseItemSetOptions(args[1:])
		if !ok || o.plainText || (o.createField && !o.hasKind) {
			return itemChangeInput{}, remoteItemSetUsage, errItemChangeUsage
		}
		raw, err := readItemSetValue(stdin, o.stripFinalNewline)
		if err != nil {
			return itemChangeInput{}, "", err
		}
		value := string(raw)
		field := fieldChangeSpec{Field: o.field, Value: &value, create: o.createField}
		if o.hasKind {
			field.Kind = &o.kind
		}
		if o.hasPolicy {
			field.AgentPolicy = &o.policy
		}
		return one(itemChangeSpec{ItemID: args[0], Fields: []fieldChangeSpec{field}})
	case "edit":
		title, kind, ok := parseRemoteItemEdit(args)
		if !ok {
			return itemChangeInput{}, "usage: c6s item edit <item> --remote [--title <title>] [--kind <kind>] [--no-wait] [--json]", errItemChangeUsage
		}
		return one(itemChangeSpec{ItemID: args[0], Title: title, Kind: kind})
	case "policy":
		const usage = "usage: c6s item policy <item> --remote --field <label-or-id> --agent-policy <reference_only|approved_injection|never_agent> [--no-wait] [--json]"
		if len(args) == 0 {
			return itemChangeInput{}, usage, errItemChangeUsage
		}
		field, rest, okField := takeOption(args[1:], "--field")
		policy, rest, okPolicy := takeOption(rest, "--agent-policy")
		if !okField || !okPolicy || len(rest) != 0 || !validRemoteAgentPolicy(policy) {
			return itemChangeInput{}, usage, errItemChangeUsage
		}
		return one(itemChangeSpec{ItemID: args[0], Fields: []fieldChangeSpec{{Field: field, AgentPolicy: &policy}}})
	case "group":
		if len(args) == 0 {
			return itemChangeInput{}, remoteGroupUsage, errItemChangeUsage
		}
		revisionText, rest, hasRevision := takeOption(args[1:], "--expected-revision")
		nameStdin, rest := takeFlag(rest, "--name-stdin")
		revision, err := strconv.ParseUint(revisionText, 10, 63)
		if !hasRevision || !nameStdin || len(rest) != 0 || err != nil || revision == 0 {
			return itemChangeInput{}, remoteGroupUsage, errItemChangeUsage
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, 513))
		if err != nil || len(raw) > 512 {
			return itemChangeInput{}, "", errors.New("invalid group name")
		}
		name := string(stripOneFinalNewline(raw))
		return one(itemChangeSpec{ItemID: args[0], Revision: revision, Group: &name})
	}
	inputStdin, rest := takeFlag(args, "--input-stdin")
	if !inputStdin || len(rest) != 0 {
		return itemChangeInput{}, itemChangeUsage, errItemChangeUsage
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, 256<<10+1))
	if err != nil || len(raw) > 256<<10 {
		return itemChangeInput{}, "", errors.New("item changes could not be read or are too large")
	}
	var input itemChangeInput
	// A decoder error can quote the input, which holds values.
	if json.Unmarshal(raw, &input, json.RejectUnknownMembers(true)) != nil {
		return itemChangeInput{}, "", errors.New("item changes must be one JSON object; see `c6s help item change`")
	}
	return input, "", nil
}

func (r itemChangeRuntime) request(input itemChangeInput, wait, machine bool, stdout, stderr io.Writer) int {
	if r.settingsErr != nil {
		fmt.Fprintln(stderr, r.settingsErr)
		return 1
	}
	// Each changed item is read on its own, so the limit comes first.
	if len(input.Changes) < 1 || len(input.Changes) > 8 {
		fmt.Fprintln(stderr, "one request holds 1 to 8 item changes")
		return 1
	}
	profile, credential, err := loadAuthenticatedProfile(r.profiles, r.tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machine)
		return 1
	}
	token := string(credential)
	r.actions = renewingActions{r.actions, newSessionRenewal(r.profiles, r.tokens, profile, token)}
	root, stop := processcontrol.NotifyContext(context.Background())
	defer stop()
	ctx, cancel := context.WithTimeout(root, 30*time.Second)
	defer cancel()
	connection, err := r.vault.Status(profile.ID)
	if writeCredentialStoreError(stderr, err, machine) {
		return 1
	}
	if err != nil || !connection.Connected {
		fmt.Fprintln(stderr, "remote vault is not connected; run `c6s vault connect`")
		return 1
	}
	items, err := r.vault.ItemMetadata(ctx, profile, token, input.itemIDs())
	if err != nil {
		writeRemoteItemReadError(stderr, machine, err)
		return 1
	}
	intent, result, err := resolveItemChanges(input, items, r.wait.now(), r.random)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if organization, ok := r.vault.(organizationItemVault); ok {
		result.Vault = organization.vault.String()
	}
	if len(intent.Changes) == 0 {
		result.State = "unchanged"
		return writeItemChangeResult(result, machine, stdout, stderr)
	}
	// Reading the items can move this CLI to the keys of a converted vault.
	converted, err := r.vault.Converted(profile.ID)
	if err == nil {
		connection, err = r.vault.Status(profile.ID)
	}
	if err != nil {
		if !writeCredentialStoreError(stderr, err, machine) {
			fmt.Fprintln(stderr, "remote vault is not connected; run `c6s vault connect`")
		}
		return 1
	}
	if connection.Rootless {
		direct, ok := directItems(intent.Changes, items)
		write := func() (int, error) { return r.vault.PutDirect(ctx, profile, token, direct) }
		if converted {
			// Every value is sealed on its own there, so no change needs the owner.
			direct, ok = nil, true
			for _, change := range intent.Changes {
				direct = append(direct, typedvault.Item{ID: change.ItemID, Revision: change.ResultRevision()})
			}
			write = func() (int, error) { return r.vault.ApplyChanges(ctx, profile, token, intent.Changes) }
		}
		if ok {
			written, err := write()
			if err == nil {
				result.State = "saved"
				return writeItemChangeResult(result, machine, stdout, stderr)
			}
			if !errors.Is(err, remote.ErrNoWriteKey) {
				if !writeCredentialStoreError(stderr, err, machine) {
					writeDirectChangeFailure(stderr, err, direct, written)
				}
				return 1
			}
		}
	}
	intent.ApprovalTTLSeconds = int64(r.defaults.ApprovalTTL / time.Second)
	request, err := r.actions.Create(ctx, profile, token, connection, intent)
	if err != nil {
		if !writeCredentialStoreError(stderr, err, machine) {
			fmt.Fprintf(stderr, "item change request failed: %s\n", remoteDeviceError(err))
		}
		return 1
	}
	result.RequestID, result.State = request.ID, "pending"
	if !wait {
		return writeItemChangeResult(result, machine, stdout, stderr)
	}
	if !machine {
		fmt.Fprintf(stderr, "Waiting for approval on your iPhone: %s\n", request.ID)
	}
	waiting, cancelWait := context.WithTimeout(root, r.defaults.ApprovalTTL)
	defer cancelWait()
	if _, _, diagnostic := awaitActionDecision(waiting, request.ID, profile, token, r.actions, r.wait); diagnostic != nil {
		writeApprovalWaitDiagnostic(stderr, machine, diagnostic)
		return 1
	}
	result.State = "approved"
	return writeItemChangeResult(result, machine, stdout, stderr)
}

// writeDirectChangeFailure names what is already saved, so that the caller does not create it twice.
func writeDirectChangeFailure(stderr io.Writer, err error, items []typedvault.Item, written int) {
	for _, item := range items[:written] {
		fmt.Fprintf(stderr, "saved remote item %s at revision %d\n", item.ID, item.Revision)
	}
	var unsealed *remote.UnsealedChangeError
	if errors.As(err, &unsealed) {
		fmt.Fprintf(stderr, "remote item %s was not changed: %s. Nothing was saved\n", unsealed.ItemID, unsealed)
		return
	}
	item := items[written]
	if known, ok := errors.AsType[remote.OrganizationVaultError](err); ok {
		fmt.Fprintf(stderr, "remote item %s was not saved: %s. Later changes were not saved either\n", item.ID, known)
		return
	}
	var rejected *remote.Rejection
	if errors.As(err, &rejected) && rejected.StatusCode == http.StatusConflict {
		fmt.Fprintf(stderr, "remote item %s changed meanwhile; inspect it again. It and later changes were not saved\n", item.ID)
		return
	}
	fmt.Fprintf(stderr, "remote item %s may not be saved: %s. Check whether it is at revision %d before you try again; later changes were not saved\n",
		item.ID, remoteDeviceError(err), item.Revision)
}

func writeItemChangeResult(result itemChangeResult, machine bool, stdout, stderr io.Writer) int {
	if machine {
		return encodeDeviceResult(stdout, stderr, result)
	}
	for _, item := range result.Items {
		status := map[bool]string{true: "Created", false: "Updated"}[item.Created]
		if !item.Changed {
			status = "Unchanged"
		} else if result.State == "pending" {
			status = "Requested"
		}
		path := item.ID
		if result.Vault != "" {
			path = result.Vault + "/" + path
		}
		fmt.Fprintf(stdout, "%s remote item %s at revision %d\n", status, path, item.Revision)
		for _, field := range item.Fields {
			fmt.Fprintf(stdout, "  %s  %s\n", field.ID, field.Label)
		}
	}
	if result.State == "pending" {
		fmt.Fprintf(stdout, "Approve it on your iPhone, then run `c6s request wait %s`. Nothing changes before that.\n", result.RequestID)
	}
	return 0
}

// resolveItemChanges uses metadata only. It names exact fields and revisions, drops
// what is already so, and never sees an existing value.
func resolveItemChanges(input itemChangeInput, items []typedvault.ItemMetadata, now time.Time, random io.Reader) (actionintent.Intent, itemChangeResult, error) {
	fail := func(format string, values ...any) (actionintent.Intent, itemChangeResult, error) {
		return actionintent.Intent{}, itemChangeResult{}, fmt.Errorf(format, values...)
	}
	intent := actionintent.Intent{SchemaVersion: 6, ExecutionTTLSeconds: itemChangeDecisionTTL, ApprovalTTLSeconds: 1}
	result := itemChangeResult{Items: []changedItemResult{}}
	title := ""
	for index, spec := range input.Changes {
		var current typedvault.ItemMetadata
		change := actionintent.ItemChange{Op: "create", ItemID: spec.ItemID, Title: spec.Title, Kind: spec.Kind}
		if spec.ItemID == "" {
			if spec.Title == nil || spec.Kind == nil || spec.Revision != 0 {
				return fail("change %d: a new item needs a title and a kind, and no revision", index+1)
			}
			id, err := remote.NewItemID(now, random)
			if err != nil {
				return fail("choose an item ID")
			}
			change.ItemID, title = id, *spec.Title
		} else {
			found := false
			for _, item := range items {
				if item.ID == spec.ItemID {
					current, found = item, true
				}
			}
			if !found {
				return fail("remote item not found: %s", spec.ItemID)
			}
			if spec.Revision != 0 && spec.Revision != current.Revision {
				return fail("item %s is at revision %d; inspect it again", spec.ItemID, current.Revision)
			}
			revision := current.Revision
			change.Op, change.Revision, title = "edit", &revision, current.Title
			if spec.Title != nil && *spec.Title == current.Title {
				change.Title = nil
			}
			if spec.Kind != nil && *spec.Kind == current.Kind {
				change.Kind = nil
			}
		}
		outcome := changedItemResult{ID: change.ItemID, Revision: current.Revision, Created: spec.ItemID == ""}
		for _, field := range spec.Fields {
			entry, label, err := resolveFieldChange(field, current, random)
			if err != nil {
				return fail("change %d: %w", index+1, err)
			}
			outcome.Fields = append(outcome.Fields, changedFieldResult{entry.ID, label})
			if entry.Label != nil || entry.Kind != nil || entry.AgentPolicy != nil || entry.Value != nil {
				change.Fields = append(change.Fields, entry)
			}
		}
		if spec.Group != nil {
			name, err := typedvault.NormalizeGroupName(*spec.Group)
			if err != nil {
				return fail("change %d: invalid group name", index+1)
			}
			if spec.ItemID != "" && current.GroupState != typedvault.GroupUngrouped {
				return fail("change %d: the item already has a group; change it in the c6s app on a trusted device", index+1)
			}
			id, err := newFieldID(random)
			if err != nil {
				return fail("choose a field ID")
			}
			change.Group = &actionintent.ItemGroup{FieldID: id, Name: name}
		}
		if change.Op == "create" || change.Title != nil || change.Kind != nil || change.Group != nil || len(change.Fields) > 0 {
			outcome.Changed, outcome.Revision = true, change.ResultRevision()
			intent.Changes = append(intent.Changes, change)
		}
		result.Items = append(result.Items, outcome)
	}
	if len(intent.Changes) == 0 {
		return intent, result, nil
	}
	intent.Summary = input.Summary
	if intent.Summary == "" {
		verb := map[bool]string{true: "Create", false: "Edit"}[intent.Changes[0].Op == "create"]
		intent.Summary = fmt.Sprintf("%s %s", verb, title)
		if len(intent.Changes) > 1 || len(intent.Summary) > 256 {
			intent.Summary = fmt.Sprintf("Change %d vault item(s)", len(intent.Changes))
		}
	}
	if actionintent.Validate(intent) != nil {
		return fail("the item changes are invalid; check titles, kinds, labels, policies and repeated items or fields")
	}
	encoded, err := json.Marshal(intent)
	defer clear(encoded)
	if err != nil || len(encoded) > maximumItemChangeJSON {
		return fail("the item changes are larger than one request allows (64 KiB); add large values in the c6s app on a trusted device")
	}
	return intent, result, nil
}

func resolveFieldChange(spec fieldChangeSpec, current typedvault.ItemMetadata, random io.Reader) (actionintent.FieldChange, string, error) {
	fail := func(message string) (actionintent.FieldChange, string, error) {
		return actionintent.FieldChange{}, "", errors.New(message)
	}
	var existing *typedvault.FieldMetadata
	if spec.Field != "" {
		matches := 0
		for index, candidate := range current.Fields {
			if candidate.ID == spec.Field || strings.EqualFold(candidate.Label, spec.Field) {
				existing = &current.Fields[index]
				matches++
			}
		}
		if matches > 1 {
			return fail("remote field selector is ambiguous; use a unique field ID")
		}
		if matches == 0 {
			if !spec.create {
				return fail("remote field not found; use --create-field with --kind, or a label without a field selector, to add it")
			}
			label := strings.TrimSpace(spec.Field)
			spec.Label = &label
		}
	}
	entry := actionintent.FieldChange{Label: spec.Label, Kind: spec.Kind, AgentPolicy: spec.AgentPolicy, Value: spec.Value}
	effective := localvault.FieldInput{AgentPolicy: "reference_only"}
	if existing != nil {
		if existing.Group {
			return fail("reserved group field; change it in the c6s app on a trusted device")
		}
		entry.ID = existing.ID
		effective = localvault.FieldInput{Label: existing.Label, Kind: existing.Kind, AgentPolicy: existing.AgentPolicy, Sensitive: existing.Sensitivity == "secret"}
		if entry.Label != nil && *entry.Label == existing.Label {
			entry.Label = nil
		}
		if entry.Kind != nil && *entry.Kind == existing.Kind {
			entry.Kind = nil
		}
		if entry.AgentPolicy != nil && *entry.AgentPolicy == existing.AgentPolicy {
			entry.AgentPolicy = nil
		}
	} else {
		if entry.Label == nil || entry.Kind == nil || entry.Value == nil {
			return fail("a new field needs a label, a kind and a value")
		}
		if *entry.Kind == "totp_seed" {
			effective.AgentPolicy = "never_agent"
		}
		id, err := newFieldID(random)
		if err != nil {
			return fail("choose a field ID")
		}
		entry.ID = id
	}
	if entry.Label != nil {
		effective.Label = *entry.Label
	}
	if entry.Kind != nil {
		effective.Kind = *entry.Kind
		effective.Sensitive = effective.Sensitive || secretFieldKind(*entry.Kind)
	}
	if entry.AgentPolicy != nil {
		effective.AgentPolicy = *entry.AgentPolicy
	}
	if existing != nil && existing.OTPCodePolicy != "" && effective.Kind != "totp_seed" {
		return fail("cannot change the kind of a field with an OTP code policy")
	}
	if entry.Value != nil {
		effective.Value = *entry.Value
	}
	if effective.Kind == "totp_seed" && entry.Value == nil {
		// The approver checks the seed it already holds.
		if effective.AgentPolicy != "never_agent" {
			return fail("TOTP seeds must remain never_agent")
		}
	} else if err := localvault.ValidateFieldInput(effective); err != nil {
		return actionintent.FieldChange{}, "", err
	}
	return entry, effective.Label, nil
}

func newFieldID(random io.Reader) (string, error) {
	raw := make([]byte, 12)
	if _, err := io.ReadFull(random, raw); err != nil {
		return "", err
	}
	return "fld_" + hex.EncodeToString(raw), nil
}

// itemChangeView leaves out every value and group name.
type itemChangeView struct {
	Op       string            `json:"op"`
	ItemID   string            `json:"itemId"`
	Revision uint64            `json:"revision"`
	Title    *string           `json:"title,omitempty"`
	Kind     *string           `json:"kind,omitempty"`
	Group    bool              `json:"setsGroup,omitempty"`
	Fields   []fieldChangeView `json:"fields,omitempty"`
}

type fieldChangeView struct {
	ID          string  `json:"id"`
	Label       *string `json:"label,omitempty"`
	Kind        *string `json:"kind,omitempty"`
	AgentPolicy *string `json:"agentPolicy,omitempty"`
	SetsValue   bool    `json:"setsValue"`
}

func mapItemChanges(changes []actionintent.ItemChange) []itemChangeView {
	var views []itemChangeView
	for _, change := range changes {
		views = append(views, itemChangeView{Op: change.Op, ItemID: change.ItemID, Revision: change.ResultRevision(), Title: change.Title, Kind: change.Kind,
			Group: change.Group != nil, Fields: mapFieldChanges(change.Fields)})
	}
	return views
}

func mapFieldChanges(fields []actionintent.FieldChange) []fieldChangeView {
	var views []fieldChangeView
	for _, field := range fields {
		views = append(views, fieldChangeView{field.ID, field.Label, field.Kind, field.AgentPolicy, field.Value != nil})
	}
	return views
}
