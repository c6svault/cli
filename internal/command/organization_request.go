package command

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

const organizationRequestOptions = " [--summary <text>] [--approval-ttl <duration>] [--no-wait] [--json]"

var organizationUsages = map[string]string{
	"vault create":        "usage: c6s org vault create <organization-id> <name>" + organizationRequestOptions,
	"vault rename":        "usage: c6s org vault rename <organization-id>/<vault-id> <name>" + organizationRequestOptions,
	"vault remove-person": "usage: c6s org vault remove-person <organization-id>/<vault-id> <user-id>" + organizationRequestOptions,
	"vault add-team":      "usage: c6s org vault add-team <organization-id>/<vault-id> <team-id> --role view|edit|manage" + organizationRequestOptions,
	"vault remove-team":   "usage: c6s org vault remove-team <organization-id>/<vault-id> <team-id>" + organizationRequestOptions,
	"team create":         "usage: c6s org team create <organization-id> <name>" + organizationRequestOptions,
	"team rename":         "usage: c6s org team rename <organization-id>/<team-id> <name>" + organizationRequestOptions,
	"team delete":         "usage: c6s org team delete <organization-id>/<team-id>" + organizationRequestOptions,
	"team add-person":     "usage: c6s org team add-person <organization-id>/<team-id> <user-id>" + organizationRequestOptions,
	"team remove-person":  "usage: c6s org team remove-person <organization-id>/<team-id> <user-id>" + organizationRequestOptions,
	"move":                "usage: c6s item move <item-id> --revision <n> --from <organization-id>/<vault-id>|personal --to <organization-id>/<vault-id>|personal" + organizationRequestOptions,
	"result":              "usage: c6s org result <request-id> [--json]",
}

// How long an approved result waits to be collected.
const organizationResultWindow = time.Hour

const (
	organizationChangesMayRemain = "Some of it may already be done; check with `c6s org vault list`, `c6s org team list <organization>` and `c6s item list --remote --vault <vault>`."
	// An approval can fail part way and the owner can then reject the same request.
	organizationRejected = "Nothing changed, unless the iPhone had started it and reported an error before."
)

// organizationCommand is one parsed command: an action to ask for, or a request whose
// result to collect.
type organizationCommand struct {
	action    actionintent.OrganizationAction
	summary   string
	approval  time.Duration
	noWait    bool
	requestID string
}

type organizationRuntime itemShareRuntime

type organizationRequestResult struct {
	RequestID string                 `json:"requestId"`
	State     string                 `json:"state"`
	Action    organizationActionView `json:"action"`
	VaultID   string                 `json:"vaultId,omitempty"`
	TeamID    string                 `json:"teamId,omitempty"`
}

// runOrganizationCommand handles what only the iPhone can do: `org vault` and `org team`
// without their lists, `org result` and `item move`. args starts after `org` or `item`.
func runOrganizationCommand(args []string, stdout, stderr io.Writer, channel releasechannel.Channel, selector string, profilePath func(releasechannel.Channel) (string, error)) int {
	machine, rest := takeFlag(args, "--json")
	// Everything is checked before any account state is read.
	command, err := parseOrganizationCommand(rest, time.Now(), rand.Reader)
	if err != nil {
		writeAuthenticationError(stderr, machine, "invalid_arguments", err.Error())
		return 2
	}
	runtime, err := newItemShareRuntime(channel, selector, profilePath)
	if err != nil {
		writeAuthenticationError(stderr, machine, "account_profile_unavailable", err.Error())
		return 1
	}
	return organizationRuntime(runtime).run(command, machine, stdout, stderr)
}

// parseOrganizationCommand leaves the Personal vault of a move empty, because only the
// connected account knows its IDs.
func parseOrganizationCommand(args []string, now time.Time, random io.Reader) (organizationCommand, error) {
	var c organizationCommand
	fail := func(message string) (organizationCommand, error) { return organizationCommand{}, errors.New(message) }
	name := args[0]
	args = args[1:]
	if (name == "vault" || name == "team") && len(args) > 0 {
		name += " " + args[0]
		args = args[1:]
	}
	usage, known := organizationUsages[name]
	if !known {
		return fail("unknown command; see `c6s help org " + strings.Fields(name)[0] + "`")
	}
	if name == "result" {
		if len(args) != 1 || !validWaitRequestID(args[0]) {
			return fail(usage)
		}
		c.requestID = args[0]
		return c, nil
	}
	option := func(flag string) *string {
		value, rest, found := takeOption(args, flag)
		if !found {
			return nil
		}
		args = rest
		return &value
	}
	c.noWait, args = takeFlag(args, "--no-wait")
	if summary := option("--summary"); summary != nil {
		if c.summary = *summary; strings.TrimSpace(c.summary) == "" || len(c.summary) > 256 {
			return fail("--summary must be 1 to 256 bytes")
		}
	}
	if ttl := option("--approval-ttl"); ttl != nil {
		var err error
		if c.approval, err = requestsettings.Parse(*ttl); err != nil {
			return fail("--approval-ttl: " + err.Error())
		}
	}
	a := &c.action
	// Only the options of this command are taken, so another one is left over below.
	if name == "move" {
		from, to := option("--from"), option("--to")
		if from == nil || to == nil {
			return fail(usage)
		}
		var validFrom, validTo bool
		a.Vault, validFrom = parseOrganizationVault(*from, true)
		a.Target, validTo = parseOrganizationVault(*to, true)
		if !validFrom || !validTo {
			return fail(usage)
		}
		if *a.Vault == *a.Target {
			return fail("--from and --to must be different vaults")
		}
		text := option("--revision")
		if text == nil {
			return fail(usage)
		}
		revision, err := strconv.ParseUint(*text, 10, 63)
		if err != nil || revision == 0 {
			return fail("--revision must be the item's revision, as `c6s item inspect` shows it")
		}
		a.Revision = &revision
	}
	if name == "vault add-team" {
		if a.Role = option("--role"); a.Role == nil || !actionintent.ValidVaultRole(*a.Role) {
			return fail(usage)
		}
	}
	want := 2
	if name == "move" || name == "team delete" {
		want = 1
	}
	if slices.ContainsFunc(args, func(value string) bool { return strings.HasPrefix(value, "--") }) || len(args) != want {
		return fail(usage)
	}
	switch name {
	case "vault create", "team create":
		if !organizationIDPattern.MatchString(args[0]) {
			return fail(usage)
		}
		a.OrganizationID = &args[0]
	case "move":
	case "team rename", "team delete", "team add-person", "team remove-person":
		organization, team, _ := strings.Cut(args[0], "/")
		if !organizationIDPattern.MatchString(organization) || !actionintent.ValidTeamID(team) {
			return fail(usage)
		}
		a.OrganizationID, a.TeamID = &organization, &team
	default:
		var valid bool
		if a.Vault, valid = parseOrganizationVault(args[0], false); !valid {
			return fail(usage)
		}
	}
	switch name {
	case "vault create", "vault rename", "team create", "team rename":
		if !actionintent.ValidVaultName(args[1]) {
			return fail("a name is one line of 1 to 256 bytes, without a space at either end")
		}
		a.Name = &args[1]
	case "vault add-team", "vault remove-team":
		a.TeamID = &args[1]
	case "vault remove-person", "team add-person", "team remove-person":
		a.UserID = &args[1]
	case "move":
		id, err := remote.NewItemID(now, random)
		if err != nil {
			return fail("choose an item ID")
		}
		a.ItemID, a.NewItemID = &args[0], &id
	}
	a.Op = map[string]string{
		"vault create": actionintent.OrganizationCreateVault, "vault rename": actionintent.OrganizationRenameVault,
		"vault remove-person": actionintent.OrganizationRemovePerson, "move": actionintent.OrganizationMoveItem,
		"vault add-team": actionintent.OrganizationGiveTeamVault, "vault remove-team": actionintent.OrganizationTakeTeamVault,
		"team create": actionintent.OrganizationCreateTeam, "team rename": actionintent.OrganizationRenameTeam, "team delete": actionintent.OrganizationDeleteTeam,
		"team add-person": actionintent.OrganizationAddToTeam, "team remove-person": actionintent.OrganizationRemoveFromTeam,
	}[name]
	// A move may name the Personal vault, whose IDs are checked once they are known.
	if name != "move" && actionintent.Validate(organizationIntent(*a, "check", time.Second)) != nil {
		return fail("the request is invalid; check the IDs\n" + usage)
	}
	if name == "move" && !hostedItemID(*a.ItemID) {
		return fail(usage)
	}
	return c, nil
}

func parseOrganizationVault(value string, personal bool) (*actionintent.VaultReference, bool) {
	if personal && value == "personal" {
		return &actionintent.VaultReference{}, true
	}
	organization, vault, _ := strings.Cut(value, "/")
	reference := actionintent.VaultReference{OrganizationID: organization, VaultID: vault}
	return &reference, reference.Valid()
}

func organizationIntent(action actionintent.OrganizationAction, summary string, approval time.Duration) actionintent.Intent {
	return actionintent.Intent{SchemaVersion: 8, Summary: summary, OrganizationActions: []actionintent.OrganizationAction{action},
		ApprovalTTLSeconds: int64(approval / time.Second), ExecutionTTLSeconds: int64(organizationResultWindow / time.Second)}
}

func (r organizationRuntime) run(command organizationCommand, machine bool, stdout, stderr io.Writer) int {
	profile, credential, err := loadAuthenticatedProfile(r.profiles, r.tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machine)
		return 1
	}
	defer clear(credential)
	token := string(credential)
	r.actions = renewingActions{r.actions, newSessionRenewal(r.profiles, r.tokens, profile, token)}
	root, stop := processcontrol.NotifyContext(context.Background())
	defer stop()
	fail := func(err error) int {
		if !writeCredentialStoreError(stderr, err, machine) {
			writeAuthenticationError(stderr, machine, "organization_request_failed", organizationRequestError(err))
		}
		return 1
	}
	result := organizationRequestResult{RequestID: command.requestID}
	if command.requestID == "" {
		if command.approval == 0 {
			command.approval = r.defaults.ApprovalTTL
		}
		ctx, cancel := context.WithTimeout(root, 2*time.Minute)
		defer cancel()
		request, action, err := r.request(ctx, command, profile, token)
		if err != nil {
			return fail(err)
		}
		result = organizationRequestResult{RequestID: request.ID, State: "pending", Action: mapOrganizationAction(action)}
		if command.noWait {
			if machine {
				return encodeDeviceResult(stdout, stderr, result)
			}
			fmt.Fprintf(stdout, "Approval requested: %s\n  %s\nApprove it on your iPhone, then get the result with `c6s org result %s`.\n", request.ID, result.Action.describe(), request.ID)
			return 0
		}
		if !machine {
			fmt.Fprintf(stderr, "Waiting for approval on your iPhone: %s\nIf this stops, get the result later with `c6s org result %s`.\n", request.ID, request.ID)
		}
		waiting, cancelWait := context.WithTimeout(root, command.approval)
		defer cancelWait()
		if _, _, diagnostic := awaitActionDecision(waiting, request.ID, profile, token, r.actions, r.wait); diagnostic != nil {
			switch diagnostic.Code {
			case "request_wait_rejected":
				diagnostic.Message += " " + organizationRejected
			case "request_wait_expired":
				diagnostic.Message += " " + organizationChangesMayRemain
			}
			writeApprovalWaitDiagnostic(stderr, machine, diagnostic)
			return 1
		}
	}
	ctx, cancel := context.WithTimeout(root, time.Minute)
	defer cancel()
	action, created, err := r.collect(ctx, result.RequestID, profile, token)
	if err != nil {
		if _, known := errors.AsType[*requestFailure](err); !known && command.requestID == "" {
			err = &requestFailure{"the iPhone approved the request, but its result could not be read: " + organizationRequestError(err) + ". Try `c6s org result " + result.RequestID + "`"}
		}
		return fail(err)
	}
	result.State, result.Action = "approved", mapOrganizationAction(action)
	if action.Op == actionintent.OrganizationCreateTeam {
		result.TeamID = created
	} else {
		result.VaultID = created
	}
	if machine {
		return encodeDeviceResult(stdout, stderr, result)
	}
	return writeOrganizationResult(result, stdout, stderr)
}

func (r organizationRuntime) request(ctx context.Context, command organizationCommand, profile account.Profile, token string) (remote.ActionRequest, actionintent.OrganizationAction, error) {
	action := command.action
	fail := func(err error) (remote.ActionRequest, actionintent.OrganizationAction, error) {
		return remote.ActionRequest{}, action, err
	}
	connection, err := r.vault.Status(profile.ID)
	if err != nil {
		return fail(err)
	}
	if !connection.Connected {
		return fail(remote.ErrNotRegistered)
	}
	// This can move the CLI to the keys of a converted vault, which the request must use.
	if _, err = r.vault.ItemMetadata(ctx, profile, token, nil); err != nil {
		return fail(err)
	}
	if connection, err = r.vault.Status(profile.ID); err != nil {
		return fail(err)
	}
	personal := actionintent.VaultReference{OrganizationID: profile.OrganizationID, VaultID: connection.VaultID}
	if action.Op == actionintent.OrganizationMoveItem {
		for _, vault := range []**actionintent.VaultReference{&action.Vault, &action.Target} {
			if **vault == (actionintent.VaultReference{}) {
				*vault = &personal
			}
		}
		if *action.Vault == *action.Target {
			return fail(&requestFailure{"--from and --to must be different vaults"})
		}
		var items []typedvault.ItemMetadata
		if *action.Vault == personal {
			items, err = r.vault.ItemMetadata(ctx, profile, token, []string{*action.ItemID})
		} else {
			items, err = r.vault.OrganizationItemMetadata(ctx, profile, token, *action.Vault, []string{*action.ItemID})
		}
		// Without a key of that vault, only the iPhone can check the item.
		if !errors.Is(err, remote.ErrNoOrganizationKey) {
			if err != nil {
				return fail(err)
			}
			index := slices.IndexFunc(items, func(item typedvault.ItemMetadata) bool { return item.ID == *action.ItemID })
			if index < 0 {
				return fail(&requestFailure{"the item was not found in that vault"})
			}
			if items[index].Revision != *action.Revision {
				return fail(&requestFailure{fmt.Sprintf("the item is at revision %d; inspect it again", items[index].Revision)})
			}
		}
	}
	if !actionintent.AllowsPersonalVault([]actionintent.OrganizationAction{action}, personal) {
		return fail(&requestFailure{"this is the Personal organization; use `c6s item` for its vault"})
	}
	summary := command.summary
	if summary == "" {
		summary = organizationSummary(action)
	}
	intent := organizationIntent(action, summary, command.approval)
	if actionintent.Validate(intent) != nil {
		return fail(&requestFailure{"the request is invalid; check the vaults and the item ID"})
	}
	request, err := r.actions.Create(ctx, profile, token, connection, intent)
	return request, action, err
}

// The iPhone shows its own names beside this, so it needs no name of a vault or person.
func organizationSummary(action actionintent.OrganizationAction) string {
	summary := map[string]string{
		actionintent.OrganizationCreateVault: "Make a vault", actionintent.OrganizationRenameVault: "Name a vault",
		actionintent.OrganizationRemovePerson: "Remove a person from a vault", actionintent.OrganizationMoveItem: "Move an item to another vault",
		actionintent.OrganizationCreateTeam: "Make a team", actionintent.OrganizationRenameTeam: "Name a team", actionintent.OrganizationDeleteTeam: "Delete a team",
		actionintent.OrganizationAddToTeam: "Add a person to a team", actionintent.OrganizationRemoveFromTeam: "Remove a person from a team",
		actionintent.OrganizationGiveTeamVault: "Give a team access to a vault", actionintent.OrganizationTakeTeamVault: "Remove a team from a vault",
	}[action.Op]
	if action.Name != nil && len(summary)+2+len(*action.Name) <= 256 {
		summary += ": " + *action.Name
	}
	return summary
}

func (r organizationRuntime) collect(ctx context.Context, requestID string, profile account.Profile, token string) (actionintent.OrganizationAction, string, error) {
	const lost = "the iPhone did what was asked, but its answer could not be read; check with `c6s org vault list` or `c6s org team list <organization>` before you ask again"
	intent, released, err := collectRelease(ctx, requestID, profile, token, r.actions, func(intent actionintent.Intent) releaseMessages {
		// This CLI asks for one action at a time.
		if len(intent.OrganizationActions) != 1 {
			return releaseMessages{wrongKind: "this request is not for an organization"}
		}
		return releaseMessages{
			rejected:  "the owner rejected this request. " + organizationRejected,
			expired:   "this request expired. " + organizationChangesMayRemain,
			collected: "this request was approved and done, and its result was already collected",
			noKey:     "this CLI does not hold the key for this result; get it on the CLI that asked for it",
			lost:      lost,
		}
	})
	if err != nil {
		return actionintent.OrganizationAction{}, "", err
	}
	action := intent.OrganizationActions[0]
	created, err := actionintent.ParseOrganizationResult(action, released.Values[actionintent.OrganizationResultName])
	if err != nil {
		return actionintent.OrganizationAction{}, "", &requestFailure{lost}
	}
	return action, created, nil
}

func organizationRequestError(err error) string {
	if known, ok := errors.AsType[*requestFailure](err); ok {
		return known.message
	}
	if errors.Is(err, remote.ErrGrantConsumed) || errors.Is(err, remote.ErrRequestRejected) {
		return "this request has ended; check with `c6s org vault list` or `c6s org team list <organization>`"
	}
	return remoteDeviceError(err)
}

// organizationActionView is what the commands print. NewRevision is the one that the item
// has afterwards.
type organizationActionView struct {
	Op             string `json:"op"`
	OrganizationID string `json:"organizationId,omitempty"`
	Vault          string `json:"vault,omitempty"`
	TeamID         string `json:"teamId,omitempty"`
	Name           string `json:"name,omitempty"`
	UserID         string `json:"userId,omitempty"`
	Role           string `json:"role,omitempty"`
	ItemID         string `json:"itemId,omitempty"`
	Revision       uint64 `json:"revision,omitempty"`
	NewRevision    uint64 `json:"newRevision,omitempty"`
	Target         string `json:"target,omitempty"`
	NewItemID      string `json:"newItemId,omitempty"`
}

func mapOrganizationActions(actions []actionintent.OrganizationAction) []organizationActionView {
	var views []organizationActionView
	for _, action := range actions {
		views = append(views, mapOrganizationAction(action))
	}
	return views
}

func mapOrganizationAction(a actionintent.OrganizationAction) organizationActionView {
	text := func(value *string) string {
		if value == nil {
			return ""
		}
		return *value
	}
	view := organizationActionView{Op: a.Op, OrganizationID: text(a.OrganizationID), TeamID: text(a.TeamID), Name: text(a.Name), UserID: text(a.UserID),
		Role: text(a.Role), ItemID: text(a.ItemID), NewItemID: text(a.NewItemID)}
	if a.Vault != nil {
		view.Vault = a.Vault.String()
	}
	if a.Target != nil {
		view.Target = a.Target.String()
	}
	if a.Revision != nil {
		view.Revision = *a.Revision
	}
	if a.Op == actionintent.OrganizationMoveItem {
		view.NewRevision = 1
	}
	return view
}

func (v organizationActionView) team() string { return v.OrganizationID + "/" + v.TeamID }

// describe quotes names, which can hold characters that a terminal would interpret.
func (v organizationActionView) describe() string {
	switch v.Op {
	case actionintent.OrganizationCreateVault:
		return fmt.Sprintf("make vault %q in %s", v.Name, v.OrganizationID)
	case actionintent.OrganizationRenameVault:
		return fmt.Sprintf("name vault %s %q", v.Vault, v.Name)
	case actionintent.OrganizationRemovePerson:
		return fmt.Sprintf("remove %s from vault %s", v.UserID, v.Vault)
	case actionintent.OrganizationCreateTeam:
		return fmt.Sprintf("make team %q in %s", v.Name, v.OrganizationID)
	case actionintent.OrganizationRenameTeam:
		return fmt.Sprintf("name team %s %q", v.team(), v.Name)
	case actionintent.OrganizationDeleteTeam:
		return "delete team " + v.team()
	case actionintent.OrganizationAddToTeam:
		return fmt.Sprintf("add %s to team %s", v.UserID, v.team())
	case actionintent.OrganizationRemoveFromTeam:
		return fmt.Sprintf("remove %s from team %s", v.UserID, v.team())
	case actionintent.OrganizationGiveTeamVault:
		return fmt.Sprintf("give team %s %s access to vault %s", v.TeamID, v.Role, v.Vault)
	case actionintent.OrganizationTakeTeamVault:
		return fmt.Sprintf("remove team %s from vault %s", v.TeamID, v.Vault)
	default:
		return fmt.Sprintf("move item %s at revision %d from vault %s to vault %s", v.ItemID, v.Revision, v.Vault, v.Target)
	}
}

func writeOrganizationResult(result organizationRequestResult, stdout, stderr io.Writer) int {
	const (
		changePasswords = "Change the passwords that %s knew. A manager can also give the vault a new key in the c6s app."
		keyLater        = "Who has no access yet gets it when a manager of the vault confirms it in the c6s app."
	)
	action := result.Action
	line, note := "", ""
	switch action.Op {
	case actionintent.OrganizationCreateVault:
		line = fmt.Sprintf("Made vault %s/%s %q", action.OrganizationID, result.VaultID, action.Name)
	case actionintent.OrganizationRenameVault:
		line = fmt.Sprintf("Named vault %s %q", action.Vault, action.Name)
	case actionintent.OrganizationRemovePerson:
		line = fmt.Sprintf("Removed %s from vault %s", action.UserID, action.Vault)
		note = fmt.Sprintf(changePasswords, "this person")
	case actionintent.OrganizationCreateTeam:
		line = fmt.Sprintf("Made team %s/%s %q", action.OrganizationID, result.TeamID, action.Name)
	case actionintent.OrganizationRenameTeam:
		line = fmt.Sprintf("Named team %s %q", action.team(), action.Name)
	case actionintent.OrganizationDeleteTeam:
		line = "Deleted team " + action.team()
		note = fmt.Sprintf(changePasswords, "people who lost access")
	case actionintent.OrganizationAddToTeam:
		line, note = fmt.Sprintf("Added %s to team %s", action.UserID, action.team()), keyLater
	case actionintent.OrganizationRemoveFromTeam:
		line = fmt.Sprintf("Removed %s from team %s", action.UserID, action.team())
		note = "What this person got by name stays. " + fmt.Sprintf(changePasswords, "they")
	case actionintent.OrganizationGiveTeamVault:
		line, note = fmt.Sprintf("Gave team %s %s access to vault %s", action.TeamID, action.Role, action.Vault), keyLater
	case actionintent.OrganizationTakeTeamVault:
		line = fmt.Sprintf("Removed team %s from vault %s", action.TeamID, action.Vault)
		note = fmt.Sprintf(changePasswords, "people who lost access")
	case actionintent.OrganizationMoveItem:
		line = fmt.Sprintf("Moved item %s to vault %s as %s at revision 1", action.ItemID, action.Target, action.NewItemID)
	}
	if note != "" {
		fmt.Fprintln(stderr, note)
	}
	if _, err := fmt.Fprintln(stdout, line); err != nil {
		return 1
	}
	return 0
}
