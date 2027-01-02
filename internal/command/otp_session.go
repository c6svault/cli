package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

type otpSessionOptions struct {
	// An organization's vault, or nil for the Personal one.
	vault *actionintent.VaultReference
	// The item's revision, or 0 for the current one. Only for an organization's item.
	revision             uint64
	item, field, summary string
	approval, duration   time.Duration
	machine              bool
}

func parseOTPSessionOptions(args []string, defaults requestsettings.Defaults) (otpSessionOptions, error) {
	o := otpSessionOptions{approval: defaults.ApprovalTTL, duration: defaults.ExecutionTTL}
	invalid := &otpError{"otp_invalid_arguments", "Use c6s otp session <item-id> [--field <field-id>] [--duration <duration>] [--summary <text>] [--approval-ttl <duration>] [--json]. An organization's item is <organization-id>/<vault-id>/<item-id> and takes --revision too.", true}
	if len(args) == 0 {
		return o, invalid
	}
	var ok bool
	if o.vault, o.item, ok = actionintent.ParseItemPath(args[0]); !ok || !validOTPIdentifier(o.item, "itm_") {
		return o, invalid
	}
	seen := map[string]bool{}
	for index := 1; index < len(args); index++ {
		flag := args[index]
		if seen[flag] {
			return o, invalid
		}
		seen[flag] = true
		if flag == "--json" {
			o.machine = true
			continue
		}
		index++
		if index == len(args) {
			return o, invalid
		}
		value := args[index]
		var err error
		switch flag {
		case "--field":
			o.field = value
		case "--revision":
			if o.revision, err = strconv.ParseUint(value, 10, 64); o.revision == 0 {
				return o, invalid
			}
		case "--summary":
			o.summary = value
		case "--duration":
			o.duration, err = requestsettings.Parse(value)
		case "--approval-ttl":
			o.approval, err = requestsettings.Parse(value)
		default:
			return o, invalid
		}
		if err != nil {
			return o, invalid
		}
	}
	// A copied item can have a field ID of another form, such as "otp".
	prefix := "fld_"
	if o.vault != nil {
		prefix = ""
	}
	if (seen["--field"] && !validOTPIdentifier(o.field, prefix)) || (o.vault == nil && seen["--revision"]) {
		return o, invalid
	}
	return o, nil
}

func checkOTPArguments(args []string) error {
	switch args[0] {
	case "session":
		_, err := parseOTPSessionOptions(args[1:], requestsettings.Builtin())
		return err
	case "get":
		_, _, _, err := parseOTPGetOptions(args[1:])
		return err
	case "policy":
		return &otpError{"otp_policy_removed", "Standing code access was removed. Ask for a timed session with `c6s otp session <item-id> --duration <duration>`.", true}
	}
	return &otpError{"otp_invalid_arguments", "Use c6s otp session, c6s otp get or c6s otp request; add --help for options.", true}
}

func parseOTPGetOptions(args []string) (requestID string, minimum time.Duration, machine bool, err error) {
	minimum = 5 * time.Second
	invalid := &otpError{"otp_invalid_arguments", "Use c6s otp get <request-id> [--min-validity <duration>] [--json].", true}
	if len(args) > 0 && strings.HasPrefix(args[0], "itm_") {
		return "", 0, false, &otpError{"otp_session_required", "This CLI cannot derive codes. Ask for a session with `c6s otp session <item-id> --duration <duration>`; after approval, read codes with `c6s otp get <request-id>`.", true}
	}
	if len(args) == 0 || !validWaitRequestID(args[0]) {
		return "", 0, false, invalid
	}
	for index := 1; index < len(args); index++ {
		switch {
		case args[index] == "--json" && !machine:
			machine = true
		case args[index] == "--min-validity" && index+1 < len(args):
			index++
			minimum, err = time.ParseDuration(args[index])
			if err != nil || minimum < 0 || minimum > time.Minute || minimum%time.Second != 0 {
				return "", 0, false, invalid
			}
		default:
			return "", 0, false, invalid
		}
	}
	return args[0], minimum, machine, nil
}

func runOTPSession(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, vault connectedRemoteVault, actions remoteActionService, defaults requestsettings.Defaults) int {
	machine := containsArgument(args, "--json")
	var session otpSessionOptions
	var requestID string
	var minimum time.Duration
	var err error
	if args[0] == "session" {
		session, err = parseOTPSessionOptions(args[1:], defaults)
	} else {
		requestID, minimum, _, err = parseOTPGetOptions(args[1:])
	}
	if err != nil {
		return writeOTPFailure(stderr, machine, err)
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machine)
		return 1
	}
	defer clear(token)
	actions = renewingActions{actions, newSessionRenewal(profiles, tokens, profile, string(token))}
	ctx, stop := processcontrol.NotifyContext(context.Background())
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if args[0] == "session" {
		view, err := createOTPSession(ctx, session, profile, string(token), vault, actions)
		if err != nil {
			return writeOTPFailure(stderr, machine, err)
		}
		if machine {
			return encodeDeviceResult(stdout, stderr, view)
		}
		fmt.Fprintf(stdout, "Approval requested: %s\n", view.ID)
		fmt.Fprintf(stdout, "  %s\n  Expires: %s\n  Session: %s from approval\n", view.Summary, view.ExpiresAt.Local().Format(time.RFC3339), time.Duration(view.ExecutionTTLSeconds)*time.Second)
		fmt.Fprintf(stdout, "Approve it in the c6s app. Then read the current code with `c6s otp get %s` and stop early with `c6s request end %s`\n", view.ID, view.ID)
		return 0
	}
	result, err := readOTPSession(ctx, requestID, minimum, profile, string(token), actions, sleepApprovalWait)
	if err != nil {
		return writeOTPFailure(stderr, machine, err)
	}
	if machine {
		// Explicit secret-bearing output; never pass this result to diagnostics.
		if json.NewEncoder(stdout).Encode(result) != nil {
			return writeOTPFailure(stderr, true, otpFail("otp_output_failed", "The requested output could not be written."))
		}
		return 0
	}
	fmt.Fprintf(stderr, "Expires at %s (%d seconds remaining). Keep this code out of logs.\n", result.ExpiresAt.Format(time.RFC3339), result.RemainingSeconds)
	if _, err := fmt.Fprintln(stdout, result.Code); err != nil {
		return writeOTPFailure(stderr, false, otpFail("otp_output_failed", "The requested output could not be written."))
	}
	return 0
}

func createOTPSession(ctx context.Context, o otpSessionOptions, profile account.Profile, token string, vault connectedRemoteVault, actions remoteActionService) (actionRequestView, error) {
	connection, err := vault.Status(profile.ID)
	if err != nil {
		return actionRequestView{}, err
	}
	if !connection.Connected {
		return actionRequestView{}, remote.ErrNotRegistered
	}
	if o.vault != nil && o.vault.OrganizationID == profile.OrganizationID {
		return actionRequestView{}, &otpError{"otp_invalid_arguments", personalPathMessage, true}
	}
	// This also moves the CLI to the keys of a converted Personal vault, which every request uses.
	var personal []string
	if o.vault == nil {
		personal = []string{o.item}
	}
	items, err := vault.ItemMetadata(ctx, profile, token, personal)
	if err != nil {
		return actionRequestView{}, err
	}
	if o.vault != nil {
		items, err = vault.OrganizationItemMetadata(ctx, profile, token, *o.vault, []string{o.item})
		if errors.Is(err, remote.ErrNoOrganizationKey) && o.field != "" && o.revision != 0 {
			// Only the approver can check these.
			return requestOTPSession(ctx, o, actionintent.OTPSession{Vault: o.vault, ItemID: o.item, FieldID: o.field, Revision: o.revision}, "", profile, token, vault, actions)
		}
		if known, ok := errors.AsType[remote.OrganizationVaultError](err); ok {
			return actionRequestView{}, otpFail("otp_vault_unavailable", known.Error())
		}
		if err != nil {
			return actionRequestView{}, err
		}
	}
	for _, item := range items {
		if item.ID != o.item {
			continue
		}
		if o.revision != 0 && o.revision != item.Revision {
			return actionRequestView{}, otpFail("otp_revision_changed", fmt.Sprintf("The item is at revision %d.", item.Revision))
		}
		var fields []typedvault.FieldMetadata
		for _, field := range item.Fields {
			if (o.field == "" && field.Kind == "totp_seed") || (o.field != "" && field.ID == o.field) {
				fields = append(fields, field)
			}
		}
		switch {
		case len(fields) == 0:
			return actionRequestView{}, otpFail("otp_field_not_found", "No matching TOTP field was found in this item; inspect its metadata with item inspect --remote.")
		case len(fields) > 1:
			return actionRequestView{}, otpFail("otp_field_ambiguous", "More than one TOTP field matches; specify one exact --field ID.")
		case !eligibleOTPField(fields[0]):
			return actionRequestView{}, otpFail("otp_field_ineligible", "The selected field must be a secret totp_seed with never_agent seed policy.")
		}
		return requestOTPSession(ctx, o, actionintent.OTPSession{Vault: o.vault, ItemID: item.ID, FieldID: fields[0].ID, Revision: item.Revision}, item.Title, profile, token, vault, actions)
	}
	return actionRequestView{}, otpFail("otp_item_not_found", "The requested active hosted item was not found in this profile. No local fallback was used.")
}

func requestOTPSession(ctx context.Context, o otpSessionOptions, session actionintent.OTPSession, title string, profile account.Profile, token string, vault connectedRemoteVault, actions remoteActionService) (actionRequestView, error) {
	summary := o.summary
	if summary == "" {
		summary = "Read one-time codes for " + title
		if title == "" || len(summary) > 256 {
			summary = "Read one-time codes"
		}
	}
	intent := actionintent.Intent{SchemaVersion: 5, Summary: summary, OTPSession: &session,
		ApprovalTTLSeconds: int64(o.approval / time.Second), ExecutionTTLSeconds: int64(o.duration / time.Second)}
	if actionintent.Validate(intent) != nil {
		return actionRequestView{}, &otpError{"otp_invalid_arguments", "The summary must be 1 to 256 bytes, and the item, field and revision valid.", true}
	}
	// Reading the items can move this CLI to the keys of a converted vault, which the
	// request must use.
	connection, err := vault.Status(profile.ID)
	if err != nil {
		return actionRequestView{}, err
	}
	request, err := actions.Create(ctx, profile, token, connection, intent)
	if err != nil {
		return actionRequestView{}, err
	}
	return mapActionRequestView(request, intent), nil
}

type otpCodeResult struct {
	Vault            *actionintent.VaultReference `json:"vault,omitempty"`
	RequestID        string                       `json:"requestId"`
	ItemID           string                       `json:"itemId"`
	FieldID          string                       `json:"fieldId"`
	Revision         uint64                       `json:"revision"`
	Code             string                       `json:"code"`
	GeneratedAt      time.Time                    `json:"generatedAt"`
	ExpiresAt        time.Time                    `json:"expiresAt"`
	RemainingSeconds int                          `json:"remainingSeconds"`
	PeriodSeconds    int64                        `json:"periodSeconds"`
	SessionExpiresAt time.Time                    `json:"sessionExpiresAt"`
}

// readOTPSession never starts or extends the window, so repeating it is safe.
func readOTPSession(ctx context.Context, requestID string, minimum time.Duration, profile account.Profile, token string, actions remoteActionService, wait func(context.Context, time.Duration) error) (otpCodeResult, error) {
	request, intent, err := findActionRequest(ctx, profile, token, requestID, actions)
	if errors.Is(err, errActionRequestNotFound) {
		return otpCodeResult{}, otpFail("otp_session_not_found", "This request was not found in the bounded recent history for this profile.")
	}
	if err != nil {
		return otpCodeResult{}, err
	}
	session := intent.OTPSession
	if session == nil {
		return otpCodeResult{}, otpFail("otp_session_required", "This request runs one process and is not an OTP session.")
	}
	switch {
	case request.State == "pending":
		return otpCodeResult{}, otpFail("otp_session_pending", "This session is not approved yet. Wait with `c6s request wait "+requestID+"`.")
	case request.State == "rejected":
		return otpCodeResult{}, otpFail("otp_session_rejected", "The owner rejected this session.")
	case request.State != "approved" || request.GrantState != "available":
		return otpCodeResult{}, otpFail("otp_session_ended", "This session has ended. A new one needs a new approval.")
	}
	grant, err := actions.Grant(ctx, profile, token, requestID)
	if err != nil {
		return otpCodeResult{}, otpSessionReadError(err)
	}
	// The code follows the server's clock; one wait covers a code about to change.
	for attempt := 0; attempt < 2; attempt++ {
		read, err := actions.ReadOTP(ctx, profile, token, requestID, *grant.Token)
		if err != nil {
			return otpCodeResult{}, otpSessionReadError(err)
		}
		released, err := actions.OpenDelivery(profile, request, intent, read)
		if errors.Is(err, remote.ErrRequestKeyUnavailable) {
			return otpCodeResult{}, otpFail("otp_session_key_unavailable", "This CLI does not hold the key for this session. Read it from the CLI that requested it.")
		}
		if err != nil {
			return otpCodeResult{}, err
		}
		code := released.Codes[session.FieldID]
		remaining := code.SlotEnd.Sub(*read.ServerTime)
		if remaining >= minimum {
			return otpCodeResult{session.Vault, requestID, session.ItemID, session.FieldID, session.Revision, code.Code, read.ServerTime.UTC(), code.SlotEnd.UTC(),
				int(math.Ceil(remaining.Seconds())), int64(code.SlotEnd.Sub(code.SlotStart) / time.Second), read.ExpiresAt.UTC()}, nil
		}
		if attempt == 0 {
			if err := wait(ctx, remaining+50*time.Millisecond); err != nil {
				return otpCodeResult{}, err
			}
		}
	}
	return otpCodeResult{}, otpFail("otp_min_validity_invalid", "Minimum validity must be shorter than this authenticator's refresh period.")
}

func otpSessionReadError(err error) error {
	if errors.Is(err, remote.ErrGrantConsumed) || errors.Is(err, remote.ErrRequestRejected) {
		return otpFail("otp_session_ended", "This session has ended, or the item changed after approval. A new session needs a new approval.")
	}
	return err
}
