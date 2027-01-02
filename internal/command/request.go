package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/sealedresult"
	"github.com/c6svault/cli/internal/typedvault"
)

const maximumProcessOutput = 1 << 20
const minimumTOTPProcessValidity = 5 * time.Second

func requestJSONRequested(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--json" {
			return true
		}
	}
	return false
}

type actionRequestReader interface {
	List(context.Context, account.Profile, string, string) ([]remote.ActionRequest, error)
	Open(account.Profile, remote.ActionRequest) (actionintent.Intent, error)
}

type remoteActionService interface {
	actionRequestReader
	Create(context.Context, account.Profile, string, remote.VaultConnection, actionintent.Intent) (remote.ActionRequest, error)
	Grant(context.Context, account.Profile, string, string) (remote.OneTimeGrant, error)
	Consume(context.Context, account.Profile, string, string, string) (remote.OneTimeGrant, error)
	ReadOTP(context.Context, account.Profile, string, string, string) (remote.OneTimeGrant, error)
	End(context.Context, account.Profile, string, string) error
	OpenDelivery(account.Profile, remote.ActionRequest, actionintent.Intent, remote.OneTimeGrant) (remote.ReleasedResult, error)
	CanOpen(profileID, requestID string) error
	Forget(profileID, requestID string) error
}

// connectedRemoteVault gives request commands metadata and ciphertext only.
// Values reach them solely through an approved delivery.
type connectedRemoteVault interface {
	ItemMetadata(context.Context, account.Profile, string, []string) ([]typedvault.ItemMetadata, error)
	OrganizationItemMetadata(context.Context, account.Profile, string, actionintent.VaultReference, []string) ([]typedvault.ItemMetadata, error)
	Status(string) (remote.VaultConnection, error)
	ValidateAttachmentForInjection(context.Context, account.Profile, string, actionintent.AttachmentReference) error
	DownloadAttachment(context.Context, account.Profile, string, actionintent.AttachmentReference) (remote.EncryptedAttachment, error)
}

type actionRequestView struct {
	ID                  string                             `json:"id"`
	State               string                             `json:"state"`
	GrantState          string                             `json:"grantState"`
	EffectiveState      string                             `json:"effectiveState"`
	Summary             string                             `json:"summary"`
	Executable          string                             `json:"executable"`
	Arguments           []string                           `json:"arguments"`
	SecretBindings      []actionintent.SecretReference     `json:"secretBindings"`
	AttachmentBindings  []actionintent.AttachmentReference `json:"attachmentBindings,omitempty"`
	CheckedFiles        []actionintent.CheckedFile         `json:"checkedFiles,omitempty"`
	OTPSession          *actionintent.OTPSession           `json:"otpSession,omitempty"`
	ItemChanges         []itemChangeView                   `json:"itemChanges,omitempty"`
	Share               *actionintent.Share                `json:"share,omitempty"`
	OrganizationActions []organizationActionView           `json:"organizationActions,omitempty"`
	IssuedAt            time.Time                          `json:"issuedAt"`
	ExpiresAt           time.Time                          `json:"expiresAt"`
	ApprovalTTLSeconds  int64                              `json:"approvalTTLSeconds"`
	ExecutionTTLSeconds int64                              `json:"executionTTLSeconds"`
	// DetailsUnavailable means only the server's times and states are known here.
	DetailsUnavailable bool `json:"detailsUnavailable,omitempty"`
}

func runActionRequest(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, vault connectedRemoteVault, actions remoteActionService) int {
	return runActionRequestWithDefaults(args, stdout, stderr, profiles, tokens, vault, actions, requestsettings.Builtin())
}

func runActionRequestWithDefaults(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, vault connectedRemoteVault, actions remoteActionService, defaults requestsettings.Defaults) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: c6s request <create|list|inspect|wait|execute|end> ...")
		return 2
	}
	profile, credential, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, requestJSONRequested(args))
		return 1
	}
	session := newSessionRenewal(profiles, tokens, profile, string(credential))
	actions, vault = renewingActions{actions, session}, renewingVault{vault, session}
	rootContext, stop := processcontrol.NotifyContext(context.Background())
	defer stop()
	switch args[0] {
	case "create":
		ctx, cancel := context.WithTimeout(rootContext, 30*time.Second)
		defer cancel()
		return createActionRequestWithDefaults(ctx, args[1:], stdout, stderr, profile, string(credential), vault, actions, defaults)
	case "list":
		ctx, cancel := context.WithTimeout(rootContext, 30*time.Second)
		defer cancel()
		return listActionRequests(ctx, args[1:], stdout, stderr, profile, string(credential), actions)
	case "inspect":
		ctx, cancel := context.WithTimeout(rootContext, 30*time.Second)
		defer cancel()
		return inspectActionRequest(ctx, args[1:], stdout, stderr, profile, string(credential), actions)
	case "end":
		ctx, cancel := context.WithTimeout(rootContext, 30*time.Second)
		defer cancel()
		return endActionRequest(ctx, args[1:], stdout, stderr, profile, string(credential), actions)
	case "execute":
		return executeActionRequest(rootContext, args[1:], stdout, stderr, profile, string(credential), vault, actions)
	case "wait":
		waitRuntime := defaultApprovalWaitRuntime()
		waitRuntime.defaultTimeout = defaults.ApprovalTTL
		return waitActionRequestWithRuntime(rootContext, args[1:], stdout, stderr, profile, string(credential), vault, actions, waitRuntime)
	default:
		fmt.Fprintln(stderr, "usage: c6s request <create|list|inspect|wait|execute|end> ...")
		return 2
	}
}

func waitActionRequest(rootContext context.Context, args []string, stdout, stderr io.Writer, profile account.Profile, token string, vault connectedRemoteVault, actions remoteActionService) int {
	return waitActionRequestWithRuntime(rootContext, args, stdout, stderr, profile, token, vault, actions, defaultApprovalWaitRuntime())
}

func parseRequestWaitArguments(args []string) (string, time.Duration, bool, bool, error) {
	return parseRequestWaitArgumentsWithDefault(args, requestsettings.DefaultTTL)
}

func parseRequestWaitArgumentsWithDefault(args []string, defaultTimeout time.Duration) (string, time.Duration, bool, bool, error) {
	if len(args) == 0 || !validWaitRequestID(args[0]) {
		return "", 0, false, false, errors.New("usage: c6s request wait <request-id> [--timeout <duration>] [--execute] [--json]")
	}
	requestID, timeout, executeAfterApproval, machineReadable := args[0], defaultTimeout, false, false
	for index := 1; index < len(args); index++ {
		switch args[index] {
		case "--execute":
			executeAfterApproval = true
		case "--json":
			machineReadable = true
		case "--timeout":
			if index+1 >= len(args) {
				return "", 0, false, false, errors.New("--timeout requires a duration")
			}
			index++
			parsed, err := requestsettings.Parse(args[index])
			if err != nil {
				return "", 0, false, false, errors.New("--timeout must be whole seconds between 1s and 24h")
			}
			timeout = parsed
		default:
			return "", 0, false, false, fmt.Errorf("unknown wait option: %s", args[index])
		}
	}
	return requestID, timeout, executeAfterApproval, machineReadable, nil
}

func createActionRequest(ctx context.Context, args []string, stdout, stderr io.Writer, profile account.Profile, token string, vault connectedRemoteVault, actions remoteActionService) int {
	return createActionRequestWithDefaults(ctx, args, stdout, stderr, profile, token, vault, actions, requestsettings.Builtin())
}

func createActionRequestWithDefaults(ctx context.Context, args []string, stdout, stderr io.Writer, profile account.Profile, token string, vault connectedRemoteVault, actions remoteActionService, defaults requestsettings.Defaults) int {
	intent, machineReadable, err := parseActionIntentWithDefaults(args, defaults)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err = validateNativeProcess(intent.Process); err != nil {
		return nativeProcessFailure(stderr, machineReadable, err)
	}
	connection, err := vault.Status(profile.ID)
	if writeCredentialStoreError(stderr, err, machineReadable) {
		return 1
	}
	if err != nil || !connection.Connected {
		fmt.Fprintln(stderr, "remote vault is not connected; run `c6s vault connect`")
		return 1
	}
	if !intent.AllowsPersonalOrganization(profile.OrganizationID) {
		fmt.Fprintln(stderr, personalPathMessage)
		return 2
	}
	// Catch wrong references before asking the owner. The approver checks them again.
	if len(intent.Process.Secrets) > 0 {
		items, err := vault.ItemMetadata(ctx, profile, token, referencedItems(intent, nil))
		if err != nil {
			fmt.Fprintf(stderr, "request input preflight failed: %s\n", remoteDeviceError(err))
			return 1
		}
		err = checkSecretReferences(intent, nil, items)
		for _, organization := range referencedVaults(intent) {
			if err != nil {
				break
			}
			items, readErr := vault.OrganizationItemMetadata(ctx, profile, token, organization, referencedItems(intent, &organization))
			if errors.Is(readErr, remote.ErrNoOrganizationKey) {
				// Only the approver can check these.
				continue
			}
			if readErr != nil {
				fmt.Fprintf(stderr, "request input preflight failed: %s\n", remoteDeviceError(readErr))
				return 1
			}
			err = checkSecretReferences(intent, &organization, items)
		}
		if err != nil {
			return writeRequestInputError(stderr, err, "create", machineReadable)
		}
	}
	for _, reference := range intent.Process.Attachments {
		if err := vault.ValidateAttachmentForInjection(ctx, profile, token, reference); err != nil {
			if writeCredentialStoreError(stderr, err, machineReadable) {
				return 1
			}
			if known, ok := errors.AsType[remote.OrganizationVaultError](err); ok {
				fmt.Fprintf(stderr, "attachment preflight failed: %s. No request was created.\n", known)
				return 1
			}
			fmt.Fprintln(stderr, "attachment preflight failed; verify that the exact attachment revision is ready. No request was created.")
			return 1
		}
	}
	if intent.Process.Files, err = checkedFiles(intent.Process); err != nil {
		return writeCheckedFilesError(stderr, err, "create", machineReadable)
	}
	request, err := actions.Create(ctx, profile, token, connection, intent)
	if err != nil {
		if writeCredentialStoreError(stderr, err, machineReadable) {
			return 1
		}
		fmt.Fprintf(stderr, "action request failed: %s\n", remoteDeviceError(err))
		return 1
	}
	view := mapActionRequestView(request, intent)
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, view)
	}
	fmt.Fprintf(stdout, "Approval requested: %s\n", request.ID)
	fmt.Fprintf(stdout, "  %s\n  Expires: %s\n  Execution window: %s\n", intent.Summary, request.ExpiresAt.Local().Format(time.RFC3339), time.Duration(view.ExecutionTTLSeconds)*time.Second)
	for _, file := range view.CheckedFiles {
		fmt.Fprintf(stdout, "  Checked before it runs: %s\n", file.Path)
	}
	if intentUsesTOTP(intent) {
		fmt.Fprintln(stdout, "No code was generated. The approving device supplies codes only for the approved window.")
		fmt.Fprintln(stdout, "Approve the exact request in the c6s app, then wait and execute once with `c6s request wait "+request.ID+" --execute`")
	} else {
		fmt.Fprintln(stdout, "Approve the exact request in the c6s app, then run `c6s request execute "+request.ID+"`")
	}
	return 0
}

func listActionRequests(ctx context.Context, args []string, stdout, stderr io.Writer, profile account.Profile, token string, actions remoteActionService) int {
	state, machineReadable, err := parseRequestListArguments(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	requests, err := actions.List(ctx, profile, token, state)
	if err != nil {
		fmt.Fprintf(stderr, "action request read failed: %s\n", remoteDeviceError(err))
		return 1
	}
	views := make([]actionRequestView, 0, len(requests))
	for _, request := range requests {
		intent, openErr := actions.Open(profile, request)
		if openErr != nil {
			if writeCredentialStoreError(stderr, openErr, machineReadable) {
				return 1
			}
			views = append(views, unreadableActionRequestView(request))
			continue
		}
		views = append(views, mapActionRequestView(request, intent))
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, views)
	}
	if len(views) == 0 {
		fmt.Fprintln(stdout, "No action requests")
		return 0
	}
	for _, view := range views {
		summary := view.Summary
		if view.DetailsUnavailable {
			summary = "(" + view.IssuedAt.Local().Format("2006-01-02 15:04") + ", details not readable on this CLI)"
		}
		fmt.Fprintf(stdout, "%s  %-10s %s\n", view.ID, view.EffectiveState, summary)
	}
	return 0
}

func inspectActionRequest(ctx context.Context, args []string, stdout, stderr io.Writer, profile account.Profile, token string, actions remoteActionService) int {
	requestID, machineReadable, ok := requestIDArguments(args)
	if !ok || !validWaitRequestID(requestID) {
		writeApprovalWaitDiagnostic(stderr, requestJSONRequested(args), inspectDiagnostic("request_wait_invalid_arguments", ""))
		return 2
	}
	request, intent, err := findActionRequest(ctx, profile, token, requestID, actions)
	if err != nil {
		code, _, _ := classifyApprovalReadError(err)
		writeApprovalWaitDiagnostic(stderr, machineReadable, inspectDiagnostic(code, requestID))
		return 1
	}
	view := mapActionRequestView(request, intent)
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, view)
	}
	fmt.Fprintf(stdout, "%s · %s\n", view.Summary, view.EffectiveState)
	fmt.Fprintf(stdout, "Decision: %s\nGrant: %s\nApproval expires: %s\nExecution window: %s\n", view.State, view.GrantState, view.ExpiresAt.Local().Format(time.RFC3339), time.Duration(view.ExecutionTTLSeconds)*time.Second)
	if session := view.OTPSession; session != nil {
		fmt.Fprintf(stdout, "OTP session: %s/%s revision %d\n", actionintent.ItemPath(session.Vault, session.ItemID), session.FieldID, session.Revision)
		return 0
	}
	if share := view.Share; share != nil {
		writeShareTerms(stdout, *share)
		return 0
	}
	if len(view.OrganizationActions) > 0 {
		for _, action := range view.OrganizationActions {
			fmt.Fprintln(stdout, "Organization request: "+action.describe())
		}
		return 0
	}
	if len(view.ItemChanges) > 0 {
		for _, change := range view.ItemChanges {
			fmt.Fprintf(stdout, "Item change (%s): %s to revision %d, %d field(s)\n", change.Op, change.ItemID, change.Revision, len(change.Fields))
		}
		fmt.Fprintln(stdout, "New values remain concealed.")
		return 0
	}
	fmt.Fprintf(stdout, "Executable: %s\n", view.Executable)
	for _, argument := range view.Arguments {
		fmt.Fprintf(stdout, "Argument: %s\n", argument)
	}
	for _, file := range view.CheckedFiles {
		fmt.Fprintf(stdout, "Checked before it runs: %s\n", file.Path)
	}
	for _, reference := range view.SecretBindings {
		use := reference.Use
		if use == "" {
			use = "value"
		}
		fmt.Fprintf(stdout, "Injection (%s): %s/%s revision %d → %s\n", use, actionintent.ItemPath(reference.Vault, reference.ItemID), reference.FieldID, reference.Revision, reference.Environment)
	}
	for _, reference := range view.AttachmentBindings {
		fmt.Fprintf(stdout, "Private file: %s/%s revision %d → %s\n", actionintent.ItemPath(reference.Vault, reference.ItemID), reference.AttachmentID, reference.Revision, reference.Environment)
	}
	fmt.Fprintln(stdout, "Secret values remain concealed.")
	return 0
}

func executeActionRequest(ctx context.Context, args []string, stdout, stderr io.Writer, profile account.Profile, token string, vault connectedRemoteVault, actions remoteActionService) int {
	requestID, machineReadable, ok := requestIDArguments(args)
	if !ok {
		fmt.Fprintln(stderr, "usage: c6s request execute <request-id> [--json]")
		return 2
	}
	request, intent, err := findActionRequest(ctx, profile, token, requestID, actions)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := actionRequestExecutionError(request); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if intent.OTPSession != nil {
		fmt.Fprintln(stderr, "this request is an OTP session; read its current code with `c6s otp get "+requestID+"`")
		return 1
	}
	if intent.Share != nil {
		fmt.Fprintln(stderr, "this request makes a share link; get it with `c6s item share-link "+requestID+"`")
		return 1
	}
	if intent.OrganizationActions != nil {
		fmt.Fprintln(stderr, "this request is for an organization; get its result with `c6s org result "+requestID+"`")
		return 1
	}
	if err = validateNativeProcess(intent.Process); err != nil {
		return nativeProcessFailure(stderr, machineReadable, err)
	}
	if err := confirmCheckedFiles(intent.Process); err != nil {
		return writeCheckedFilesError(stderr, err, "execute", machineReadable)
	}
	if err := actions.CanOpen(profile.ID, requestID); err != nil {
		if !writeCredentialStoreError(stderr, err, machineReadable) {
			fmt.Fprintln(stderr, "this CLI does not hold the key for this request; execute it on the CLI that created it. The grant was not consumed")
		}
		return 1
	}
	grant, err := actions.Grant(ctx, profile, token, requestID)
	if err != nil || !grant.ValidAvailable(requestID, time.Now()) {
		fmt.Fprintln(stderr, "approved one-time grant is unavailable")
		return 1
	}
	// Retain the exact validated token value, not a transport-owned pointer.
	grantToken := *grant.Token
	grant.Token = &grantToken
	downloads := make([]remote.EncryptedAttachment, 0, len(intent.Process.Attachments))
	for _, reference := range intent.Process.Attachments {
		download, downloadErr := vault.DownloadAttachment(ctx, profile, token, reference)
		if downloadErr != nil || download.Context.ItemID != reference.ItemID || download.Context.AttachmentID != reference.AttachmentID ||
			download.Context.Revision != reference.Revision {
			fmt.Fprintln(stderr, "approved attachment preparation failed; the grant was not consumed")
			return 1
		}
		downloads = append(downloads, download)
	}
	if intentUsesTOTP(intent) {
		// The approver's codes follow server time. Read it again after downloads.
		if grant, err = actions.Grant(ctx, profile, token, requestID); err != nil || grant.Token == nil || *grant.Token != grantToken {
			fmt.Fprintln(stderr, "approved one-time grant is unavailable")
			return 1
		}
		if delay := otpSlotDelay(grant, minimumTOTPProcessValidity); delay > 0 {
			if !machineReadable {
				fmt.Fprintf(stderr, "TOTP refresh is near; waiting %.1fs for a fresh code before consuming approval.\n", delay.Seconds())
			}
			if err := sleepApprovalWait(ctx, delay); err != nil {
				fmt.Fprintln(stderr, "fresh TOTP window was not reached before execution timed out")
				return 1
			}
		}
	}
	if !grant.ValidAvailable(requestID, time.Now()) {
		fmt.Fprintln(stderr, "approved one-time grant is unavailable")
		return 1
	}
	consumed, err := actions.Consume(ctx, profile, token, requestID, grantToken)
	if errors.Is(err, remote.ErrGrantConsumed) {
		// The server refuses the whole release, so nothing was handed out.
		fmt.Fprintln(stderr, "the process was not started: an item in this request changed after the approval, or the approval was already used. Make a new request with the item's current revision")
		return 1
	}
	if err != nil || !consumed.MatchesConsumption(requestID, grant) {
		fmt.Fprintln(stderr, "one-time grant consumption was not confirmed; the process was not started; do not retry automatically")
		return 1
	}
	released, err := actions.OpenDelivery(profile, request, intent, consumed)
	// The result is single-use, so its key has no further purpose either way.
	_ = actions.Forget(profile.ID, requestID)
	if err != nil {
		fmt.Fprintln(stderr, "the approved result could not be opened; the process was not started")
		return 1
	}
	bindings, secrets := map[string]string{}, []string{}
	for name, value := range released.Values {
		bindings[name], secrets = value, append(secrets, value)
	}
	for name, code := range released.Codes {
		bindings[name], secrets = code.Code, append(secrets, code.Code)
	}
	fileBindings, fileRedactions, cleanup, err := materializeAttachmentFiles(intent.Process.Attachments, downloads, released.Attachments)
	if err != nil {
		fmt.Fprintln(stderr, "approved attachment could not be materialized; the process was not started")
		return 1
	}
	defer cleanup()
	for name, path := range fileBindings {
		bindings[name] = path
	}
	secrets = append(secrets, fileRedactions...)
	defer func() {
		for name := range bindings {
			bindings[name] = ""
		}
		clear(bindings)
		for index := range secrets {
			secrets[index] = ""
		}
		clear(secrets)
	}()
	suppressOutput := hasShortProtectedInput(secrets)
	processOut, processErr := limitedBuffer{discard: suppressOutput}, limitedBuffer{discard: suppressOutput}
	// Downloads and a wait for a fresh code can take a while, so compare once more.
	if err := confirmCheckedFiles(intent.Process); err != nil {
		fmt.Fprintf(stderr, "%s. The process was not started and got no value, but the one-time grant was consumed. Make a new request\n", err)
		return 1
	}
	processStarted, runErr := runApprovedProcessWithStatus(ctx, intent.Process, bindings, &processOut, &processErr, approvedProcessTerminationGrace)
	redactedOut, redactedErr := redactOutput(processOut.Bytes(), secrets), redactOutput(processErr.Bytes(), secrets)
	suppressionReason := ""
	if suppressOutput {
		suppressionReason = "short_protected_input"
	}
	if machineReadable {
		exitCode := 0
		switch {
		case errors.Is(runErr, context.Canceled):
			exitCode = 130
		case errors.Is(runErr, context.DeadlineExceeded):
			exitCode = 124
		case runErr != nil:
			exitCode = 1
			var exitError *exec.ExitError
			if errors.As(runErr, &exitError) {
				exitCode = exitError.ExitCode()
			}
		}
		return encodeDeviceResult(stdout, stderr, map[string]any{"requestId": requestID, "state": "approved", "grantState": "consumed", "effectiveState": "executed", "grantConsumed": true, "processStarted": processStarted, "exitCode": exitCode, "stdout": string(redactedOut), "stderr": string(redactedErr), "outputTruncated": processOut.truncated || processErr.truncated, "outputSuppressed": suppressOutput, "outputSuppressionReason": suppressionReason})
	}
	if suppressOutput {
		fmt.Fprintln(stderr, "Child output was suppressed to protect short approved inputs. The one-time grant was consumed; do not retry automatically.")
	}
	_, _ = stdout.Write(redactedOut)
	_, _ = stderr.Write(redactedErr)
	if processOut.truncated || processErr.truncated {
		fmt.Fprintln(stderr, "process output was truncated")
	}
	if runErr != nil {
		if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
			fmt.Fprintln(stderr, "approved process was interrupted; temporary secret material was removed")
			return 130
		}
		fmt.Fprintln(stderr, "approved process exited unsuccessfully")
		return 1
	}
	return 0
}

func endActionRequest(ctx context.Context, args []string, stdout, stderr io.Writer, profile account.Profile, token string, actions remoteActionService) int {
	requestID, machineReadable, ok := requestIDArguments(args)
	if !ok || !validWaitRequestID(requestID) {
		fmt.Fprintln(stderr, "usage: c6s request end <request-id> [--json]")
		return 2
	}
	if err := actions.End(ctx, profile, token, requestID); err != nil {
		if !writeCredentialStoreError(stderr, err, machineReadable) {
			fmt.Fprintf(stderr, "ending the request was not confirmed: %s\n", remoteDeviceError(err))
		}
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, map[string]any{"requestId": requestID, "ended": true})
	}
	fmt.Fprintf(stdout, "Ended: %s\n", requestID)
	return 0
}

func materializeAttachmentFiles(references []actionintent.AttachmentReference, downloads []remote.EncryptedAttachment, keys map[string]sealedresult.AttachmentKey) (map[string]string, []string, func(), error) {
	if len(references) == 0 {
		return map[string]string{}, nil, func() {}, nil
	}
	if len(references) != len(downloads) {
		return nil, nil, func() {}, errors.New("approved attachment set is incomplete")
	}
	directory, err := privatefile.TempDir("c6s-run-")
	if err != nil {
		return nil, nil, func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(directory) }
	if err := os.Chmod(directory, 0o700); err != nil {
		cleanup()
		return nil, nil, func() {}, err
	}
	bindings := make(map[string]string, len(references))
	redactions := make([]string, 0, len(references))
	for index, reference := range references {
		key, download := keys[reference.Environment], downloads[index]
		plaintext, err := attachmentcrypto.OpenApproved(key.ContentKey, key.PlaintextLength, key.PlaintextSHA256, download.Ciphertext, download.CiphertextSHA256, download.Context)
		if err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
		path := filepath.Join(directory, fmt.Sprintf("attachment-%d", index+1))
		file, err := privatefile.OpenPrivate(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err == nil {
			_, err = file.Write(plaintext)
		}
		if err == nil {
			err = file.Sync()
		}
		closeErr := error(nil)
		if file != nil {
			closeErr = file.Close()
		}
		if err != nil || closeErr != nil {
			clear(plaintext)
			cleanup()
			return nil, nil, func() {}, errors.New("write approved private file")
		}
		bindings[reference.Environment] = path
		if len(plaintext) > 0 {
			limit := len(plaintext)
			if limit > maximumProcessOutput {
				limit = maximumProcessOutput
			}
			redactions = append(redactions, string(plaintext[:limit]))
		}
		clear(plaintext)
	}
	return bindings, redactions, cleanup, nil
}

func parseActionIntent(args []string) (actionintent.Intent, bool, error) {
	return parseActionIntentWithDefaults(args, requestsettings.Builtin())
}

func parseActionIntentWithDefaults(args []string, defaults requestsettings.Defaults) (actionintent.Intent, bool, error) {
	intent := actionintent.Intent{SchemaVersion: 5, ApprovalTTLSeconds: int64(defaults.ApprovalTTL / time.Second), ExecutionTTLSeconds: int64(defaults.ExecutionTTL / time.Second), Process: actionintent.Process{Arguments: []string{}, Secrets: []actionintent.SecretReference{}}}
	timingOptions := map[string]bool{}
	machineReadable := false
	separator := -1
	for index, argument := range args {
		if argument == "--" {
			separator = index
			break
		}
	}
	if separator < 0 || separator+1 >= len(args) {
		return intent, false, errors.New("usage: c6s request create --summary <text> (--inject <item>:<field>:<revision>:<ENV> | --inject-file <item>:<attachment>:<revision>:<ENV>) [--json] -- <absolute-executable> [args...]")
	}
	for index := 0; index < separator; index++ {
		switch args[index] {
		case "--json":
			machineReadable = true
		case "--approval-ttl", "--execution-ttl":
			if index+1 >= separator || timingOptions[args[index]] {
				return intent, false, errors.New("timing option requires one duration")
			}
			option := args[index]
			timingOptions[option] = true
			index++
			duration, err := requestsettings.Parse(args[index])
			if err != nil {
				return intent, false, err
			}
			if option == "--approval-ttl" {
				intent.ApprovalTTLSeconds = int64(duration / time.Second)
			} else {
				intent.ExecutionTTLSeconds = int64(duration / time.Second)
			}
		case "--summary", "--cwd", "--inject", "--inject-totp", "--inject-file":
			if index+1 >= separator {
				return intent, false, errors.New("action request option is missing its value")
			}
			value := args[index+1]
			index++
			switch args[index-1] {
			case "--summary":
				intent.Summary = value
			case "--cwd":
				intent.Process.WorkingDirectory = value
			case "--inject", "--inject-totp":
				use := ""
				if args[index-1] == "--inject-totp" {
					use = "totp"
				}
				reference, err := parseSecretReference(value, use)
				if err != nil {
					return intent, false, err
				}
				intent.Process.Secrets = append(intent.Process.Secrets, reference)
			case "--inject-file":
				reference, err := parseAttachmentReference(value)
				if err != nil {
					return intent, false, err
				}
				intent.Process.Attachments = append(intent.Process.Attachments, reference)
			}
		default:
			return intent, false, fmt.Errorf("unknown action request option: %s", args[index])
		}
	}
	intent.Process.Executable = args[separator+1]
	intent.Process.Arguments = append([]string{}, args[separator+2:]...)
	for index := range intent.Process.Secrets {
		if intent.Process.Secrets[index].Use == "" {
			intent.Process.Secrets[index].Use = "value"
		}
	}
	if err := actionintent.Validate(intent); err != nil {
		return intent, false, errors.New("action intent is invalid; use an absolute executable and valid injection references")
	}
	return intent, machineReadable, nil
}

func parseAttachmentReference(value string) (actionintent.AttachmentReference, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 4 {
		return actionintent.AttachmentReference{}, errors.New("file injection must be <item>:<attachment-id>:<revision>:<ENV>")
	}
	vault, itemID, ok := actionintent.ParseItemPath(parts[0])
	if !ok {
		return actionintent.AttachmentReference{}, errors.New(organizationItemMessage)
	}
	revision, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil {
		return actionintent.AttachmentReference{}, errors.New("file injection revision is invalid")
	}
	return actionintent.AttachmentReference{Vault: vault, ItemID: itemID, AttachmentID: parts[1], Revision: revision, Environment: parts[3]}, nil
}

const organizationItemMessage = "an organization's item is <organization-id>/<vault-id>/<item-id>, as `c6s item list --remote --vault <vault>` prints it"

const personalPathMessage = "this is the Personal organization; name its items by the item ID alone"

func parseSecretReference(value, use string) (actionintent.SecretReference, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 4 {
		return actionintent.SecretReference{}, errors.New("injection must be <item>:<field-id>:<revision>:<ENV>")
	}
	vault, itemID, ok := actionintent.ParseItemPath(parts[0])
	if !ok {
		return actionintent.SecretReference{}, errors.New(organizationItemMessage)
	}
	revision, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil {
		return actionintent.SecretReference{}, errors.New("injection revision is invalid")
	}
	return actionintent.SecretReference{Vault: vault, ItemID: itemID, FieldID: parts[1], Revision: revision, Environment: parts[3], Use: use}, nil
}

func parseRequestListArguments(args []string) (string, bool, error) {
	state, machineReadable := "", false
	for index := 0; index < len(args); index++ {
		switch args[index] {
		case "--json":
			machineReadable = true
		case "--state":
			if index+1 >= len(args) {
				return "", false, errors.New("usage: c6s request list [--state <state>] [--json]")
			}
			state, index = args[index+1], index+1
		default:
			return "", false, errors.New("usage: c6s request list [--state <state>] [--json]")
		}
	}
	if state != "" && state != "pending" && state != "approved" && state != "rejected" && state != "expired" {
		return "", false, errors.New("request state is invalid")
	}
	return state, machineReadable, nil
}

func requestIDArguments(args []string) (string, bool, bool) {
	if len(args) == 1 {
		return args[0], false, true
	}
	if len(args) == 2 && args[1] == "--json" {
		return args[0], true, true
	}
	return "", false, false
}

func findActionRequest(ctx context.Context, profile account.Profile, token, id string, actions actionRequestReader) (remote.ActionRequest, actionintent.Intent, error) {
	requests, err := actions.List(ctx, profile, token, "")
	if err != nil {
		return remote.ActionRequest{}, actionintent.Intent{}, &actionRequestReadError{cause: err}
	}
	for _, request := range requests {
		if request.ID == id {
			intent, err := actions.Open(profile, request)
			if err != nil {
				return remote.ActionRequest{}, actionintent.Intent{}, &actionRequestReadError{cause: err, verification: true}
			}
			return request, intent, nil
		}
	}
	return remote.ActionRequest{}, actionintent.Intent{}, errActionRequestNotFound
}

func mapActionRequestView(request remote.ActionRequest, intent actionintent.Intent) actionRequestView {
	executionTTL := request.ExecutionTTLSeconds
	if executionTTL == 0 {
		executionTTL = 120
	}
	view := actionRequestView{ID: request.ID, State: request.State, GrantState: request.GrantState,
		EffectiveState: effectiveActionRequestState(request), Summary: intent.Summary, Executable: intent.Process.Executable,
		Arguments: intent.Process.Arguments, SecretBindings: intent.Process.Secrets,
		AttachmentBindings: intent.Process.Attachments, CheckedFiles: intent.Process.Files, IssuedAt: request.IssuedAt, ExpiresAt: request.ExpiresAt,
		ApprovalTTLSeconds: int64(request.ExpiresAt.Sub(request.IssuedAt) / time.Second), ExecutionTTLSeconds: executionTTL, OTPSession: intent.OTPSession, ItemChanges: mapItemChanges(intent.Changes), Share: intent.Share,
		OrganizationActions: mapOrganizationActions(intent.OrganizationActions)}
	if intent.OTPSession != nil || intent.Changes != nil || intent.Share != nil || intent.OrganizationActions != nil {
		view.Arguments, view.SecretBindings = []string{}, []actionintent.SecretReference{}
		if view.EffectiveState == "executable" {
			view.EffectiveState = "active"
		}
	}
	return view
}

// unreadableActionRequestView never says executable: this CLI cannot run what it cannot read.
func unreadableActionRequestView(request remote.ActionRequest) actionRequestView {
	view := mapActionRequestView(request, actionintent.Intent{})
	view.Arguments, view.SecretBindings, view.DetailsUnavailable = []string{}, []actionintent.SecretReference{}, true
	if view.EffectiveState == "executable" {
		view.EffectiveState = "approved"
	}
	return view
}

func effectiveActionRequestState(request remote.ActionRequest) string {
	if request.State != "approved" {
		return request.State
	}
	switch request.GrantState {
	case "available":
		return "executable"
	case "consumed":
		return "executed"
	case "expired":
		return "expired"
	default:
		return "approved"
	}
}

func actionRequestExecutionError(request remote.ActionRequest) error {
	if request.State != "approved" {
		return errors.New("action request is not approved")
	}
	switch request.GrantState {
	case "available":
		return nil
	case "consumed":
		return errors.New("approved one-time grant was already consumed")
	case "expired":
		return errors.New("approved one-time grant has expired")
	default:
		return errors.New("approved one-time grant is unavailable")
	}
}

// referencedVaults lists each organization's vault that the process takes a value from.
func referencedVaults(intent actionintent.Intent) []actionintent.VaultReference {
	var vaults []actionintent.VaultReference
	for _, reference := range intent.Process.Secrets {
		if reference.Vault != nil && !slices.Contains(vaults, *reference.Vault) {
			vaults = append(vaults, *reference.Vault)
		}
	}
	return vaults
}

// referencedItems names the items of one vault, where nil is the Personal one.
func referencedItems(intent actionintent.Intent, vault *actionintent.VaultReference) []string {
	var items []string
	for _, reference := range intent.Process.Secrets {
		if sameVault(reference.Vault, vault) {
			items = append(items, reference.ItemID)
		}
	}
	return items
}

func sameVault(a, b *actionintent.VaultReference) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// checkSecretReferences checks the references to one vault, where nil is the Personal one,
// against its items. It uses field metadata only. Whether a value is empty or an
// OTP setup is valid is visible to the approving device, not to this CLI.
func checkSecretReferences(intent actionintent.Intent, vault *actionintent.VaultReference, items []typedvault.ItemMetadata) error {
	for _, reference := range intent.Process.Secrets {
		if !sameVault(reference.Vault, vault) {
			continue
		}
		code := "request_item_revision_unavailable"
		for _, item := range items {
			if item.ID != reference.ItemID || item.Revision != reference.Revision {
				continue
			}
			code = "request_field_unavailable"
			for _, field := range item.Fields {
				if field.ID != reference.FieldID {
					continue
				}
				code = ""
				if reference.Use == "totp" {
					if !eligibleOTPField(field) {
						code = "request_input_use_invalid"
					}
				} else if field.Kind == "totp_seed" {
					code = "request_input_use_invalid"
				} else if field.AgentPolicy != "reference_only" && field.AgentPolicy != "approved_injection" {
					// Any other stored policy is a block; the owner lifts it in an app.
					code = "request_input_policy_denied"
				}
			}
		}
		if code != "" {
			return actionintent.NewInputError(code, reference)
		}
	}
	return nil
}

func eligibleOTPField(field typedvault.FieldMetadata) bool {
	return field.Kind == "totp_seed" && field.Sensitivity == "secret" && field.AgentPolicy == "never_agent"
}

func writeRequestInputError(stderr io.Writer, err error, operation string, machine bool) int {
	var input *actionintent.InputError
	if !errors.As(err, &input) {
		fmt.Fprintln(stderr, "request input validation failed; no grant was consumed or process started")
		return 1
	}
	diagnostic := *input
	diagnostic.Operation = operation
	if machine {
		_ = json.NewEncoder(stderr).Encode(diagnostic)
	} else {
		fmt.Fprintf(stderr, "%s: %s\n", diagnostic.Code, diagnostic.Message)
		if r := diagnostic.Reference; r != nil {
			fmt.Fprintf(stderr, "Reference: %s/%s revision %d -> %s (%s)\n", r.ItemID, r.FieldID, r.Revision, r.Environment, r.Use)
		}
		fmt.Fprintln(stderr, "No grant was consumed and no process was started. Values remain concealed.")
	}
	return 1
}

func hasShortProtectedInput(values []string) bool {
	for _, value := range values {
		if len(value) > 0 && len(value) < 4 {
			return true
		}
	}
	return false
}

func intentUsesTOTP(intent actionintent.Intent) bool {
	for _, reference := range intent.Process.Secrets {
		if reference.Use == "totp" {
			return true
		}
	}
	return false
}

// otpSlotDelay compares two server times, so a wrong local clock cannot matter.
func otpSlotDelay(grant remote.OneTimeGrant, minimumValidity time.Duration) time.Duration {
	if grant.ServerTime == nil || grant.OTPSlotEndsAt == nil {
		return 0
	}
	remaining := grant.OTPSlotEndsAt.Sub(*grant.ServerTime)
	if remaining >= minimumValidity || remaining < 0 {
		return 0
	}
	return remaining + 50*time.Millisecond
}

func replaceEnvironment(base []string, replacements map[string]string) []string {
	result := make([]string, 0, len(base)+len(replacements))
	replacedNames := make(map[string]bool, len(replacements))
	for name := range replacements {
		replacedNames[environmentKey(name)] = true
	}
	for _, entry := range base {
		name, _, _ := strings.Cut(entry, "=")
		if !replacedNames[environmentKey(name)] {
			result = append(result, entry)
		}
	}
	names := make([]string, 0, len(replacements))
	for name := range replacements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		result = append(result, name+"="+replacements[name])
	}
	return result
}

func environmentKey(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(name)
	}
	return name
}

func nativeProcessFailure(stderr io.Writer, machine bool, err error) int {
	if machine {
		_ = json.NewEncoder(stderr).Encode(map[string]any{"code": "native_process_unsupported", "message": err.Error(), "grantConsumed": false, "processStarted": false})
	} else {
		fmt.Fprintln(stderr, err)
	}
	return 1
}

func redactOutput(input []byte, secrets []string) []byte {
	result := append([]byte(nil), input...)
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		result = bytes.ReplaceAll(result, []byte(secret), []byte("[REDACTED]"))
	}
	return result
}

type limitedBuffer struct {
	value     bytes.Buffer
	truncated bool
	discard   bool
}

func (b *limitedBuffer) Write(value []byte) (int, error) {
	original := len(value)
	if b.discard {
		return original, nil
	}
	remaining := maximumProcessOutput - b.value.Len()
	if remaining <= 0 {
		b.truncated = true
		return original, nil
	}
	if len(value) > remaining {
		value, b.truncated = value[:remaining], true
	}
	_, _ = b.value.Write(value)
	return original, nil
}

func (b *limitedBuffer) Bytes() []byte { return b.value.Bytes() }
