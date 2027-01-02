package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/keystore"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

const (
	itemShareUsage     = "usage: c6s item share <item-id> --email <address> [--email <address>]... [--field <label-or-id>]... [--views <1-100|unlimited>] [--expires-in <5m-30d>] [--summary <text>] [--approval-ttl <duration>] [--no-wait] [--json]"
	itemShareLinkUsage = "usage: c6s item share-link <request-id> [--json]"

	// How long an approved link waits to be collected. It does not limit the share.
	shareLinkWindow = time.Hour
)

var errShareUsage = errors.New("invalid share arguments")

type itemShareOptions struct {
	item, summary string
	fields        []string
	share         actionintent.Share
	approval      time.Duration
	noWait        bool
}

type itemShareResult struct {
	RequestID string             `json:"requestId"`
	State     string             `json:"state"`
	Share     actionintent.Share `json:"share"`
	Link      string             `json:"link,omitempty"`
}

type itemShareRuntime struct {
	profiles *account.FileStore
	tokens   deviceidentity.Store
	vault    connectedRemoteVault
	actions  remoteActionService
	defaults requestsettings.Defaults
	wait     approvalWaitRuntime
}

func newItemShareRuntime(channel releasechannel.Channel, selector string, profilePath func(releasechannel.Channel) (string, error)) (itemShareRuntime, error) {
	accountPath, err := profilePath(channel)
	if err != nil {
		return itemShareRuntime{}, errors.New("account configuration is unavailable")
	}
	defaults, err := requestsettings.Read(requestsettings.Path(accountPath))
	if err != nil {
		return itemShareRuntime{}, err
	}
	profiles := account.NewFileStore(accountPath)
	profiles.Select(selector)
	vault := newRemoteVault(channel, profiles)
	return itemShareRuntime{
		profiles: profiles, tokens: account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService()), vault: vault,
		actions:  remote.NewActionService(keystore.NewRemoteStateStore(channel), keystore.NewRemoteVaultStore(channel)).WithVault(vault),
		defaults: defaults, wait: defaultApprovalWaitRuntime(),
	}, nil
}

func isItemShare(args []string) bool {
	return len(args) > 0 && (args[0] == "share" || args[0] == "share-link")
}

// checkItemShareArguments runs before any account state is read.
func checkItemShareArguments(args []string) error {
	_, args = takeFlag(args, "--json")
	_, args = takeFlag(args, "--remote")
	if args[0] == "share-link" {
		if len(args) != 2 || !validWaitRequestID(args[1]) {
			return errors.New(itemShareLinkUsage)
		}
		return nil
	}
	_, err := parseItemShare(args[1:], requestsettings.DefaultTTL)
	return err
}

// The defaults are those of the app: every field, one view, one day.
func parseItemShare(args []string, approval time.Duration) (itemShareOptions, error) {
	views := int64(1)
	o := itemShareOptions{approval: approval, share: actionintent.Share{MaxViews: &views, LifetimeSeconds: 86400}}
	usage := errors.New(itemShareUsage)
	if len(args) == 0 || !hostedItemID(args[0]) {
		return o, usage
	}
	o.item = args[0]
	seen := map[string]bool{}
	for index := 1; index < len(args); index++ {
		flag := args[index]
		if seen[flag] && flag != "--email" && flag != "--field" {
			return o, usage
		}
		seen[flag] = true
		if flag == "--no-wait" {
			o.noWait = true
			continue
		}
		index++
		if index == len(args) || args[index] == "" {
			return o, usage
		}
		value := args[index]
		var err error
		switch flag {
		case "--email":
			address := strings.ToLower(strings.TrimSpace(value))
			if !actionintent.ValidShareRecipient(address) {
				return o, errors.New("--email needs one plain address, such as person@example.com; repeat it for more people")
			}
			o.share.Recipients = append(o.share.Recipients, address)
		case "--field":
			o.fields = append(o.fields, value)
		case "--views":
			if value == "unlimited" {
				o.share.MaxViews = nil
			} else if views, err = strconv.ParseInt(value, 10, 64); err != nil || views < 1 || views > 100 {
				return o, errors.New("--views must be 1 to 100, or unlimited")
			}
		case "--expires-in":
			lifetime, ok := parseShareLifetime(value)
			if !ok {
				return o, errors.New("--expires-in must be between 5m and 30d, such as 1h or 7d")
			}
			o.share.LifetimeSeconds = int64(lifetime / time.Second)
		case "--summary":
			o.summary = value
			if strings.TrimSpace(value) == "" || len(value) > 256 {
				return o, errors.New("--summary must be 1 to 256 bytes")
			}
		case "--approval-ttl":
			if o.approval, err = requestsettings.Parse(value); err != nil {
				return o, fmt.Errorf("--approval-ttl: %w", err)
			}
		default:
			return o, usage
		}
	}
	slices.Sort(o.share.Recipients)
	o.share.Recipients = slices.Compact(o.share.Recipients)
	if len(o.share.Recipients) == 0 {
		return o, errors.New("name at least one recipient with --email; only that mailbox can open the link")
	}
	if len(o.share.Recipients) > 10 {
		return o, errors.New("one share has at most 10 recipients")
	}
	return o, nil
}

func parseShareLifetime(value string) (time.Duration, bool) {
	var lifetime time.Duration
	if days, found := strings.CutSuffix(value, "d"); found {
		count, err := strconv.ParseUint(days, 10, 8)
		if err != nil {
			return 0, false
		}
		lifetime = time.Duration(count) * 24 * time.Hour
	} else {
		var err error
		if lifetime, err = time.ParseDuration(value); err != nil {
			return 0, false
		}
	}
	return lifetime, lifetime >= 5*time.Minute && lifetime <= 30*24*time.Hour && lifetime%time.Second == 0
}

// run expects arguments that checkItemShareArguments accepted.
func (r itemShareRuntime) run(args []string, stdout, stderr io.Writer) int {
	machine, args := takeFlag(args, "--json")
	_, args = takeFlag(args, "--remote")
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
			fmt.Fprintf(stderr, "item share failed: %s\n", itemShareError(err))
		}
		return 1
	}
	var result itemShareResult
	if args[0] == "share" {
		options, err := parseItemShare(args[1:], r.defaults.ApprovalTTL)
		if err != nil {
			return fail(err)
		}
		ctx, cancel := context.WithTimeout(root, 2*time.Minute)
		defer cancel()
		request, intent, err := r.request(ctx, options, profile, token)
		if err != nil {
			return fail(err)
		}
		result = itemShareResult{RequestID: request.ID, State: "pending", Share: *intent.Share}
		if options.noWait {
			if machine {
				return encodeDeviceResult(stdout, stderr, result)
			}
			fmt.Fprintf(stdout, "Approval requested: %s\n", request.ID)
			writeShareTerms(stdout, result.Share)
			fmt.Fprintf(stdout, "Approve it on your iPhone, then get the link with `c6s item share-link %s`.\n", request.ID)
			return 0
		}
		if !machine {
			fmt.Fprintf(stderr, "Waiting for approval on your iPhone: %s\nIf this stops, get the link later with `c6s item share-link %s`.\n", request.ID, request.ID)
		}
		waiting, cancelWait := context.WithTimeout(root, options.approval)
		defer cancelWait()
		if _, _, diagnostic := awaitActionDecision(waiting, request.ID, profile, token, r.actions, r.wait); diagnostic != nil {
			writeApprovalWaitDiagnostic(stderr, machine, diagnostic)
			return 1
		}
	} else {
		result.RequestID = args[1]
	}
	ctx, cancel := context.WithTimeout(root, time.Minute)
	defer cancel()
	share, link, err := r.collect(ctx, result.RequestID, profile, token)
	if err != nil {
		return fail(err)
	}
	result.State, result.Share, result.Link = "approved", share, link
	if machine {
		return encodeDeviceResult(stdout, stderr, result)
	}
	fmt.Fprintf(stderr, "Send this link yourself; c6s has not sent it. Only %s can open it, with an emailed code.\n", strings.Join(share.Recipients, ", "))
	if _, err := fmt.Fprintln(stdout, link); err != nil {
		return 1
	}
	return 0
}

func (r itemShareRuntime) request(ctx context.Context, o itemShareOptions, profile account.Profile, token string) (remote.ActionRequest, actionintent.Intent, error) {
	fail := func(err error) (remote.ActionRequest, actionintent.Intent, error) {
		return remote.ActionRequest{}, actionintent.Intent{}, err
	}
	connection, err := r.vault.Status(profile.ID)
	if err != nil {
		return fail(err)
	}
	if !connection.Connected {
		return fail(remote.ErrNotRegistered)
	}
	items, err := r.vault.ItemMetadata(ctx, profile, token, []string{o.item})
	if err != nil {
		return fail(err)
	}
	index := slices.IndexFunc(items, func(item typedvault.ItemMetadata) bool { return item.ID == o.item })
	if index < 0 {
		return fail(&requestFailure{"the item was not found in this profile's vault"})
	}
	item, share := items[index], o.share
	share.ItemID, share.Revision = item.ID, item.Revision
	for _, selector := range o.fields {
		var matches []string
		for _, field := range item.Fields {
			if !field.Group && (field.ID == selector || strings.EqualFold(field.Label, selector)) {
				matches = append(matches, field.ID)
			}
		}
		if len(matches) != 1 {
			return fail(&requestFailure{"--field must name exactly one field; see `c6s item inspect " + item.ID + " --remote` and use its ID"})
		}
		if !slices.Contains(share.FieldIDs, matches[0]) {
			share.FieldIDs = append(share.FieldIDs, matches[0])
		}
	}
	summary := o.summary
	if summary == "" {
		summary = "Share a copy of " + item.Title
		if len(summary) > 256 {
			summary = "Share a copy of an item"
		}
	}
	intent := actionintent.Intent{SchemaVersion: 7, Summary: summary, Share: &share,
		ApprovalTTLSeconds: int64(o.approval / time.Second), ExecutionTTLSeconds: int64(shareLinkWindow / time.Second)}
	if actionintent.Validate(intent) != nil {
		return fail(errShareUsage)
	}
	request, err := r.actions.Create(ctx, profile, token, connection, intent)
	return request, intent, err
}

func (r itemShareRuntime) collect(ctx context.Context, requestID string, profile account.Profile, token string) (actionintent.Share, string, error) {
	const lost = "the link could not be collected; stop this share in the c6s app under Shared copies and ask for a new one"
	intent, released, err := collectRelease(ctx, requestID, profile, token, r.actions, func(intent actionintent.Intent) releaseMessages {
		if intent.Share == nil {
			return releaseMessages{wrongKind: "this request does not make a share link"}
		}
		return releaseMessages{
			rejected:  "the owner rejected this request; no share was made",
			expired:   "this request expired; ask for a new one",
			collected: "this link was already collected and cannot be shown again; ask for a new one if it is lost",
			noKey:     "this CLI does not hold the key for this link; get it on the CLI that asked for it",
			lost:      lost,
		}
	})
	if err != nil {
		return actionintent.Share{}, "", err
	}
	link := released.Values[actionintent.ShareLinkName]
	if !actionintent.ValidShareLink(link) {
		return actionintent.Share{}, "", &requestFailure{lost}
	}
	return *intent.Share, link, nil
}

func itemShareError(err error) string {
	var known *requestFailure
	var rejected *remote.Rejection
	switch {
	case errors.As(err, &known):
		return known.message
	case errors.Is(err, errShareUsage):
		return itemShareUsage
	case errors.Is(err, remote.ErrGrantConsumed), errors.Is(err, remote.ErrRequestRejected):
		return "this request has ended, or the item changed after approval; ask for a new one"
	case errors.As(err, &rejected) && rejected.StatusCode == http.StatusConflict:
		return "the server refused the request; try again"
	}
	return remoteDeviceError(err)
}

func writeShareTerms(out io.Writer, share actionintent.Share) {
	fields := "every field"
	if share.FieldIDs != nil {
		fields = strings.Join(share.FieldIDs, ", ")
	}
	views := "no limit"
	if share.MaxViews != nil {
		views = strconv.FormatInt(*share.MaxViews, 10)
	}
	fmt.Fprintf(out, "Share: %s revision %d\n  Fields: %s\n  Recipients: %s\n  Views: %s\n  Expires: %s after approval\n",
		share.ItemID, share.Revision, fields, strings.Join(share.Recipients, ", "), views, time.Duration(share.LifetimeSeconds)*time.Second)
}
