package command

import (
	"context"
	"errors"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
)

// requestFailure has a message that is safe and complete as it is.
type requestFailure struct{ message string }

func (e *requestFailure) Error() string { return e.message }

// releaseMessages says what each end of a request means for what was asked. A
// wrongKind refuses a request of another command.
type releaseMessages struct{ wrongKind, rejected, expired, collected, noKey, lost string }

// collectRelease uses the approval's one release, so it checks everything it can first.
func collectRelease(ctx context.Context, requestID string, profile account.Profile, token string, actions remoteActionService, describe func(actionintent.Intent) releaseMessages) (actionintent.Intent, remote.ReleasedResult, error) {
	failed := func(err error) (actionintent.Intent, remote.ReleasedResult, error) {
		return actionintent.Intent{}, remote.ReleasedResult{}, err
	}
	fail := func(message string) (actionintent.Intent, remote.ReleasedResult, error) {
		return failed(&requestFailure{message})
	}
	request, intent, err := findActionRequest(ctx, profile, token, requestID, actions)
	if errors.Is(err, errActionRequestNotFound) {
		return fail("the request was not found in this profile's recent history")
	}
	if err != nil {
		return failed(err)
	}
	messages := describe(intent)
	switch {
	case messages.wrongKind != "":
		return fail(messages.wrongKind)
	case request.State == "pending":
		return fail("the request is not approved yet; wait with `c6s request wait " + requestID + "`")
	case request.State == "rejected":
		return fail(messages.rejected)
	case request.State == "approved" && request.GrantState == "consumed":
		return fail(messages.collected)
	case request.State != "approved" || request.GrantState != "available":
		return fail(messages.expired)
	}
	if err := actions.CanOpen(profile.ID, requestID); errors.Is(err, remote.ErrRequestKeyUnavailable) {
		return fail(messages.noKey)
	} else if err != nil {
		return failed(err)
	}
	grant, err := actions.Grant(ctx, profile, token, requestID)
	if err != nil {
		return failed(err)
	}
	if !grant.ValidAvailable(requestID, time.Now()) {
		return fail(messages.expired)
	}
	consumed, err := actions.Consume(ctx, profile, token, requestID, *grant.Token)
	if err != nil || !consumed.MatchesConsumption(requestID, grant) {
		return fail(messages.lost)
	}
	released, err := actions.OpenDelivery(profile, request, intent, consumed)
	_ = actions.Forget(profile.ID, requestID)
	if err != nil {
		return fail(messages.lost)
	}
	return intent, released, nil
}
