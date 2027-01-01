package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/remote"
)

type organizationReader interface {
	List(context.Context, account.Profile, string) ([]remote.OrganizationSummary, error)
	Members(context.Context, account.Profile, string, string) ([]remote.OrganizationMembership, error)
}

type organizationOptions struct {
	organizationID string
	jsonOutput     bool
}

var organizationIDPattern = regexp.MustCompile(`^org_[0-9A-HJKMNP-TV-Z]{26}$`)

func parseOrganizationOptions(args []string) (organizationOptions, error) {
	var options organizationOptions
	if len(args) > 0 && args[len(args)-1] == "--json" {
		options.jsonOutput = true
		args = args[:len(args)-1]
	}
	if len(args) == 1 && args[0] == "list" {
		return options, nil
	}
	if len(args) == 3 && args[0] == "members" && args[1] == "list" && organizationIDPattern.MatchString(args[2]) {
		options.organizationID = args[2]
		return options, nil
	}
	return options, errors.New("usage: c6s org list [--json] or c6s org members list <organization-id> [--json]")
}

func runOrganization(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service organizationReader) int {
	options, err := parseOrganizationOptions(args)
	if err != nil {
		writeAuthenticationError(stderr, containsArgument(args, "--json"), "invalid_arguments", err.Error())
		return 2
	}
	parent, stop := processcontrol.NotifyContext(context.Background())
	defer stop()
	return readOrganization(parent, options, stdout, stderr, profiles, tokens, service)
}

func readOrganization(parent context.Context, options organizationOptions, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service organizationReader) int {
	if err := parent.Err(); err != nil {
		return writeOrganizationReadError(stderr, options.jsonOutput, err)
	}
	profile, credential, err := loadAuthenticatedProfile(profiles, tokens)
	if parent.Err() != nil {
		return writeOrganizationReadError(stderr, options.jsonOutput, parent.Err())
	}
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, options.jsonOutput)
		return 1
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	if options.organizationID == "" {
		items, err := service.List(ctx, profile, string(credential))
		if ctx.Err() != nil {
			return writeOrganizationReadError(stderr, options.jsonOutput, ctx.Err())
		}
		if err != nil {
			return writeOrganizationReadError(stderr, options.jsonOutput, err)
		}
		if options.jsonOutput {
			return encodeOrganizationResult(stdout, stderr, map[string]any{"items": items})
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(stdout, "%s\t%s\t%s\t%q\tcreated=%s\tupdated=%s\n", item.ID, item.Kind, item.Role, item.Name, item.CreatedAt.UTC().Format(time.RFC3339Nano), item.UpdatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
				return writeOrganizationOutputError(stderr, false)
			}
		}
		return 0
	}
	items, err := service.Members(ctx, profile, string(credential), options.organizationID)
	if ctx.Err() != nil {
		return writeOrganizationReadError(stderr, options.jsonOutput, ctx.Err())
	}
	if err != nil {
		return writeOrganizationReadError(stderr, options.jsonOutput, err)
	}
	if options.jsonOutput {
		return encodeOrganizationResult(stdout, stderr, map[string]any{"items": items})
	}
	for _, item := range items {
		if _, err := fmt.Fprintf(stdout, "%s\t%s\t%s\tcreated=%s\tupdated=%s\n", item.OrganizationID, item.UserID, item.Role, item.CreatedAt.UTC().Format(time.RFC3339Nano), item.UpdatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
			return writeOrganizationOutputError(stderr, false)
		}
	}
	return 0
}

func encodeOrganizationResult(stdout, stderr io.Writer, value any) int {
	if json.NewEncoder(stdout).Encode(value) != nil {
		return writeOrganizationOutputError(stderr, true)
	}
	return 0
}

func writeOrganizationOutputError(stderr io.Writer, machineReadable bool) int {
	writeAuthenticationError(stderr, machineReadable, "output_unavailable", "organization metadata could not be written")
	return 1
}

func writeOrganizationReadError(stderr io.Writer, machineReadable bool, err error) int {
	code, message := "organization_read_failed", "organization metadata could not be verified; check access and retry"
	var rejection *remote.Rejection
	switch {
	case errors.Is(err, context.Canceled):
		code, message = "organization_read_canceled", "organization metadata read canceled"
	case errors.Is(err, remote.ErrSessionExpired):
		code, message = "session_ended", "session ended; run `c6s login` again"
	case errors.Is(err, remote.ErrOrganizationListOverflow):
		code, message = "invalid_organization_response", "the response exceeds the 100-organization limit for c6s org list"
	case errors.Is(err, remote.ErrInvalidResponse):
		code, message = "invalid_organization_response", "the server returned invalid organization metadata"
	case errors.As(err, &rejection) && (rejection.StatusCode == 403 || rejection.StatusCode == 404):
		code, message = "organization_unavailable", "organization metadata is unavailable to this account"
	}
	writeAuthenticationError(stderr, machineReadable, code, message)
	return 1
}
