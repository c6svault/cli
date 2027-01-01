package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/remote"
)

const organizationTeamListUsage = "usage: c6s org team list <organization-id> [--json]"

type organizationTeamReader interface {
	OrganizationTeams(context.Context, account.Profile, string, string) (remote.OrganizationTeams, error)
}

func parseOrganizationTeamList(args []string) (string, bool, error) {
	machine, args := takeFlag(args, "--json")
	if len(args) != 1 || !organizationIDPattern.MatchString(args[0]) {
		return "", machine, errors.New(organizationTeamListUsage)
	}
	return args[0], machine, nil
}

func runOrganizationTeamList(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, reader organizationTeamReader) int {
	organizationID, machine, err := parseOrganizationTeamList(args)
	if err != nil {
		writeAuthenticationError(stderr, machine, "invalid_arguments", err.Error())
		return 2
	}
	profile, credential, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machine)
		return 1
	}
	defer clear(credential)
	parent, stop := processcontrol.NotifyContext(context.Background())
	defer stop()
	ctx, cancel := context.WithTimeout(parent, time.Minute)
	defer cancel()
	teams, err := reader.OrganizationTeams(ctx, profile, string(credential), organizationID)
	if err != nil {
		if !writeCredentialStoreError(stderr, err, machine) {
			writeAuthenticationError(stderr, machine, "organization_teams_unavailable", "the teams could not be read: "+remoteDeviceError(err))
		}
		return 1
	}
	if machine {
		return encodeOrganizationResult(stdout, stderr, teams)
	}
	if _, err := io.WriteString(stdout, describeOrganizationTeams(organizationID, teams)); err != nil {
		return writeOrganizationOutputError(stderr, false)
	}
	if len(teams.Teams) == 0 {
		fmt.Fprintln(stderr, "This organization has no teams yet.")
	}
	return 0
}

// describeOrganizationTeams quotes every name, so it can't control the terminal.
func describeOrganizationTeams(organizationID string, teams remote.OrganizationTeams) string {
	var out strings.Builder
	names := map[string]string{}
	for _, person := range teams.People {
		names[person.UserID] = person.Name
	}
	for _, team := range teams.Teams {
		fmt.Fprintf(&out, "%s/%s  %q\n", organizationID, team.ID, team.Name)
		for _, userID := range team.UserIDs {
			fmt.Fprintf(&out, "  person %s  %q\n", userID, names[userID])
		}
		for _, vault := range team.Vaults {
			fmt.Fprintf(&out, "  vault %s/%s  %s\n", organizationID, vault.VaultID, vault.Role)
		}
	}
	if len(teams.People) > 0 {
		out.WriteString("People who can be put in a team\n")
		for _, person := range teams.People {
			fmt.Fprintf(&out, "  %s  %q\n", person.UserID, person.Name)
		}
	}
	return out.String()
}
