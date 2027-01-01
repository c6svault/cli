package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/remote"
)

const organizationVaultListUsage = "usage: c6s org vault list [<organization-id>] [--json]"

type organizationVaultReader interface {
	OrganizationVaults(context.Context, account.Profile, string, string) ([]remote.OrganizationVault, error)
}

type listedOrganization struct {
	ID     string                     `json:"id"`
	Name   string                     `json:"name"`
	Vaults []remote.OrganizationVault `json:"vaults"`
}

// parseOrganizationVaultList returns an empty ID for every organization.
func parseOrganizationVaultList(args []string) (string, bool, error) {
	machine, args := takeFlag(args, "--json")
	if len(args) == 0 {
		return "", machine, nil
	}
	if len(args) != 1 || !organizationIDPattern.MatchString(args[0]) {
		return "", machine, errors.New(organizationVaultListUsage)
	}
	return args[0], machine, nil
}

func runOrganizationVaultList(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, organizations organizationReader, vaults organizationVaultReader) int {
	organizationID, machine, err := parseOrganizationVaultList(args)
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
	memberships, err := organizations.List(ctx, profile, string(credential))
	if err != nil {
		return writeOrganizationReadError(stderr, machine, err)
	}
	listed := []listedOrganization{}
	for _, organization := range memberships {
		if organization.Kind != "team" || (organizationID != "" && organization.ID != organizationID) {
			continue
		}
		found, err := vaults.OrganizationVaults(ctx, profile, string(credential), organization.ID)
		if err != nil {
			if !writeCredentialStoreError(stderr, err, machine) {
				writeAuthenticationError(stderr, machine, "organization_vaults_unavailable", "the vaults could not be read: "+remoteDeviceError(err))
			}
			return 1
		}
		listed = append(listed, listedOrganization{organization.ID, organization.Name, found})
	}
	if organizationID != "" && len(listed) == 0 {
		writeAuthenticationError(stderr, machine, "organization_unavailable", "this account is not in that organization, or it is the Personal one; see `c6s org list`")
		return 1
	}
	if machine {
		return encodeOrganizationResult(stdout, stderr, map[string]any{"organizations": listed})
	}
	if _, err := io.WriteString(stdout, describeOrganizationVaults(listed)); err != nil {
		return writeOrganizationOutputError(stderr, false)
	}
	if len(listed) == 0 {
		fmt.Fprintln(stderr, "You are in no organization besides your Personal one.")
	}
	return 0
}

// describeOrganizationVaults quotes everything that people wrote, so it can't control the terminal.
func describeOrganizationVaults(organizations []listedOrganization) string {
	var out strings.Builder
	for _, organization := range organizations {
		fmt.Fprintf(&out, "%s  %q\n", organization.ID, organization.Name)
		unnamed := 0
		for _, vault := range organization.Vaults {
			if vault.Name == nil && !vault.Employee {
				unnamed++
			}
		}
		for _, vault := range organization.Vaults {
			// As the app shows a vault without a name (RFC 0028, RFC 0035).
			name := "Everyone"
			if vault.Employee {
				name = "Employee"
			} else if unnamed > 1 {
				name = "Vault " + vault.ID[len(vault.ID)-6:]
			}
			if vault.Name != nil {
				name = fmt.Sprintf("%q", *vault.Name)
			} else if !vault.Readable {
				name = "(open this vault in c6s on your iPhone once, so that this CLI can read it)"
			}
			if vault.Employee {
				name += "  only you"
			}
			fmt.Fprintf(&out, "  %s/%s  %s  %s\n", organization.ID, vault.ID, vault.Role, name)
			// A server without teams tells no direct role at all.
			teams := slices.ContainsFunc(vault.People, func(person remote.OrganizationPerson) bool { return person.DirectRole != "" })
			for _, person := range vault.People {
				fmt.Fprintf(&out, "    person %s  %s", person.UserID, person.Role)
				if teams && person.DirectRole == "" {
					out.WriteString("  through a team")
				}
				out.WriteString("\n")
			}
		}
	}
	return out.String()
}
