package command

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

const vaultOptionMessage = "a vault is <organization-id>/<vault-id>, as `c6s org vault list` prints it"

// organizationItemService reads and writes the items of an organization's vaults (RFC 0032).
type organizationItemService interface {
	Status(string) (remote.VaultConnection, error)
	OrganizationItems(context.Context, account.Profile, string, actionintent.VaultReference) ([]typedvault.ItemMetadata, error)
	OrganizationItemMetadata(context.Context, account.Profile, string, actionintent.VaultReference, []string) ([]typedvault.ItemMetadata, error)
	ApplyOrganizationChanges(context.Context, account.Profile, string, actionintent.VaultReference, []actionintent.ItemChange) (int, error)
	DeleteOrganizationItem(context.Context, account.Profile, string, actionintent.VaultReference, string, uint64) error
}

// organizationItemVault puts one vault of an organization in the place of the Personal one,
// so that the same commands serve both. It writes like a CLI without the vault root in a
// converted Personal vault: everything without an approval, and no value can be read.
type organizationItemVault struct {
	service organizationItemService
	vault   actionintent.VaultReference
}

func (v organizationItemVault) Status(profileID string) (remote.VaultConnection, error) {
	connection, err := v.service.Status(profileID)
	connection.Rootless = true
	return connection, err
}

func (organizationItemVault) Converted(string) (bool, error) { return true, nil }

func (v organizationItemVault) MetadataItems(ctx context.Context, profile account.Profile, token string) ([]typedvault.ItemMetadata, error) {
	return v.service.OrganizationItems(ctx, profile, token, v.vault)
}

func (v organizationItemVault) ItemMetadata(ctx context.Context, profile account.Profile, token string, itemIDs []string) ([]typedvault.ItemMetadata, error) {
	return v.service.OrganizationItemMetadata(ctx, profile, token, v.vault, itemIDs)
}

func (v organizationItemVault) GroupingSummaries(ctx context.Context, profile account.Profile, token string) ([]typedvault.GroupSummary, error) {
	items, err := v.MetadataItems(ctx, profile, token)
	return typedvault.GroupSummaries(items), err
}

func (v organizationItemVault) ApplyChanges(ctx context.Context, profile account.Profile, token string, changes []actionintent.ItemChange) (int, error) {
	return v.service.ApplyOrganizationChanges(ctx, profile, token, v.vault, changes)
}

func (v organizationItemVault) Delete(ctx context.Context, profile account.Profile, token, itemID string, revision uint64) error {
	return v.service.DeleteOrganizationItem(ctx, profile, token, v.vault, itemID, revision)
}

// The remaining ones need the vault root, which no CLI has for an organization's vault.

func (organizationItemVault) PutDirect(context.Context, account.Profile, string, []typedvault.Item) (int, error) {
	return 0, remote.ErrRootless
}

func (organizationItemVault) Items(context.Context, account.Profile, string, ...string) ([]typedvault.Item, error) {
	return nil, remote.ErrRootless
}

func (organizationItemVault) Put(context.Context, account.Profile, string, typedvault.Item) error {
	return remote.ErrRootless
}

// remoteItemPath is how the commands take the item again.
func remoteItemPath(service any, itemID string) string {
	if v, ok := service.(organizationItemVault); ok {
		return actionintent.ItemPath(&v.vault, itemID)
	}
	return itemID
}

// takeItemVault removes the organization's vault from the arguments of `item`: `--vault` of
// the commands that name no item, and otherwise what stands before the item's ID. It
// returns nil for the Personal vault.
func takeItemVault(args []string) (*actionintent.VaultReference, []string, error) {
	switch args[0] {
	case "list", "create", "change":
		value, rest, found := takeOption(args, "--vault")
		if !found {
			return nil, args, nil
		}
		vault, valid := parseOrganizationVault(value, false)
		if !valid {
			return nil, nil, errors.New(vaultOptionMessage)
		}
		return vault, rest, nil
	case "inspect", "edit", "set", "policy", "group", "delete":
		index := slices.IndexFunc(args[1:], func(value string) bool { return !slices.Contains([]string{"--remote", "--json", "--no-wait"}, value) }) + 1
		if index == 0 || !strings.Contains(args[index], "/") {
			return nil, args, nil
		}
		vault, itemID, valid := actionintent.ParseItemPath(args[index])
		if !valid {
			return nil, nil, errors.New("an organization's item is <organization-id>/<vault-id>/<item-id>")
		}
		rest := slices.Clone(args)
		rest[index] = itemID
		return vault, rest, nil
	}
	return nil, args, nil
}
