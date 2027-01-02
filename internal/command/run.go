package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/application"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/keystore"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/processcontrol"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

const usage = `c6s — secure vault and approval client

Usage:
  c6s [--profile <name>] <command> [options]

Commands:
  attachment Manage encrypted attachment metadata
  channel    Show the active release channel
  device     Manage this CLI device
  doctor     Diagnose executable and credential-store access without reading secrets
  import     Import secrets from another vault
  item       Manage vault items
  login      Sign in to c6s
  logout     Sign out of c6s
  mcp        Start the MCP stdio server
  org        Read organizations and ask for changes to their vaults
  otp        Request an OTP session, read its codes, or inject one code
  profile    Manage local account profiles
  protocol   Inspect the local security protocol
  request    Request and use approval-gated secrets
  vault      Manage the local or remote vault
  version    Print the CLI version
  whoami     Show the server-verified selected account

Options:
  --profile <name>  Use one profile for this invocation
  -h, --help  Show help for a command

Environment:
  C6S_PROFILE       Profile to use when --profile is omitted

Run 'c6s help <command>' for details about a command.
`

func Run(args []string, stdout, stderr io.Writer, version string) int {
	return RunWithInputForChannel(args, strings.NewReader(""), stdout, stderr, version, releasechannel.Stable)
}

func RunWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer, version string) int {
	return RunWithInputForChannel(args, stdin, stdout, stderr, version, releasechannel.Stable)
}

func RunWithInputForChannel(args []string, stdin io.Reader, stdout, stderr io.Writer, version string, channel releasechannel.Channel) int {
	return runWithProfilePath(args, stdin, stdout, stderr, version, channel, account.DefaultPath)
}

// Tests inject a private account path instead of relying on platform-specific
// environment variables (macOS UserConfigDir ignores XDG_CONFIG_HOME).
func runWithProfilePath(args []string, stdin io.Reader, stdout, stderr io.Writer, version string, channel releasechannel.Channel, profilePath func(releasechannel.Channel) (string, error)) int {
	var profileSelector string
	var err error
	args, profileSelector, err = extractProfileSelector(args, os.Getenv("C6S_PROFILE"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if handled, code := handleHelp(args, stdout, stderr); handled {
		return code
	}

	switch args[0] {
	case "doctor":
		return runDoctor(args[1:], stdout, stderr, version, channel, doctorDependencies{
			executable: os.Executable, getenv: os.Getenv, diagnose: keystore.Diagnose,
		})
	case "version", "--version":
		if channel == releasechannel.Stable {
			fmt.Fprintf(stdout, "c6s %s\n", version)
		} else {
			fmt.Fprintf(stdout, "%s %s (%s)\n", channel.Executable(), version, channel)
		}
		return 0
	case "channel":
		if len(args) == 1 {
			fmt.Fprintln(stdout, channel)
			return 0
		}
		if len(args) == 2 && args[1] == "--json" {
			return encodeDeviceResult(stdout, stderr, map[string]string{
				"channel": string(channel), "executable": channel.Executable(),
			})
		}
		fmt.Fprintln(stderr, "usage: c6s channel [--json]")
		return 2
	case "mcp":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "usage: c6s [--profile <name>] mcp")
			return 2
		}
		path, err := profilePath(channel)
		if err != nil {
			fmt.Fprintln(stderr, "account configuration is unavailable")
			return 1
		}
		profiles := account.NewFileStore(path)
		return runMCPWithProfiles(stdin, stdout, stderr, version, channel, profileSelector, profiles)
	case "org":
		if len(args) == 1 || (len(args) == 2 && args[1] == "members") {
			topic := "org"
			if len(args) == 2 {
				topic = "org members"
			}
			writeCommandHelp(stdout, topic, helpSpecs[topic])
			return 0
		}
		if len(args) == 2 && (args[1] == "vault" || args[1] == "team") {
			topic := "org " + args[1]
			writeCommandHelp(stdout, topic, helpSpecs[topic])
			return 0
		}
		vaultList := args[1] == "vault" && args[2] == "list"
		teamList := args[1] == "team" && args[2] == "list"
		if ((args[1] == "vault" || args[1] == "team") && !vaultList && !teamList) || args[1] == "result" {
			return runOrganizationCommand(args[1:], stdout, stderr, channel, profileSelector, profilePath)
		}
		_, err := parseOrganizationOptions(args[1:])
		if vaultList {
			_, _, err = parseOrganizationVaultList(args[3:])
		}
		if teamList {
			_, _, err = parseOrganizationTeamList(args[3:])
		}
		if err != nil {
			writeAuthenticationError(stderr, containsArgument(args, "--json"), "invalid_arguments", err.Error())
			return 2
		}
		path, err := profilePath(channel)
		if err != nil {
			writeAuthenticationError(stderr, containsArgument(args, "--json"), "account_profile_unavailable", "account configuration is unavailable")
			return 1
		}
		profiles := account.NewFileStore(path)
		profiles.Select(profileSelector)
		tokens := account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService())
		if vaultList {
			return runOrganizationVaultList(args[3:], stdout, stderr, profiles, tokens, remote.NewOrganizationService(), newRemoteVault(channel, profiles))
		}
		if teamList {
			return runOrganizationTeamList(args[3:], stdout, stderr, profiles, tokens, newRemoteVault(channel, profiles))
		}
		return runOrganization(args[1:], stdout, stderr, profiles, tokens, remote.NewOrganizationService())
	case "login", "logout", "profile", "whoami":
		if args[0] == "profile" && len(args) == 1 {
			writeCommandHelp(stdout, "profile", helpSpecs["profile"])
			return 0
		}
		path, err := profilePath(channel)
		if err != nil {
			fmt.Fprintln(stderr, "account configuration is unavailable")
			return 1
		}
		profiles := account.NewFileStore(path)
		profiles.Select(profileSelector)
		loginService := account.NewLoginService()
		return runAccount(
			args, stdout, stderr, profiles, account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), loginService), loginService,
			deviceidentity.NewService(keystore.NewPlatformStore(channel)),
			remote.NewService(profiles, keystore.NewRemoteStateStore(channel)), remote.NewAccountService(), channel.DefaultServer(),
		)
	case "request", "otp":
		if args[0] == "otp" && len(args) == 1 {
			writeCommandHelp(stdout, "otp", helpSpecs["otp"])
			return 0
		}
		if args[0] == "otp" && args[1] != "request" {
			// Validate syntax before resolving any owner profile or Keychain store.
			if err := checkOTPArguments(args[1:]); err != nil {
				return writeOTPFailure(stderr, containsArgument(args, "--json"), err)
			}
		}
		accountPath, err := profilePath(channel)
		if err != nil {
			fmt.Fprintln(stderr, "account configuration is unavailable")
			return 1
		}
		settingsPath := filepath.Join(filepath.Dir(accountPath), "request-settings.json")
		if args[0] == "request" && len(args) > 1 && args[1] == "config" {
			return runRequestConfig(args[2:], stdout, stderr, settingsPath)
		}
		defaults := requestsettings.Builtin()
		if args[0] == "request" && len(args) > 1 && (args[1] == "create" || args[1] == "wait") || args[0] == "otp" && len(args) > 1 && args[1] != "get" {
			defaults, err = requestsettings.Read(settingsPath)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
		}
		profiles := account.NewFileStore(accountPath)
		profiles.Select(profileSelector)
		remoteVault := newRemoteVault(channel, profiles)
		requestArguments := args[1:]
		if args[0] == "otp" {
			if requestArguments[0] == "session" || requestArguments[0] == "get" {
				return runOTPSession(requestArguments, stdout, stderr, profiles,
					account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService()),
					remoteVault, remote.NewActionService(keystore.NewRemoteStateStore(channel), keystore.NewRemoteVaultStore(channel)).WithVault(remoteVault), defaults)
			}
			requestArguments = append([]string{"create"}, requestArguments[1:]...)
			for index := range requestArguments {
				if requestArguments[index] == "--" {
					break
				}
				if requestArguments[index] == "--inject" {
					requestArguments[index] = "--inject-totp"
				}
			}
		}
		return runActionRequestWithDefaults(
			requestArguments, stdout, stderr, profiles, account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService()),
			remoteVault, remote.NewActionService(keystore.NewRemoteStateStore(channel), keystore.NewRemoteVaultStore(channel)).WithVault(remoteVault), defaults,
		)
	case "attachment":
		accountPath, err := profilePath(channel)
		if err != nil {
			fmt.Fprintln(stderr, "account configuration is unavailable")
			return 1
		}
		profiles := account.NewFileStore(accountPath)
		profiles.Select(profileSelector)
		return runRemoteAttachments(
			args[1:], stdout, stderr, profiles,
			account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService()),
			newRemoteVault(channel, profiles), channel,
		)
	case "protocol":
		return runProtocol(args[1:], stdout, stderr)
	case "device":
		if len(args) == 1 {
			writeCommandHelp(stdout, "device", helpSpecs["device"])
			return 0
		}
		if args[1] == "approve" || args[1] == "enroll" || args[1] == "list" || args[1] == "remote-status" || args[1] == "rename" || args[1] == "revoke" {
			accountPath, err := profilePath(channel)
			if err != nil {
				fmt.Fprintln(stderr, "account configuration is unavailable")
				return 1
			}
			identity := deviceidentity.NewService(keystore.NewPlatformStore(channel))
			remoteState := keystore.NewRemoteStateStore(channel)
			profiles := account.NewFileStore(accountPath)
			profiles.Select(profileSelector)
			return runRemoteDevice(
				args[1:], stdout, stderr, profiles,
				account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService()), identity,
				remote.NewService(profiles, remoteState),
				newRemoteVault(channel, profiles),
			)
		}
		return runDevice(
			args[1:],
			stdout,
			stderr,
			deviceidentity.NewService(keystore.NewPlatformStore(channel)),
		)
	case "vault", "item":
		if args[0] == "vault" && len(args) == 1 {
			writeCommandHelp(stdout, "vault", helpSpecs["vault"])
			return 0
		}
		if args[0] == "vault" && len(args) > 1 && (args[1] == "export" || args[1] == "import" || args[1] == "verify") {
			if args[1] == "verify" {
				return runArchive(args[1:], stdin, stdout, stderr, nil, nil, nil)
			}
			path, err := profilePath(channel)
			if err != nil {
				fmt.Fprintln(stderr, "account configuration is unavailable")
				return 1
			}
			profiles := account.NewFileStore(path)
			profiles.Select(profileSelector)
			return runArchive(args[1:], stdin, stdout, stderr, profiles,
				account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService()),
				newRemoteVault(channel, profiles))
		}
		if args[0] == "vault" && len(args) > 1 && (args[1] == "upload" || args[1] == "reconcile" || args[1] == "resolve") {
			accountPath, err := profilePath(channel)
			if err != nil {
				fmt.Fprintln(stderr, "account configuration is unavailable")
				return 1
			}
			vaultPath, err := localvault.DefaultPath(channel)
			if err != nil {
				fmt.Fprintln(stderr, "local vault path is unavailable")
				return 1
			}
			profiles := account.NewFileStore(accountPath)
			profiles.Select(profileSelector)
			localService := localvault.New(vaultPath, keystore.NewVaultStore(channel))
			remoteService := newRemoteVault(channel, profiles)
			tokenStore := account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService())
			if args[1] == "reconcile" {
				return runVaultReconcile(args[1:], stdout, stderr, profiles, tokenStore, localService, remoteService)
			}
			if args[1] == "resolve" {
				return runVaultResolve(args[1:], stdout, stderr, profiles, tokenStore, localService, remoteService)
			}
			return runVaultUpload(args[1:], stdout, stderr, profiles, tokenStore, localService, remoteService)
		}
		if args[0] == "vault" && len(args) > 1 && args[1] == "remove-key" {
			accountPath, err := profilePath(channel)
			if err != nil {
				fmt.Fprintln(stderr, "account configuration is unavailable")
				return 1
			}
			profiles := account.NewFileStore(accountPath)
			profiles.Select(profileSelector)
			return runVaultRemoveKey(
				args[2:], stdout, stderr, profiles, account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService()),
				newRemoteVault(channel, profiles), deviceidentity.NewService(keystore.NewPlatformStore(channel)),
			)
		}
		if args[0] == "vault" && len(args) > 1 && (args[1] == "connect" || args[1] == "remote-status") {
			accountPath, err := profilePath(channel)
			if err != nil {
				fmt.Fprintln(stderr, "account configuration is unavailable")
				return 1
			}
			profiles := account.NewFileStore(accountPath)
			profiles.Select(profileSelector)
			return runRemoteVault(
				args[1:], stdout, stderr, profiles, account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService()),
				remote.NewService(profiles, keystore.NewRemoteStateStore(channel)),
				newRemoteVault(channel, profiles),
				deviceidentity.NewService(keystore.NewPlatformStore(channel)),
			)
		}
		if args[0] == "item" && isItemShare(args[1:]) {
			if err := checkItemShareArguments(args[1:]); err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
			runtime, err := newItemShareRuntime(channel, profileSelector, profilePath)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			return runtime.run(args[1:], stdout, stderr)
		}
		if args[0] == "item" && len(args) > 1 && args[1] == "move" {
			return runOrganizationCommand(args[1:], stdout, stderr, channel, profileSelector, profilePath)
		}
		if args[0] == "item" && containsArgument(args[1:], "--remote") {
			vault, itemArguments, err := takeItemVault(args[1:])
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
			accountPath, err := profilePath(channel)
			if err != nil {
				fmt.Fprintln(stderr, "account configuration is unavailable")
				return 1
			}
			profiles := account.NewFileStore(accountPath)
			profiles.Select(profileSelector)
			tokens := account.NewRefreshingStore(profiles, keystore.NewSessionStore(channel), account.NewLoginService())
			hosted := newRemoteVault(channel, profiles)
			defaults, settingsErr := requestsettings.Read(filepath.Join(filepath.Dir(accountPath), "request-settings.json"))
			changes := newItemChangeRuntime(profiles, tokens, hosted, remote.NewActionService(keystore.NewRemoteStateStore(channel), keystore.NewRemoteVaultStore(channel)).WithVault(hosted), defaults)
			changes.settingsErr = settingsErr
			if vault != nil {
				changes.vault = organizationItemVault{hosted, *vault}
				if code, handled := changes.runItemChange(itemArguments, stdin, stdout, stderr); handled {
					return code
				}
				return runRemoteItemsWithInput(itemArguments, stdin, stdout, stderr, profiles, tokens, organizationItemVault{hosted, *vault})
			}
			if code, handled := changes.runItemChange(args[1:], stdin, stdout, stderr); handled {
				return code
			}
			if args[1] == "create" {
				path, err := localvault.DefaultPath(channel)
				if err != nil {
					fmt.Fprintln(stderr, "local vault path is unavailable")
					return 1
				}
				return runRemoteCreate(args[2:], stdout, stderr, profiles, tokens, localvault.New(path, keystore.NewVaultStore(channel)), hosted)
			}
			return runRemoteItemsWithInput(args[1:], stdin, stdout, stderr, profiles, tokens, hosted)
		}
		path, err := localvault.DefaultPath(channel)
		if err != nil {
			fmt.Fprintln(stderr, "local vault path is unavailable")
			return 1
		}
		service := localvault.New(path, keystore.NewVaultStore(channel))
		if args[0] == "vault" {
			return runVault(args[1:], stdout, stderr, service)
		}
		return runItem(args[1:], stdin, stdout, stderr, service)
	case "import":
		if len(args) == 0 || args[0] != "import" {
			return 2
		}
		path, err := localvault.DefaultPath(channel)
		if err != nil {
			fmt.Fprintln(stderr, "local vault path is unavailable")
			return 1
		}
		return runImport(args[1:], stdin, stdout, stderr, localvault.New(path, keystore.NewVaultStore(channel)))
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n", args[0])
		fmt.Fprint(stderr, usage)
		return 2
	}
}

func extractProfileSelector(args []string, environment string) ([]string, string, error) {
	selector := strings.TrimSpace(environment)
	filtered := make([]string, 0, len(args))
	seen := false
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument == "--" {
			filtered = append(filtered, args[index:]...)
			break
		}
		if argument == "--profile" {
			if seen || index+1 >= len(args) || strings.TrimSpace(args[index+1]) == "" {
				return nil, "", errors.New("usage: c6s [--profile <name>] <command> [options]")
			}
			selector = strings.TrimSpace(args[index+1])
			// Do not consume another option (including --) as a missing value.
			// Hyphen-prefixed aliases remain available via --profile=<name>.
			if strings.HasPrefix(selector, "-") {
				return nil, "", errors.New("usage: c6s [--profile <name>] <command> [options]")
			}
			seen = true
			index++
			continue
		}
		if strings.HasPrefix(argument, "--profile=") {
			if seen || strings.TrimSpace(strings.TrimPrefix(argument, "--profile=")) == "" {
				return nil, "", errors.New("usage: c6s [--profile <name>] <command> [options]")
			}
			seen = true
			selector = strings.TrimSpace(strings.TrimPrefix(argument, "--profile="))
			continue
		}
		filtered = append(filtered, argument)
	}
	return filtered, selector, nil
}

type remoteItemService interface {
	Items(context.Context, account.Profile, string, ...string) ([]typedvault.Item, error)
	Put(context.Context, account.Profile, string, typedvault.Item) error
	Delete(context.Context, account.Profile, string, string, uint64) error
}

type remoteItemMetadataService interface {
	MetadataItems(context.Context, account.Profile, string) ([]typedvault.ItemMetadata, error)
	ItemMetadata(context.Context, account.Profile, string, []string) ([]typedvault.ItemMetadata, error)
}

type remoteFieldView struct {
	ID                 string `json:"id"`
	Label              string `json:"label"`
	Kind               string `json:"kind"`
	Sensitivity        string `json:"sensitivity"`
	AgentPolicy        string `json:"agentPolicy"`
	OTPCodePolicy      string `json:"otpCodePolicy,omitempty"`
	OTPCodeReadAllowed *bool  `json:"otpCodeReadAllowed,omitempty"`
}

type remoteItemView struct {
	ID       string            `json:"id"`
	Title    string            `json:"title"`
	Kind     string            `json:"kind"`
	Favorite bool              `json:"favorite"`
	Revision uint64            `json:"revision"`
	Fields   []remoteFieldView `json:"fields"`
}

type remotePolicyResult struct {
	ID       string `json:"id"`
	Revision uint64 `json:"revision"`
	Changed  bool   `json:"changed"`
}

func runRemoteItems(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteItemService) int {
	return runRemoteItemsWithInput(args, strings.NewReader(""), stdout, stderr, profiles, tokens, service)
}

func runRemoteItemsWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteItemService) int {
	machineReadable := containsArgument(args, "--json")
	filtered := make([]string, 0, len(args))
	for _, argument := range args {
		if argument != "--remote" && argument != "--json" {
			filtered = append(filtered, argument)
		}
	}
	if len(filtered) > 0 && filtered[0] == "group" {
		return runRemoteGroup(filtered[1:], machineReadable, stdin, stdout, stderr, profiles, tokens, service)
	}
	if len(filtered) > 1 && filtered[0] == "list" && (containsArgument(filtered[1:], "--group-state") || containsArgument(filtered[1:], "--ungrouped")) {
		return runRemoteGroupingList(filtered[1:], machineReadable, stdout, stderr, profiles, tokens, service)
	}
	if len(filtered) > 0 && filtered[0] == "set" {
		return runRemoteItemSet(filtered[1:], machineReadable, stdin, stdout, stderr, profiles, tokens, service)
	}
	if len(filtered) == 0 || (filtered[0] != "list" && filtered[0] != "inspect" && filtered[0] != "edit" && filtered[0] != "delete" && filtered[0] != "policy") ||
		(filtered[0] == "list" && len(filtered) != 1) || (filtered[0] == "inspect" && len(filtered) != 2) {
		writeRemoteItemUsage(stderr)
		return 2
	}
	var editTitle, editKind *string
	if filtered[0] == "edit" {
		var ok bool
		editTitle, editKind, ok = parseRemoteItemEdit(filtered[1:])
		if !ok {
			fmt.Fprintln(stderr, "usage: c6s item edit <item-id> --remote [--title <title>] [--kind <kind>] [--json]")
			return 2
		}
	}
	if filtered[0] == "delete" && (len(filtered) != 3 || filtered[2] != "--yes") {
		fmt.Fprintln(stderr, "usage: c6s item delete <item-id> --remote --yes [--json]")
		return 2
	}
	if filtered[0] == "policy" {
		if len(filtered) < 2 {
			fmt.Fprintln(stderr, "usage: c6s item policy <remote-item-id> --remote --field <label-or-id> --agent-policy <reference_only|approved_injection|never_agent> [--json]")
			return 2
		}
		field, rest, okField := takeOption(filtered[2:], "--field")
		policy, rest, okPolicy := takeOption(rest, "--agent-policy")
		if !okField || !okPolicy || len(rest) != 0 || !validRemoteAgentPolicy(policy) {
			fmt.Fprintln(stderr, "usage: c6s item policy <remote-item-id> --remote --field <label-or-id> --agent-policy <reference_only|approved_injection|never_agent> [--json]")
			return 2
		}
		return runRemoteItemPolicy(filtered[1], field, policy, machineReadable, stdout, stderr, profiles, tokens, service)
	}
	if filtered[0] == "list" || filtered[0] == "inspect" {
		parent, stop := processcontrol.NotifyContext(context.Background())
		defer stop()
		return readRemoteItemMetadata(parent, filtered, machineReadable, stdout, stderr, profiles, tokens, service)
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if filtered[0] == "delete" {
		return deleteRemoteItem(ctx, filtered[1], machineReadable, stdout, stderr, profile, string(token), service)
	}
	items, err := service.Items(ctx, profile, string(token), filtered[1])
	if err != nil {
		writeRemoteItemReadError(stderr, machineReadable, err)
		return 1
	}
	if filtered[0] == "edit" {
		for _, item := range items {
			if item.ID != filtered[1] {
				continue
			}
			changed := (editTitle != nil && item.Title != *editTitle) || (editKind != nil && item.Kind != *editKind)
			if changed {
				if item.Revision == ^uint64(0) {
					fmt.Fprintln(stderr, "remote item revision is exhausted")
					return 1
				}
				if editTitle != nil {
					item.Title = *editTitle
				}
				if editKind != nil {
					item.Kind = *editKind
				}
				item.Revision++
				if err := service.Put(ctx, profile, string(token), item); err != nil {
					fmt.Fprintf(stderr, "remote item edit failed: %s\n", remoteDeviceError(err))
					return 1
				}
			}
			result := item.Summary()
			if machineReadable {
				return encodeDeviceResult(stdout, stderr, result)
			}
			status := "Unchanged"
			if changed {
				status = "Updated"
			}
			fmt.Fprintf(stdout, "%s remote item %s at revision %d\n", status, item.ID, item.Revision)
			return 0
		}
		fmt.Fprintf(stderr, "remote item not found: %s\n", filtered[1])
		return 1
	}
	return 2
}

// readRemoteItemMetadata uses the same signal-aware read lifecycle as organization
// and attachment metadata. No protected value or mutation path is opened here.
func readRemoteItemMetadata(parent context.Context, filtered []string, machineReadable bool, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteItemService) int {
	if parent.Err() != nil {
		return writeItemMetadataInterrupted(stderr, machineReadable, parent.Err())
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if parent.Err() != nil {
		return writeItemMetadataInterrupted(stderr, machineReadable, parent.Err())
	}
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	metadataService, ok := service.(remoteItemMetadataService)
	if !ok {
		fmt.Fprintln(stderr, "metadata-only item read unavailable")
		return 1
	}
	var items []typedvault.ItemMetadata
	if filtered[0] == "list" {
		items, err = metadataService.MetadataItems(ctx, profile, string(token))
	} else {
		items, err = metadataService.ItemMetadata(ctx, profile, string(token), filtered[1:2])
	}
	if ctx.Err() != nil {
		return writeItemMetadataInterrupted(stderr, machineReadable, ctx.Err())
	}
	if err != nil {
		writeRemoteItemReadError(stderr, machineReadable, err)
		return 1
	}
	if filtered[0] == "list" {
		summaries := make([]typedvault.Summary, 0, len(items))
		for _, item := range items {
			summaries = append(summaries, item.Summary)
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, summaries)
		}
		if _, organization := service.(organizationItemVault); len(summaries) == 0 && organization {
			fmt.Fprintln(stdout, "This vault is empty")
			return 0
		}
		if len(summaries) == 0 {
			fmt.Fprintln(stdout, "Remote Personal vault is empty")
			return 0
		}
		for _, item := range summaries {
			fmt.Fprintf(stdout, "%s  %-16s %s\n", remoteItemPath(service, item.ID), item.Kind, item.Title)
		}
		return 0
	}
	for _, item := range items {
		if item.ID != filtered[1] {
			continue
		}
		view := remoteItemView{ID: item.ID, Title: item.Title, Kind: item.Kind, Favorite: item.Favorite, Revision: item.Revision}
		for _, field := range item.Fields {
			metadata := remoteFieldView{ID: field.ID, Label: field.Label, Kind: field.Kind, Sensitivity: field.Sensitivity, AgentPolicy: field.AgentPolicy, OTPCodePolicy: field.OTPCodePolicy}
			if field.Kind == "totp_seed" {
				// A standing permission no longer gives this CLI a code.
				allowed := false
				metadata.OTPCodeReadAllowed = &allowed
			}
			view.Fields = append(view.Fields, metadata)
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, view)
		}
		fmt.Fprintf(stdout, "%s · %s\n", view.Title, view.Kind)
		fmt.Fprintf(stdout, "ID: %s\nRevision: %d\nFields:\n", remoteItemPath(service, view.ID), view.Revision)
		for _, field := range view.Fields {
			fmt.Fprintf(stdout, "  %s  %s · %s · %s\n", field.ID, field.Label, field.Kind, field.AgentPolicy)
			if field.Kind == "totp_seed" {
				if field.Sensitivity == "secret" && field.AgentPolicy == "never_agent" {
					fmt.Fprintln(stdout, "    OTP code access: approval required; use otp session or otp request")
				} else {
					fmt.Fprintln(stdout, "    OTP code access: field is not eligible")
				}
			}
		}
		fmt.Fprintln(stdout, "Values remain concealed. Use an approved request rather than printing them.")
		return 0
	}
	fmt.Fprintf(stderr, "remote item not found: %s\n", filtered[1])
	return 1
}

func writeItemMetadataInterrupted(stderr io.Writer, machineReadable bool, err error) int {
	code, message := "item_metadata_read_canceled", "item metadata read canceled"
	if err == context.DeadlineExceeded {
		code, message = "item_metadata_read_timeout", "item metadata read timed out"
	}
	writeAuthenticationError(stderr, machineReadable, code, message)
	return 1
}

func writeRemoteItemUsage(stderr io.Writer) {
	fmt.Fprintln(stderr, "usage: c6s item list --remote [--vault <vault>] [--json] | c6s item inspect <item> --remote [--json] | c6s item set <remote-item-id> --remote --field <label-or-id> --value-stdin [--strip-final-newline] [--kind <kind>] [--agent-policy <policy>] [--create-field] [--json] | c6s item policy <item-id> --remote --field <label-or-id> --agent-policy <policy> [--json] | c6s item edit <item-id> --remote [--title <title>] [--kind <kind>] [--json] | c6s item delete <item-id> --remote --yes [--json]")
}

func parseRemoteItemEdit(args []string) (title, kind *string, ok bool) {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return nil, nil, false
	}
	titleValue, rest, hasTitle := takeOption(args[1:], "--title")
	kindValue, rest, hasKind := takeOption(rest, "--kind")
	if len(rest) != 0 || (!hasTitle && !hasKind) {
		return nil, nil, false
	}
	if hasTitle {
		if strings.TrimSpace(titleValue) == "" || len(titleValue) > 256 || !utf8.ValidString(titleValue) {
			return nil, nil, false
		}
		titleValue = strings.TrimSpace(titleValue)
		title = &titleValue
	}
	if hasKind {
		if kindValue == "" || len(kindValue) > 64 || !utf8.ValidString(kindValue) {
			return nil, nil, false
		}
		kind = &kindValue
	}
	return title, kind, true
}

func validRemoteAgentPolicy(policy string) bool {
	return policy == "reference_only" || policy == "approved_injection" || policy == "never_agent"
}

func runRemoteItemPolicy(id, field, policy string, machineReadable bool, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteItemService) int {
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	items, err := service.Items(ctx, profile, string(token), id)
	if err != nil {
		writeRemoteItemReadError(stderr, machineReadable, err)
		return 1
	}
	item, changed, err := changeRemoteAgentPolicy(items, id, field, policy)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if changed {
		if err := service.Put(ctx, profile, string(token), item); err != nil {
			fmt.Fprintf(stderr, "remote field policy update failed: %s\n", remoteDeviceError(err))
			return 1
		}
	}
	result := remotePolicyResult{ID: item.ID, Revision: item.Revision, Changed: changed}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, result)
	}
	if !changed {
		fmt.Fprintf(stdout, "Remote field policy in %s is already unchanged at revision %d; the field value was not read or printed\n", item.ID, item.Revision)
		return 0
	}
	fmt.Fprintf(stdout, "Updated remote field policy in %s at revision %d; the field value was preserved and not printed\n", item.ID, item.Revision)
	return 0
}

func changeRemoteAgentPolicy(items []typedvault.Item, id, field, policy string) (typedvault.Item, bool, error) {
	for _, source := range items {
		if source.ID != id {
			continue
		}
		item := source
		item.Sections = append([]typedvault.Section(nil), source.Sections...)
		fieldIndex := -1
		sectionIndex := -1
		for candidateSection := range item.Sections {
			item.Sections[candidateSection].Fields = append([]typedvault.Field(nil), source.Sections[candidateSection].Fields...)
			for candidateField, candidate := range item.Sections[candidateSection].Fields {
				if candidate.ID == field || strings.EqualFold(candidate.Label, field) {
					sectionIndex, fieldIndex = candidateSection, candidateField
					break
				}
			}
			if fieldIndex >= 0 {
				break
			}
		}
		if fieldIndex < 0 {
			return typedvault.Item{}, false, errors.New("remote field not found")
		}
		selected := &item.Sections[sectionIndex].Fields[fieldIndex]
		if typedvault.IsGroupRole(selected.Role) {
			return typedvault.Item{}, false, errors.New("reserved group field; use the native Group editor")
		}
		if selected.Kind == "totp_seed" && policy != "never_agent" {
			return typedvault.Item{}, false, errors.New("TOTP seeds must remain never_agent")
		}
		if selected.AgentPolicy == policy {
			return item, false, nil
		}
		selected.AgentPolicy = policy
		item.Revision++
		return item, true, nil
	}
	return typedvault.Item{}, false, errors.New("remote item not found")
}

func containsArgument(arguments []string, target string) bool {
	for _, argument := range arguments {
		if argument == target {
			return true
		}
	}
	return false
}

func newRemoteVault(channel releasechannel.Channel, profiles *account.FileStore) *remote.VaultService {
	return remote.NewVaultService(keystore.NewRemoteStateStore(channel), keystore.NewRemoteVaultStore(channel)).
		WithIdentity(deviceidentity.NewService(keystore.NewPlatformStore(channel))).
		WithProfileLock(profiles.LockRegistration)
}

type remoteVaultService interface {
	Connect(context.Context, account.Profile, string, remote.Device, remote.VaultKeyOpener) (remote.VaultConnection, error)
	Status(string) (remote.VaultConnection, error)
}

func runRemoteVault(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, devices remoteDeviceService, vaults remoteVaultService, opener remote.VaultKeyOpener) int {
	if len(args) < 1 || len(args) > 2 || (args[0] != "connect" && args[0] != "remote-status") || (len(args) == 2 && args[1] != "--json") {
		fmt.Fprintln(stderr, "usage: c6s vault <connect|remote-status> [--json]")
		return 2
	}
	machineReadable := len(args) == 2
	profile, err := profiles.Resolve("")
	if err != nil {
		fmt.Fprintln(stderr, accountError(err))
		return 1
	}
	var connection remote.VaultConnection
	var token []byte
	if args[0] == "remote-status" {
		connection, err = vaults.Status(profile.ID)
	} else {
		profile, token, err = loadAuthenticatedProfile(profiles, tokens)
		if err != nil {
			writeAuthenticatedProfileError(stderr, err, machineReadable)
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		device, statusErr := devices.Status(ctx, profile, string(token))
		if statusErr != nil {
			fmt.Fprintf(stderr, "vault connection failed: %s\n", remoteDeviceError(statusErr))
			return 1
		}
		connection, err = vaults.Connect(ctx, profile, string(token), device, opener)
	}
	if err != nil {
		writeVaultConnectionError(stderr, machineReadable, err)
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, connection)
	}
	if !connection.Connected {
		fmt.Fprintln(stdout, "Remote Personal vault is not connected")
		fmt.Fprintln(stdout, "Run `c6s device enroll`, approve the CLI on iPhone, then run `c6s vault connect`")
		return 0
	}
	fmt.Fprintln(stdout, "Remote Personal vault is connected")
	fmt.Fprintf(stdout, "  Vault: %s\n  Device: %s\n", connection.VaultID, connection.DeviceID)
	return 0
}

type remoteDeviceService interface {
	Register(context.Context, account.Profile, string, deviceidentity.PublicIdentity, string) (remote.Device, error)
	Status(context.Context, account.Profile, string) (remote.Device, error)
	List(context.Context, account.Profile, string) ([]remote.Device, error)
	Rename(context.Context, account.Profile, string, string, string) (remote.Device, error)
	Revoke(context.Context, account.Profile, string) (string, error)
	Forget(string) error
}

type remoteVaultCleanup interface {
	EnrolHybridKeys(context.Context, account.Profile, string, string) error
	Forget(string) error
	PendingDevice(context.Context, account.Profile, string, string) (remote.PendingDevice, error)
	ApproveDevice(context.Context, account.Profile, string, remote.Device, remote.PendingDevice, remote.ApprovalSigner) (remote.Device, error)
}

type publicIdentityService interface {
	Setup() (deviceidentity.SetupResult, error)
	PublicIdentity() (deviceidentity.PublicIdentity, error)
	Sign([]byte) ([]byte, error)
}

func runRemoteDevice(args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, identity publicIdentityService, service remoteDeviceService, vaults remoteVaultCleanup) int {
	if len(args) < 1 || (args[0] != "approve" && args[0] != "enroll" && args[0] != "list" && args[0] != "remote-status" && args[0] != "rename" && args[0] != "revoke") {
		writeCommandHelp(stderr, "device", helpSpecs["device"])
		return 2
	}
	machineReadable := containsArgument(args[1:], "--json")
	var approvalTargetID string
	var renameTargetID, renameValue, stateFilter, kindFilter string
	if args[0] == "approve" {
		approvalArguments := append([]string(nil), args[1:]...)
		if machineReadable {
			approvalArguments = removeArgument(approvalArguments, "--json")
		}
		if len(approvalArguments) != 1 {
			fmt.Fprintln(stderr, "usage: c6s device approve <device-id> [--json]")
			return 2
		}
		approvalTargetID = approvalArguments[0]
	} else if args[0] == "rename" {
		values := removeArgument(append([]string(nil), args[1:]...), "--json")
		if len(values) != 2 {
			fmt.Fprintln(stderr, "usage: c6s device rename <device-id> <name> [--json]")
			return 2
		}
		renameTargetID, renameValue = values[0], values[1]
	} else if args[0] == "list" {
		values := removeArgument(append([]string(nil), args[1:]...), "--json")
		seen := map[string]bool{}
		for len(values) != 0 {
			if len(values) < 2 || seen[values[0]] || values[1] == "" {
				fmt.Fprintln(stderr, "usage: c6s device list [--state <pending|trusted|revoked>] [--kind <ios|android|macos|windows|cli>] [--json]")
				return 2
			}
			switch values[0] {
			case "--state":
				stateFilter = values[1]
			case "--kind":
				kindFilter = values[1]
			default:
				fmt.Fprintln(stderr, "usage: c6s device list [--state <pending|trusted|revoked>] [--kind <ios|android|macos|windows|cli>] [--json]")
				return 2
			}
			seen[values[0]] = true
			values = values[2:]
		}
		if stateFilter != "" && stateFilter != "pending" && stateFilter != "trusted" && stateFilter != "revoked" {
			fmt.Fprintln(stderr, "device state must be pending, trusted, or revoked")
			return 2
		}
		if kindFilter != "" && kindFilter != "ios" && kindFilter != "android" && kindFilter != "macos" && kindFilter != "windows" && kindFilter != "cli" {
			fmt.Fprintln(stderr, "device kind must be ios, android, macos, windows, or cli")
			return 2
		}
	} else if args[0] == "revoke" {
		valid, confirmed := true, false
		seen := map[string]bool{}
		for _, argument := range args[1:] {
			if (argument != "--yes" && argument != "--json") || seen[argument] {
				valid = false
			}
			seen[argument] = true
			confirmed = confirmed || argument == "--yes"
		}
		if !valid || !confirmed {
			fmt.Fprintln(stderr, "usage: c6s device revoke --yes [--json]")
			return 2
		}
	} else if len(args) > 2 || (len(args) == 2 && args[1] != "--json") {
		fmt.Fprintf(stderr, "usage: c6s device %s [--json]\n", args[0])
		return 2
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if args[0] == "approve" {
		approver, statusErr := service.Status(ctx, profile, string(token))
		if statusErr != nil {
			fmt.Fprintf(stderr, "device approval failed: %s\n", remoteDeviceError(statusErr))
			return 1
		}
		target, targetErr := vaults.PendingDevice(ctx, profile, string(token), approvalTargetID)
		if targetErr != nil {
			fmt.Fprintf(stderr, "device approval failed: %s\n", remoteDeviceError(targetErr))
			return 1
		}
		fmt.Fprintf(stderr, "Approving pending %s device %q (%s) for account %s\n", target.Kind, target.Name, target.ID, profile.Alias)
		approved, approvalErr := vaults.ApproveDevice(ctx, profile, string(token), approver, target, identity)
		if approvalErr != nil {
			fmt.Fprintf(stderr, "device approval failed: %s\n", remoteDeviceError(approvalErr))
			return 1
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, approved)
		}
		fmt.Fprintf(stdout, "Approved %s device %s\n", approved.Kind, approved.ID)
		fmt.Fprintln(stdout, "The device may now download only its encrypted Personal-vault key wrap")
		return 0
	}
	if args[0] == "list" {
		devices, listErr := service.List(ctx, profile, string(token))
		if listErr != nil {
			fmt.Fprintf(stderr, "device list failed: %s\n", remoteDeviceError(listErr))
			return 1
		}
		filtered := make([]remote.Device, 0, len(devices))
		for _, device := range devices {
			if (stateFilter == "" || device.TrustState == stateFilter) && (kindFilter == "" || device.Kind == kindFilter) {
				filtered = append(filtered, device)
			}
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, filtered)
		}
		if len(filtered) == 0 {
			fmt.Fprintln(stdout, "No devices found")
			return 0
		}
		for _, device := range filtered {
			fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", device.ID, device.TrustState, device.Kind, device.Name)
		}
		return 0
	}
	if args[0] == "rename" {
		device, renameErr := service.Rename(ctx, profile, string(token), renameTargetID, renameValue)
		if renameErr != nil {
			fmt.Fprintf(stderr, "device rename failed: %s\n", remoteDeviceError(renameErr))
			return 1
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, device)
		}
		fmt.Fprintf(stdout, "Renamed device %s to %q\n", device.ID, device.Name)
		return 0
	}
	if args[0] == "revoke" {
		deviceID, revokeErr := service.Revoke(ctx, profile, string(token))
		if revokeErr != nil {
			fmt.Fprintf(stderr, "device revocation failed: %s\n", remoteDeviceError(revokeErr))
			return 1
		}
		var cleanupFailures []error
		if err := vaults.Forget(profile.ID); err != nil {
			cleanupFailures = append(cleanupFailures, err)
		}
		if err := service.Forget(profile.ID); err != nil {
			cleanupFailures = append(cleanupFailures, err)
		}
		if err := tokens.Delete(profile.ID); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
			cleanupFailures = append(cleanupFailures, errors.New("remove account credential"))
		}
		if _, err := profiles.Remove(profile.ID); err != nil {
			cleanupFailures = append(cleanupFailures, errors.New("remove account profile"))
		}
		if len(cleanupFailures) > 0 {
			fmt.Fprintln(stderr, "device was revoked remotely, but local credential cleanup is incomplete")
			return 1
		}
		result := struct {
			DeviceID               string `json:"deviceId"`
			AccountID              string `json:"accountId"`
			RemoteRevoked          bool   `json:"remoteRevoked"`
			LocalCredentialRemoved bool   `json:"localCredentialRemoved"`
		}{deviceID, profile.ID, true, true}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, result)
		}
		fmt.Fprintf(stdout, "Revoked CLI device %s\n", deviceID)
		fmt.Fprintf(stdout, "Removed the local session and wrapped vault access for %s\n", profile.Alias)
		return 0
	}

	var device remote.Device
	if args[0] == "enroll" {
		if _, err := identity.Setup(); err != nil {
			fmt.Fprintln(stderr, "device identity setup failed; no key material was printed")
			return 1
		}
		publicIdentity, err := identity.PublicIdentity()
		if err != nil {
			fmt.Fprintln(stderr, "device public identity is unavailable")
			return 1
		}
		hostname, err := os.Hostname()
		if err != nil || strings.TrimSpace(hostname) == "" {
			hostname = "Mac"
		}
		device, err = service.Register(ctx, profile, string(token), publicIdentity, cliDeviceName(hostname))
		if err != nil {
			fmt.Fprintf(stderr, "device enrollment failed: %s\n", remoteDeviceError(err))
			return 1
		}
		// Before the approval, so that the owner's device can use them for it.
		if err := vaults.EnrolHybridKeys(ctx, profile, string(token), device.ID); err != nil {
			fmt.Fprintf(stderr, "this CLI's post-quantum keys were not enrolled; run `c6s device enroll` again before you approve it: %s\n", remoteDeviceError(err))
		}
	} else {
		device, err = service.Status(ctx, profile, string(token))
		if err != nil {
			fmt.Fprintf(stderr, "remote device status failed: %s\n", remoteDeviceError(err))
			return 1
		}
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, device)
	}
	fmt.Fprintf(stdout, "CLI device: %s\n", device.Name)
	fmt.Fprintf(stdout, "  ID: %s\n  Trust: %s\n", device.ID, device.TrustState)
	if device.TrustState == "pending" {
		fmt.Fprintln(stdout, "  Next: approve this exact CLI device from the c6s app on a trusted iPhone")
	} else if device.TrustState == "trusted" {
		fmt.Fprintln(stdout, "  Ready: this CLI may request its wrapped Personal vault key")
	}
	return 0
}

func removeArgument(arguments []string, target string) []string {
	filtered := make([]string, 0, len(arguments))
	for _, argument := range arguments {
		if argument != target {
			filtered = append(filtered, argument)
		}
	}
	return filtered
}

// cliDeviceName fits the 64 characters that registration accepts.
func cliDeviceName(hostname string) string {
	const suffix = " CLI"
	characters := []rune(hostname)
	return string(characters[:min(len(characters), 64-len(suffix))]) + suffix
}

func remoteDeviceError(err error) string {
	var storeError *keystore.AccessError
	var vault remote.OrganizationVaultError
	var rejection *remote.Rejection
	var decryption *remote.ItemDecryptionError
	var document *remote.ItemDocumentError
	switch {
	case errors.As(err, &vault):
		return vault.Error()
	case errors.As(err, &storeError):
		return "local credential store access is unavailable; run `c6s doctor` without resetting account or vault state"
	case errors.As(err, &decryption):
		return fmt.Sprintf("hosted item %s at revision %d could not be decrypted with this profile's vault key; no items were changed", decryption.ItemID, decryption.Revision)
	case errors.As(err, &document):
		return fmt.Sprintf("hosted item %s at revision %d contains an unsupported or invalid typed-item document; no items were changed", document.ItemID, document.Revision)
	case errors.As(err, &rejection) && rejection.Code == "recovery_kit_required":
		return "create and export an active Recovery Kit from a trusted c6s app, then retry"
	case errors.As(err, &rejection) && rejection.Code == "key_generation_changed":
		return "the keys of your vault changed; run the command again"
	case errors.As(err, &rejection):
		return fmt.Sprintf("the server rejected the request (HTTP %d)", rejection.StatusCode)
	case errors.Is(err, remote.ErrRootless):
		return "this CLI cannot open or change item values; make this change in the c6s app on a trusted device"
	case errors.Is(err, remote.ErrHybridKeysLost):
		return err.Error()
	case errors.Is(err, remote.ErrVaultKeyMismatch):
		return "the vault has a new key that this CLI cannot confirm; run `c6s device revoke --yes`, then sign in and enroll it again"
	case errors.Is(err, remote.ErrRequestKeyUnavailable):
		return "this CLI does not hold the key for this request; use the CLI that created it"
	case errors.Is(err, remote.ErrNotRegistered):
		return "not enrolled; run `c6s device enroll`"
	case errors.Is(err, remote.ErrSessionExpired):
		return "session expired; run `c6s login` again"
	case errors.Is(err, remote.ErrRemoteRejected):
		return "the server rejected the request"
	case errors.Is(err, remote.ErrInvalidResponse):
		return "the server returned an invalid response"
	default:
		return "the remote service is unavailable"
	}
}

type remoteItemReadErrorOutput struct {
	Code           string `json:"code"`
	Message        string `json:"message"`
	HostedItemID   string `json:"hostedItemId"`
	HostedRevision uint64 `json:"hostedRevision"`
	WritesApplied  int    `json:"writesApplied"`
}

type vaultKeyMismatchOutput struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	KeyChanged        bool   `json:"keyChanged"`
	ConnectionChanged bool   `json:"connectionChanged"`
}

func writeVaultConnectionError(stderr io.Writer, machineReadable bool, err error) {
	if writeCredentialStoreError(stderr, err, machineReadable) {
		return
	}
	if errors.Is(err, remote.ErrVaultKeyMismatch) {
		if machineReadable {
			_ = json.NewEncoder(stderr).Encode(vaultKeyMismatchOutput{
				Code: "vault_key_mismatch", Message: "The server-provided vault key differs from this profile's stored key.",
				KeyChanged: false, ConnectionChanged: false,
			})
			return
		}
		fmt.Fprintln(stderr, "vault connection failed: the server-provided vault key differs from this profile's stored key; nothing was changed")
		return
	}
	message := remoteDeviceError(err)
	if errors.Is(err, remote.ErrApprovalRequired) {
		message = "approve the CLI device from the c6s app on a trusted iPhone first"
	}
	fmt.Fprintf(stderr, "vault connection failed: %s\n", message)
}

// deleteRemoteItem needs only the item's revision, so it also works on a CLI without the
// vault root, and never reads a value.
func deleteRemoteItem(ctx context.Context, itemID string, machineReadable bool, stdout, stderr io.Writer, profile account.Profile, token string, service remoteItemService) int {
	metadataService, ok := service.(remoteItemMetadataService)
	if !ok {
		fmt.Fprintln(stderr, "metadata-only item read unavailable")
		return 1
	}
	items, err := metadataService.ItemMetadata(ctx, profile, token, []string{itemID})
	if err != nil {
		writeRemoteItemReadError(stderr, machineReadable, err)
		return 1
	}
	for _, item := range items {
		if item.ID != itemID {
			continue
		}
		if err := service.Delete(ctx, profile, token, item.ID, item.Revision); err != nil {
			fmt.Fprintf(stderr, "remote item delete failed: %s\n", remoteDeviceError(err))
			return 1
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, map[string]any{"deleted": true, "id": item.ID, "revision": item.Revision + 1})
		}
		fmt.Fprintf(stdout, "Deleted remote item %s at revision %d\n", remoteItemPath(service, item.ID), item.Revision+1)
		return 0
	}
	fmt.Fprintf(stderr, "remote item not found: %s\n", itemID)
	return 1
}

func writeRemoteItemReadError(stderr io.Writer, machineReadable bool, err error) {
	if writeCredentialStoreError(stderr, err, machineReadable) {
		return
	}
	var decryption *remote.ItemDecryptionError
	if machineReadable && errors.As(err, &decryption) {
		_ = json.NewEncoder(stderr).Encode(remoteItemReadErrorOutput{
			Code:         "vault_item_decryption_failed",
			Message:      "The hosted item could not be decrypted with this profile's vault key.",
			HostedItemID: decryption.ItemID, HostedRevision: decryption.Revision, WritesApplied: 0,
		})
		return
	}
	var document *remote.ItemDocumentError
	if machineReadable && errors.As(err, &document) {
		_ = json.NewEncoder(stderr).Encode(remoteItemReadErrorOutput{
			Code:         "vault_item_document_invalid",
			Message:      "The hosted item contains an unsupported or invalid typed-item document.",
			HostedItemID: document.ItemID, HostedRevision: document.Revision, WritesApplied: 0,
		})
		return
	}
	fmt.Fprintf(stderr, "remote item read failed: %s\n", remoteDeviceError(err))
}

type deviceService interface {
	Setup() (deviceidentity.SetupResult, error)
	Status() (deviceidentity.StatusResult, error)
}

func runDevice(args []string, stdout, stderr io.Writer, service deviceService) int {
	if len(args) < 1 || len(args) > 2 ||
		(args[0] != "setup" && args[0] != "status") ||
		(len(args) == 2 && args[1] != "--json") {
		fmt.Fprintln(stderr, "usage: c6s device <setup|status> [--json]")
		return 2
	}
	machineReadable := len(args) == 2

	if args[0] == "setup" {
		result, err := service.Setup()
		if err != nil {
			if writeCredentialStoreError(stderr, err, machineReadable) {
				return 1
			}
			fmt.Fprintln(stderr, "device setup failed; no key material was printed")
			return 1
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, result)
		}
		verb := "restored"
		if result.Created {
			verb = "created"
		}
		fmt.Fprintf(stdout, "Device identity %s\n", verb)
		writeIdentity(stdout, result.Identity)
		return 0
	}

	result, err := service.Status()
	if err != nil {
		if writeCredentialStoreError(stderr, err, machineReadable) {
			return 1
		}
		fmt.Fprintln(stderr, "device status failed; no key material was printed")
		return 1
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, result)
	}
	if !result.Configured {
		fmt.Fprintln(stdout, "Device identity is not configured")
		return 0
	}
	fmt.Fprintln(stdout, "Device identity is configured")
	writeIdentity(stdout, *result.Identity)
	return 0
}

func encodeDeviceResult(stdout, stderr io.Writer, value any) int {
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		fmt.Fprintln(stderr, "encode device result failed")
		return 1
	}
	return 0
}

func writeIdentity(stdout io.Writer, identity deviceidentity.Identity) {
	fmt.Fprintf(stdout, "  ID: %s\n", identity.ShortIdentifier)
	fmt.Fprintf(stdout, "  Protection: %s\n", identity.Protection)
	fmt.Fprintf(stdout, "  Encryption fingerprint: %s\n", identity.EncryptionFingerprint)
	fmt.Fprintf(stdout, "  Signing fingerprint: %s\n", identity.SigningFingerprint)
}

type sessionDeviceBinder interface {
	CaptureRebind(account.Profile, deviceidentity.PublicIdentity) (remote.RetainedBinding, error)
	RebindCaptured(context.Context, account.Profile, string, remote.RetainedBinding) (remote.Device, error)
}

type currentAccountService interface {
	Current(context.Context, account.Profile, string) (remote.CurrentAccount, error)
}

type whoAmIResult struct {
	Profile          string    `json:"profile"`
	Default          bool      `json:"default"`
	Provider         string    `json:"provider"`
	Server           string    `json:"server"`
	UserID           string    `json:"userId"`
	OrganizationID   string    `json:"organizationId"`
	State            string    `json:"state"`
	AccountCreatedAt time.Time `json:"accountCreatedAt"`
	AccessExpiresAt  time.Time `json:"accessExpiresAt"`
	AutomaticRenewal bool      `json:"automaticRenewal"`
}

func runAccount(
	args []string, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store,
	login *account.LoginService, identity publicIdentityService, binder sessionDeviceBinder,
	current currentAccountService, defaultServer string,
) int {
	command := args[0]
	arguments := append([]string(nil), args[1:]...)
	machineReadable := false
	filtered := arguments[:0]
	for _, argument := range arguments {
		if argument == "--json" {
			machineReadable = true
		} else {
			filtered = append(filtered, argument)
		}
	}
	arguments = filtered

	if command == "whoami" {
		if len(arguments) != 0 {
			fmt.Fprintln(stderr, "usage: c6s [--profile <name>] whoami [--json]")
			return 2
		}
		profile, credential, err := loadAuthenticatedProfile(profiles, tokens)
		if err != nil {
			writeAuthenticatedProfileError(stderr, err, machineReadable)
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		verified, err := current.Current(ctx, profile, string(credential))
		cancel()
		if err != nil {
			if errors.Is(err, remote.ErrSessionExpired) {
				writeAuthenticationError(stderr, machineReadable, "session_ended", "session ended; run `c6s login` again")
			} else {
				writeAuthenticationError(stderr, machineReadable, "account_verification_failed", "account verification failed: "+remoteDeviceError(err))
			}
			return 1
		}
		if verified.ID != profile.UserID || verified.PersonalOrganizationID != profile.OrganizationID {
			writeAuthenticationError(stderr, machineReadable, "account_identity_mismatch", "account verification failed: the server returned a different account")
			return 1
		}
		document, err := profiles.List()
		if err != nil {
			writeAuthenticationError(stderr, machineReadable, "account_profile_unavailable", "account profiles could not be read")
			return 1
		}
		result := whoAmIResult{
			Profile: profile.Alias, Default: profile.ID == document.DefaultProfileID,
			Provider: profile.Provider, Server: profile.Server, UserID: verified.ID,
			OrganizationID: verified.PersonalOrganizationID, State: verified.State,
			AccountCreatedAt: verified.CreatedAt, AccessExpiresAt: profile.ExpiresAt,
			AutomaticRenewal: true,
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, result)
		}
		defaultLabel := ""
		if result.Default {
			defaultLabel = " (default)"
		}
		fmt.Fprintln(stdout, "Authenticated with c6s")
		fmt.Fprintf(stdout, "  Profile: %s%s\n", result.Profile, defaultLabel)
		fmt.Fprintf(stdout, "  Account: %s\n  Organization: %s\n", result.UserID, result.OrganizationID)
		fmt.Fprintf(stdout, "  Provider: %s\n  Server: %s\n", result.Provider, result.Server)
		fmt.Fprintf(stdout, "  State: %s\n  Access refresh: %s\n  Renewal: automatic\n", result.State, result.AccessExpiresAt.Format(time.RFC3339))
		return 0
	}

	if command == "login" {
		provider, alias, server := "google", "", defaultServer
		for len(arguments) > 0 {
			if len(arguments) < 2 {
				fmt.Fprintln(stderr, "usage: c6s login [--provider <google|apple>] [--name <profile>] [--server <origin>] [--json]")
				return 2
			}
			switch arguments[0] {
			case "--provider":
				provider = arguments[1]
			case "--name":
				alias = arguments[1]
			case "--server":
				server = arguments[1]
			default:
				fmt.Fprintln(stderr, "usage: c6s login [--provider <google|apple>] [--name <profile>] [--server <origin>] [--json]")
				return 2
			}
			arguments = arguments[2:]
		}
		if provider != "google" && provider != "apple" {
			fmt.Fprintln(stderr, "login provider must be google or apple")
			return 2
		}
		manager := account.Manager{Profiles: profiles, Tokens: tokens}
		owner, err := manager.CaptureLogin(server, alias)
		if err != nil {
			fmt.Fprintln(stderr, "login could not preserve the existing account state")
			return 1
		}
		defer owner.Close()
		bindings := map[string]remote.RetainedBinding{}
		bindingErrors := map[string]error{}
		if len(owner.Candidates()) > 0 {
			if identity == nil || binder == nil {
				fmt.Fprintln(stderr, "existing device credentials are unavailable")
				return 1
			}
			publicIdentity, err := identity.PublicIdentity()
			if err != nil {
				fmt.Fprintln(stderr, "existing device credentials are unavailable")
				return 1
			}
			for _, candidate := range owner.Candidates() {
				binding, err := binder.CaptureRebind(candidate, publicIdentity)
				if err != nil {
					bindingErrors[candidate.ID] = err
				} else {
					bindings[candidate.ID] = binding
				}
				if err != nil && owner.TargetID() == candidate.ID {
					fmt.Fprintln(stderr, "existing device registration could not be verified")
					return 1
				}
			}
		}
		fmt.Fprintln(stderr, "Opening your system browser for c6s login…")
		result, err := login.Login(context.Background(), server, provider)
		if err != nil {
			fmt.Fprintln(stderr, "login did not complete")
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		profile, err := manager.AdoptLogin(ctx, owner, result, alias, time.Now(), func(ctx context.Context, p account.Profile) error {
			if err := bindingErrors[p.ID]; err != nil {
				return err
			}
			binding, ok := bindings[p.ID]
			if !ok || binder == nil {
				return remote.ErrNotRegistered
			}
			_, err := binder.RebindCaptured(ctx, p, result.AccessToken, binding)
			return err
		})
		if err != nil {
			fmt.Fprintln(stderr, "login was not adopted; existing account and device state were preserved")
			return 1
		}

		if machineReadable {
			return encodeDeviceResult(stdout, stderr, profile)
		}
		fmt.Fprintf(stdout, "Logged in as %s\n", profile.Alias)
		fmt.Fprintf(stdout, "  Account: %s\n  Organization: %s\n  Access refresh: %s\n  Sign-in renews automatically on this device.\n",
			profile.UserID, profile.OrganizationID, profile.ExpiresAt.Format(time.RFC3339))
		return 0
	}

	if command == "logout" {
		if len(arguments) != 0 {
			fmt.Fprintln(stderr, "usage: c6s [--profile <name>] logout [--json]")
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		result, err := (account.Manager{Profiles: profiles, Tokens: tokens}).Logout(ctx, login)
		if err != nil {
			switch {
			case errors.Is(err, account.ErrCredentialRemoval):
				fmt.Fprintln(stderr, "account credential could not be removed")
			case errors.Is(err, account.ErrProfileRemoval):
				fmt.Fprintln(stderr, "account credential was removed, but account profile could not be removed")
			default:
				fmt.Fprintln(stderr, accountError(err))
			}
			return 1
		}
		if !result.RevocationConfirmed {
			fmt.Fprintln(stderr, "warning: local sign-out completed; remote session revocation could not be confirmed")
		}
		removed := result.Profile
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, removed)
		}
		fmt.Fprintf(stdout, "Logged out %s\n", removed.Alias)
		return 0
	}

	if command != "profile" || len(arguments) < 1 {
		fmt.Fprintln(stderr, "usage: c6s profile <list|default> [set <name>] [--json]")
		return 2
	}
	subcommand := arguments[0]
	arguments = arguments[1:]
	switch subcommand {
	case "list":
		if len(arguments) != 0 {
			fmt.Fprintln(stderr, "usage: c6s profile list [--json]")
			return 2
		}
		document, err := profiles.List()
		if err != nil {
			fmt.Fprintln(stderr, "account profiles could not be read")
			return 1
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, document)
		}
		if len(document.Profiles) == 0 {
			fmt.Fprintln(stdout, "No accounts are configured")
			return 0
		}
		for _, profile := range document.Profiles {
			marker := " "
			if profile.ID == document.DefaultProfileID {
				marker = "*"
			}
			fmt.Fprintf(stdout, "%s %-20s %s  %s  profile=%q\n", marker, profile.Alias, profile.UserID, profile.Server, profile.ID)
		}
		return 0
	case "default":
		if len(arguments) > 0 && (len(arguments) != 2 || arguments[0] != "set") {
			fmt.Fprintln(stderr, "usage: c6s profile default [set <name>] [--json]")
			return 2
		}
		var profile account.Profile
		var err error
		if len(arguments) == 2 {
			profile, err = profiles.SetDefault(arguments[1])
		} else {
			document, loadErr := profiles.List()
			if loadErr != nil {
				err = loadErr
			} else if len(document.Profiles) == 0 {
				err = account.ErrNoAccount
			} else if document.DefaultProfileID == "" {
				fmt.Fprintln(stderr, "no default profile is configured; run `c6s profile default set <name>`")
				return 1
			} else {
				profile, err = profiles.Resolve(document.DefaultProfileID)
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, accountError(err))
			return 1
		}
		if machineReadable {
			return encodeDeviceResult(stdout, stderr, profile)
		}
		if len(arguments) == 2 {
			fmt.Fprintf(stdout, "Default profile set to %s\n", profile.Alias)
		} else {
			fmt.Fprintf(stdout, "%s (%s)\n", profile.Alias, profile.UserID)
		}
		return 0
	default:
		fmt.Fprintln(stderr, "usage: c6s profile <list|default> [set <name>] [--json]")
		return 2
	}
}

func accountError(err error) string {
	switch {
	case errors.Is(err, account.ErrNoAccount):
		return "no account is configured; run `c6s login`"
	case errors.Is(err, account.ErrAccountNotFound):
		return "account profile was not found"
	case errors.Is(err, account.ErrAmbiguousProfile):
		return "multiple profiles are configured; run `c6s profile default set <name>` or pass `--profile <name>`"
	default:
		return "account profiles could not be read"
	}
}

func runProtocol(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "verify" && args[0] != "inspect") {
		fmt.Fprintln(stderr, "usage: c6s protocol <verify|inspect>")
		return 2
	}

	if args[0] == "verify" {
		if err := application.VerifyProtocolFixture(); err != nil {
			fmt.Fprintf(stderr, "protocol fixture verification failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "approval-v1 fixture verified")
		return 0
	}

	result, err := application.InspectProtocolFixture()
	if err != nil {
		fmt.Fprintf(stderr, "inspect protocol fixture: %v\n", err)
		return 1
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintf(stderr, "encode protocol inspection: %v\n", err)
		return 1
	}
	return 0
}
