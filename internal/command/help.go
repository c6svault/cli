package command

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

type helpSpec struct {
	summary  string
	usage    []string
	commands map[string]string
}

var helpSpecs = map[string]helpSpec{
	"org": {"Read organizations, memberships and vaults, and ask the owner's iPhone for what a CLI can't do in them. Membership does not grant vault, device, approval or execution access.", []string{"c6s [--profile <name>] org <command> [options]"}, map[string]string{"list": "List organizations for the selected account", "members": "Read one organization's memberships", "result": "Get the result of an approved organization request", "team": "List or change an organization's teams", "vault": "List or change an organization's vaults"}},

	"org vault":               {"List an organization's vaults, or ask the owner's iPhone to make or name one or to change who is in one. For items use `c6s item` with --remote.", []string{"c6s [--profile <name>] org vault <command> [options]"}, map[string]string{"add-team": "Give a team access to a vault", "create": "Make a vault", "list": "List vaults and their people", "remove-person": "End a person's access to a vault", "remove-team": "End a team's access to a vault", "rename": "Name a vault"}},
	"org vault list":          {"List the vaults that you can open, with your role and, in a vault that you manage, who has access. Needs no approval. This CLI can read a vault after you opened it in c6s on your iPhone once.", []string{organizationVaultListUsage[len("usage: "):]}, nil},
	"org vault create":        {"Make a vault in an organization and print its ID.", []string{organizationUsages["vault create"][len("usage: "):]}, nil},
	"org vault rename":        {"Name a vault.", []string{organizationUsages["vault rename"][len("usage: "):]}, nil},
	"org vault remove-person": {"End a person's access to a vault. Change the passwords that they knew. People are added in the app.", []string{organizationUsages["vault remove-person"][len("usage: "):]}, nil},
	"org vault add-team":      {"Give a team access to a vault, or change its role there. Everyone in the team gets the vault, after one of its managers confirmed it in the app.", []string{organizationUsages["vault add-team"][len("usage: "):]}, nil},
	"org vault remove-team":   {"End a team's access to a vault. Access that a person got by name stays.", []string{organizationUsages["vault remove-team"][len("usage: "):]}, nil},
	"org team":                {"List an organization's teams, or ask the iPhone of an owner or admin to change them. Who is in a team gets the team's vaults.", []string{"c6s [--profile <name>] org team <command> [options]"}, map[string]string{"add-person": "Put a person in a team", "create": "Make a team", "delete": "Delete a team", "list": "List teams and their people", "remove-person": "Take a person out of a team", "rename": "Name a team"}},
	"org team list":           {"List an organization's teams, who is in them, the vaults that you can open, and the people who can be put in a team. Needs no approval. Names are as the server has them; only the app checks who signed them.", []string{organizationTeamListUsage[len("usage: "):]}, nil},
	"org team create":         {"Make a team in an organization and print its ID.", []string{organizationUsages["team create"][len("usage: "):]}, nil},
	"org team rename":         {"Name a team.", []string{organizationUsages["team rename"][len("usage: "):]}, nil},
	"org team delete":         {"Delete a team. Who got a vault only through it loses the vault at once.", []string{organizationUsages["team delete"][len("usage: "):]}, nil},
	"org team add-person":     {"Put a person in a team. `c6s org team list` shows who can be put in one; others are invited in the app. A manager of each vault then confirms the access in the app.", []string{organizationUsages["team add-person"][len("usage: "):]}, nil},
	"org team remove-person":  {"Take a person out of a team. What they got only through it ends at once. Change the passwords that they knew.", []string{organizationUsages["team remove-person"][len("usage: "):]}, nil},
	"org result":              {"Get the result of an approved organization request. It can be collected once, within 1 hour of the approval.", []string{organizationUsages["result"][len("usage: "):]}, nil},

	"org list":             {"List the selected account's server-verified Personal and Team organizations and roles. This does not switch accounts or organizations.", []string{"c6s [--profile <name>] org list [--json]"}, nil},
	"org members":          {"Read memberships for an explicit organization identifier.", []string{"c6s [--profile <name>] org members list <organization-id> [--json]"}, map[string]string{"list": "List organization memberships"}},
	"org members list":     {"List bounded, value-free memberships for the specified organization ID. Use `c6s org list` to find the ID. The server checks access. This does not switch organizations; the Personal organization and credential scope are unchanged.", []string{"c6s [--profile <name>] org members list <organization-id> [--json]"}, nil},
	"doctor":               {"Diagnose this executable and current-session credential-store availability without reading credentials or contacting the server. Success means the report completed, not that authentication works.", []string{"c6s doctor [--json]"}, nil},
	"attachment":           {"Manage encrypted files without revealing contents.", []string{"c6s attachment <command> [options]"}, map[string]string{"list": "List one remote item's attachments", "upload": "Encrypt and upload a file, or resume an exact upload journal", "policy": "Change one existing file policy, or resume its exact journal", "delete": "Permanently delete one file"}},
	"attachment delete":    {"Permanently delete one attachment at its exact revision. The file cannot be restored. " + organizationFileHelp, []string{"c6s [--profile <name>] attachment delete <item> <attachment-id> --revision <revision> --yes [--json]"}, nil},
	"attachment policy":    {"Change only an existing attachment's policy while preserving its ID and original bytes. Re-encryption creates the next revision; keep the private journal if interrupted. Agent use still needs separate approval.", []string{"c6s [--profile <name>] attachment policy <item-id> <attachment-id> --revision <revision> --agent-policy <policy> [--journal <new-path>] [--json]", "c6s [--profile <name>] attachment policy --resume <journal> [--json]"}, nil},
	"attachment list":      {"List exact attachment identifiers, revisions, metadata, and agent policy. " + organizationFileHelp, []string{"c6s attachment list <item> [--json]"}, nil},
	"attachment upload":    {"Add one encrypted file to an existing remote item. Default policy is reference_only; upload never grants agent use. Keep the private ciphertext-only journal to resume safely. " + organizationFileHelp, []string{"c6s [--profile <name>] attachment upload <item> --file <path> [--name <filename>] [--media-type <type>] [--agent-policy <policy>] [--journal <new-path>] [--json]", "c6s [--profile <name>] attachment upload --resume <journal> [--json]"}, nil},
	"channel":              {"Show the active release channel.", []string{"c6s channel [--json]"}, nil},
	"device":               {"Manage trusted and pending devices.", []string{"c6s device <command> [options]"}, map[string]string{"approve": "Recover one exact pending native device", "enroll": "Enroll this CLI device with c6s", "list": "List account devices", "remote-status": "Show server-side enrollment status", "rename": "Rename one exact device", "revoke": "Revoke this CLI device for the selected profile", "setup": "Create the local device identity", "status": "Show local device status"}},
	"device approve":       {"Use this trusted CLI to recover one exact pending iOS or macOS device.", []string{"c6s device approve <device-id> [--json]"}, nil},
	"device enroll":        {"Enroll this CLI device with c6s.", []string{"c6s device enroll [--json]"}, nil},
	"device list":          {"List non-secret device metadata for the selected account.", []string{"c6s device list [--state <pending|trusted|revoked>] [--kind <ios|macos|windows|cli>] [--json]"}, nil},
	"device remote-status": {"Show server-side device enrollment status.", []string{"c6s device remote-status [--json]"}, nil},
	"device rename":        {"Change only one device's display name.", []string{"c6s device rename <device-id> <name> [--json]"}, nil},
	"device revoke":        {"Revoke this CLI device and remove its selected-profile credentials.", []string{"c6s device revoke --yes [--json]"}, nil},
	"device setup":         {"Create the local device identity.", []string{"c6s device setup [--json]"}, nil},
	"device status":        {"Show local device status.", []string{"c6s device status [--json]"}, nil},
	"import":               {"Import secrets from another vault.", []string{"c6s import <command> [options]"}, map[string]string{"bitwarden": "Import a Bitwarden JSON export"}},
	"import bitwarden":     {"Import a Bitwarden JSON export from standard input.", []string{"c6s import bitwarden [--yes] [--json] < bitwarden.json"}, nil},
	"item":                 {"Manage vault items.", []string{"c6s item <command> [options]"}, map[string]string{"change": "Create or edit remote items, with approval where it is needed", "create": "Create an item", "delete": "Delete an item", "edit": "Edit item metadata", "group": "Assign one hosted ungrouped item", "inspect": "Inspect an item", "list": "List items", "move": "Move an item to another vault", "policy": "Change one field policy without reading its value", "remove-field": "Remove an item field", "reveal": "Reveal an item field", "set": "Set an item field from standard input", "share": "Ask for a link that shares a copy of an item", "share-link": "Get the link of an approved share"}},
	"item change":          {"Create or edit up to 8 items in the connected Personal vault, or in an organization's vault with --vault, which needs no approval. In the Personal vault, a CLI without the vault key saves new items, and items for which every field value is given again, without approval. Any other change asks for one approval on the owner's iPhone.", []string{itemChangeUsage[len("usage: "):]}, nil},
	"item create":          {"Create a local item and optionally register it in the connected Personal vault, or create one in an organization's vault.", []string{"c6s item create --kind <kind> --title <title> [--favorite] [--remote --yes] [--json]", "c6s item create --remote --vault <vault> --kind <kind> --title <title> [--json]"}, nil},
	"item delete":          {"Delete a local or remote vault item. A remote one is deleted with its files.", []string{"c6s item delete <item-id> --yes [--json]", "c6s item delete <item> --remote --yes [--json]"}, nil},
	"item edit":            {"Edit local or remote vault item metadata.", []string{"c6s item edit <item-id> [--title <title>] [--kind <kind>] [--favorite <true|false>] [--json]", "c6s item edit <item> --remote [--title <title>] [--kind <kind>] [--json]"}, nil},
	"item group":           {"Assign one exact ungrouped hosted item using an owner-supplied concealed group name.", []string{remoteGroupUsage[len("usage: "):]}, nil},
	"item inspect":         {"Inspect a local or remote vault item without revealing secret values.", []string{"c6s item inspect <item-id> [--json]", "c6s item inspect <item> --remote [--json]"}, nil},
	"item list":            {"List local or remote vault items.", []string{"c6s item list [--json]", "c6s item list --remote [--vault <vault>] [--json]", remoteGroupListUsage[len("usage: "):]}, nil},
	"item move":            {"Move an item between the vaults of an organization, or between one and the Personal vault, after approval on the iPhone. The item and its files get new IDs.", []string{organizationUsages["move"][len("usage: "):]}, nil},
	"item policy":          {"Change one existing field's agent-use policy without reading its value.", []string{"c6s item policy <item-id> --field <label-or-id> --agent-policy <reference_only|approved_injection|never_agent> [--json]", "c6s item policy <item> --remote --field <label-or-id> --agent-policy <reference_only|approved_injection|never_agent> [--json]"}, nil},
	"item remove-field":    {"Remove a field from a vault item.", []string{"c6s item remove-field <item-id> --field <label-or-id> --yes [--json]"}, nil},
	"item reveal":          {"Reveal a vault item field.", []string{"c6s item reveal <item-id> --field <label-or-id> --show [--json]"}, nil},
	"item set":             {"Set a vault item field using an exact value read from standard input.", []string{"c6s item set <item-id> --field <label> --value-stdin [--strip-final-newline] [--kind <kind>] [--agent-policy <policy>] [--json]", remoteItemSetUsage[len("usage: "):]}, nil},
	"item share":           {"Ask the owner to share an encrypted copy of one item with named mailboxes, and print the link after approval on the iPhone. Each recipient opens it with an emailed code. The copy has every field unless --field names some, opens once and expires after 1 day. This CLI never sees the values.", []string{itemShareUsage[len("usage: "):]}, nil},
	"item share-link":      {"Get the link of an approved share request. It can be collected once, within 1 hour of the approval.", []string{itemShareLinkUsage[len("usage: "):]}, nil},
	"login":                {"Sign in to c6s in the system browser.", []string{"c6s login [--provider <google|apple>] [--name <profile>] [--server <origin>] [--json]"}, nil},
	"logout":               {"Sign out of the selected c6s profile.", []string{"c6s [--profile <name>] logout [--json]"}, nil},
	"mcp":                  {"Start the c6s MCP server pinned to one profile.", []string{"c6s [--profile <name>] mcp"}, nil},
	"otp":                  {"Request approved one-time codes. The authenticator setup key never reaches this CLI.", []string{"c6s otp <command> [options]"}, map[string]string{"get": "Read the current code of an approved session", "request": "Request one just-in-time TOTP injection", "session": "Request a timed session for one authenticator field"}},
	"otp get":              {"Read the current code of an approved OTP session, with its expiry.", []string{"c6s [--profile <name>] otp get <request-id> [--min-validity <duration>] [--json]"}, nil},
	"otp session":          {"Ask the owner to approve reading one authenticator field's codes for a fixed time.", []string{"c6s [--profile <name>] otp session <item-id> [--field <field-id>] [--duration <duration>] [--summary <text>] [--approval-ttl <duration>] [--json]", "c6s [--profile <name>] otp session <organization-id>/<vault-id>/<item-id> [--field <field-id>] [--revision <n>] [options]"}, nil},
	"otp request":          {"Request one approval-bound TOTP injection generated only when the exact process starts. An organization's item is <organization-id>/<vault-id>/<item-id>, as `c6s item list --remote --vault <vault>` prints it.", []string{"c6s otp request --summary <text> --inject <item-id>:<field-id>:<revision>:<ENV> [--json] -- <absolute-executable> [args...]"}, nil},
	"protocol":             {"Inspect the local security protocol.", []string{"c6s protocol <command>"}, map[string]string{"inspect": "Print protocol metadata", "verify": "Verify protocol fixtures"}},
	"protocol inspect":     {"Print local security protocol metadata.", []string{"c6s protocol inspect"}, nil},
	"protocol verify":      {"Verify local security protocol fixtures.", []string{"c6s protocol verify"}, nil},
	"profile":              {"Manage local account profiles.", []string{"c6s profile <command> [options]"}, map[string]string{"default": "Show or set the default profile", "list": "List configured profiles"}},
	"profile default":      {"Show or set the stored fallback default profile. This does not select a different account for an existing process.", []string{"c6s profile default [--json]", "c6s profile default set <name> [--json]"}, nil},
	"profile list":         {"List configured profiles and stable local profile IDs; * marks the stored fallback default.", []string{"c6s profile list [--json]"}, nil},
	"request":              {"Request and use approval-gated secrets without printing their values.", []string{"c6s request <command> [options]"}, map[string]string{"config": "Read or set default approval and execution windows", "create": "Create an approval request", "end": "End an approved request early", "execute": "Run an approved request", "inspect": "Inspect a request", "list": "List requests", "wait": "Wait for a decision and optionally execute"}},
	"request create":       {"Create an approval request for an exact process and protected bindings. An organization's item is <organization-id>/<vault-id>/<item-id>, as `c6s item list --remote --vault <vault>` prints it.", []string{"c6s request create --summary <text> (--inject <item>:<field-id>:<revision>:<ENV> | --inject-file <item>:<attachment-id>:<revision>:<ENV>) [--inject ...] [--inject-totp ...] [--inject-file ...] [--cwd <absolute-path>] [--approval-ttl <duration>] [--execution-ttl <duration>] [--json] -- <absolute-executable> [args...]"}, nil},
	"request config":       {"Read or set channel-local timing defaults without authentication.", []string{"c6s request config [--approval-ttl <duration>] [--execution-ttl <duration>] [--reset] [--json]"}, nil},
	"request end":          {"End an approved request or OTP session early. Nothing further is released.", []string{"c6s request end <request-id> [--json]"}, nil},
	"request execute":      {"Run an approved request with one-time secret injection.", []string{"c6s request execute <request-id> [--json]"}, nil},
	"request inspect":      {"Inspect an approval request without revealing secret values.", []string{"c6s request inspect <request-id> [--json]"}, nil},
	"request list":         {"List approval requests. A request that this CLI cannot read, such as another CLI's, shows only its times and state (detailsUnavailable in JSON).", []string{"c6s request list [--state <pending|approved|rejected|expired>] [--json]"}, nil},
	"request wait":         {"Wait for a terminal decision without extending request or grant expiry.", []string{"c6s request wait <request-id> [--timeout <duration>] [--execute] [--json]"}, nil},
	"vault":                {"Manage the local or remote vault.", []string{"c6s vault <command> [options]"}, map[string]string{"connect": "Connect the local and remote vaults", "export": "Create an owner-only password-protected hosted backup", "import": "Preview or resume additive restoration from an encrypted backup", "init": "Initialize the local vault", "reconcile": "Recover a tombstoned local item under a new hosted ID", "remote-status": "Show remote vault status", "remove-key": "Remove the vault key from this CLI for good", "resolve": "Resolve one active bootstrap conflict without losing either branch", "status": "Show local vault status", "upload": "Perform an explicit initial local-to-hosted upload", "verify": "Verify an encrypted backup offline without revealing values"}},
	"vault connect":        {"Connect the local vault to c6s.", []string{"c6s vault connect [--json]"}, nil},
	"vault export":         {"Owner-only complete hosted backup, including files, protected by a separate password. Excludes unsynchronized local branches and account/recovery keys.", []string{"c6s vault export --remote --out <new-file> --password-stdin [--json]"}, nil},
	"vault verify":         {"Verify an encrypted archive offline and print counts only; no login or Keychain access.", []string{"c6s vault verify --file <archive> --password-stdin [--json]"}, nil},
	"vault import":         {"Preview additive restoration into an exact connected vault. --yes requires an encrypted journal; preserve it to resume without overwriting existing items.", []string{"c6s vault import --remote --file <archive> --into <vault-id> --password-stdin [--journal <file>] [--yes] [--json]"}, nil},
	"vault init":           {"Initialize the local vault.", []string{"c6s vault init [--json]"}, nil},
	"vault remote-status":  {"Show remote vault connection status.", []string{"c6s vault remote-status [--json]"}, nil},
	"vault remove-key":     {"Remove the vault key from this CLI. This cannot be undone. The CLI can still list items, create, replace and delete them, upload files, and use values you approve. Other edits then need one iPhone approval, and it can no longer export or restore the vault, approve devices or change a file's policy. Another trusted c6s app must hold the key. Open that app once afterwards; until then creating needs approval and uploading is unavailable.", []string{"c6s vault remove-key --yes [--json]"}, nil},
	"vault reconcile":      {"Copy one exact local item blocked by a confirmed hosted tombstone into a new encrypted hosted item.", []string{"c6s vault reconcile <local-item-id> --tombstone-revision <revision> --keep-local-as-new --yes [--json]"}, nil},
	"vault resolve":        {"Keep one exact active hosted branch and preserve the losing local branch as a local-only encrypted copy.", []string{"c6s vault resolve <local-item-id> --hosted-item-id <id> --hosted-revision <revision> --keep-remote --preserve-local-as-copy --yes [--json]"}, nil},
	"vault status":         {"Show local vault status.", []string{"c6s vault status [--json]"}, nil},
	"vault upload":         {"Explicit initial registration into a connected hosted vault. --item selects exactly one local item; this is not continuous sync and never overwrites divergent hosted data.", []string{"c6s vault upload [--item <local-item-id>] --yes [--json]"}, nil},
	"version":              {"Print the CLI version.", []string{"c6s version"}, nil},
	"whoami":               {"Show the server-verified selected c6s account.", []string{"c6s [--profile <name>] whoami [--json]"}, nil},
}

var commandOptions = map[string][]string{
	"otp get": {
		"--min-validity <duration> Whole seconds 0s–60s, below the OTP period (default 5s)",
		"Reading does not start, extend or use up the session. No offline fallback exists",
		"Stdout contains the code; --json adds expiresAt and sessionExpiresAt. Treat it as sensitive",
	},
	"otp session": {
		"--field <field-id>   Required if the item has more than one TOTP field",
		"--duration <duration> Session length from the moment of approval, 1s to 24h (default configured execution window)",
		"--summary <text>     Describe why the codes are needed",
		"--approval-ttl <duration> Override the configured approval window",
		"End early with `c6s request end <request-id>`; a code already read cannot be recalled",
	},
	"attachment policy": {
		"--revision <revision> Require this exact ready revision; concurrent changes fail",
		"--agent-policy <policy> Set reference_only, approved_injection, or never_agent",
		"--journal <new-path> Save ciphertext-only retry state before any remote write",
		"--resume <journal> Resume the exact policy change; do not combine with mutation options",
		"Unchanged policy creates no revision; changed policy temporarily makes the file unavailable",
		"List metadata after completion and use the new revision for a separately approved request",
	},
	"vault upload": {
		"--item <local-item-id> Upload only this exact local item; no title or wildcard matching",
		"--yes                 Confirm initial registration (without --item: all eligible local items)",
	},
	"attachment upload": {
		"--file <path>        Read exact bytes from a regular, non-symlink file (up to 16 MiB minus 28 bytes)",
		"--name <filename>    Set encrypted display name (default: source basename)",
		"--media-type <type>  Set encrypted MIME type (default: application/octet-stream)",
		"--agent-policy <policy> reference_only (default), approved_injection, or never_agent",
		"--journal <new-path> Save ciphertext-only retry state (default: private c6s cache)",
		"--resume <journal>   Retry the exact upload; do not combine with file, item, or metadata options",
		"approved_injection still requires a separately approved exact request before file use",
	},
	"item change": {
		"--input-stdin        Read one JSON object: {\"summary\":\"...\",\"changes\":[...]}",
		"New item             {\"title\":\"...\",\"kind\":\"login\",\"group\":\"...\",\"fields\":[{\"label\":\"Password\",\"kind\":\"concealed\",\"value\":\"...\"}]}",
		"Edit                 {\"itemId\":\"itm_...\",\"title\":\"...\",\"fields\":[{\"field\":\"Password\",\"value\":\"...\"},{\"label\":\"Port\",\"kind\":\"text\",\"value\":\"5432\"}]}",
		"field                Selects an existing field by label or ID; an entry without it adds a field",
		"--no-wait            Return after asking; continue with c6s request wait <request-id>",
		"--vault <vault>      Change items of an organization's vault, always without approval",
		"Without approval     A new item, or a value for every field of an item and no other change to it",
		"Otherwise the iPhone writes the items after approval. This CLI never receives a stored value.",
		"item create, set, edit, policy and group follow the same rule on a CLI without the vault key",
	},
	"item create":  organizationItemHelp,
	"item delete":  organizationItemHelp,
	"item edit":    organizationItemHelp,
	"item group":   organizationItemHelp,
	"item inspect": organizationItemHelp,
	"item list":    organizationItemHelp,
	"item policy":  organizationItemHelp,
	"item move": {
		"--revision <n>       The item's revision, from `item inspect`",
		"--from <vault>       Where the item is: <organization-id>/<vault-id>, or personal",
		"--to <vault>         Where it goes, in the same form",
	},
	"item set": {
		"--field <label-or-id> Set the field with this label or ID (remote matches must be unique)",
		"--remote              Update the hosted vault using the current trusted device",
		"<item>                <item-id>, or <organization-id>/<vault-id>/<item-id> in an organization's vault",
		"--create-field        Remote only: add a missing field; requires --kind",
		"--value-stdin         Read the exact UTF-8 value; preserve every line ending",
		"--strip-final-newline Remove exactly one final LF or CRLF from stdin",
		"--kind <kind>         Set the semantic field kind (local default concealed; remote preserves existing kind)",
		"--agent-policy <policy> Set reference_only, approved_injection, or never_agent",
	},
	"request create": {
		"--summary <text>     Describe the action being approved",
		"--inject <binding>   Bind item:field:revision to an environment variable; repeatable",
		"--inject-totp <binding> Bind a TOTP seed for derived-code injection",
		"--inject-file <binding> Bind an approved private attachment path",
		"--approval-ttl <duration> Override the configured approval window (built-in 15m)",
		"--execution-ttl <duration> Override the configured signed execution window (built-in 15m)",
		"Timing options accept whole seconds from 1s to 24h; request options override request config",
		"--cwd <path>         Set the process working directory",
		"Inputs are checked before posting; approval is still required before execution",
	},
	"request config": {
		"--approval-ttl <duration> Save the default approval window",
		"--execution-ttl <duration> Save the default signed execution window",
		"--reset Restore both built-in 15m defaults; omit options to read effective settings",
		"Settings are channel-local and affect future requests; no existing request changes",
	},
	"request execute": {
		"Nonempty short values are supported; child output is suppressed for 1-3 byte protected inputs",
		"JSON reports outputSuppressed and exitCode; a consumed grant must not be retried",
	},
	"otp request": {
		"--summary <text>     Describe the action being approved",
		"--inject <binding>   Bind one TOTP item:field:revision to an environment variable",
		"--approval-ttl <duration> / --execution-ttl <duration> Override configured windows",
		"After approval, use `c6s request wait <request-id> --execute`; the fresh code is never returned",
	},
	"request list": {
		"--state <state>      Filter by pending, approved, rejected, or expired",
	},
	"device list": {
		"--state <state>      Filter by pending, trusted, or revoked",
		"--kind <kind>        Filter by ios, macos, windows, or cli registrations",
		"Both filters must match; cli is a registration kind, not a host operating system.",
	},
	"request wait": {
		"--timeout <duration> Stop waiting locally after 1s–24h (default configured approval window, built-in 15m)",
		"--execute            Consume the one-time grant and run immediately after approval",
		"Without --execute, only status is read; no grant is fetched or consumed.",
		"Keep the same --profile and request ID. Waiting does not extend expiry.",
		"--json: success on stdout; typed wait diagnostics on stderr. Do not recreate on timeout.",
	},
}

// Your role in the vault decides what these commands can do there.
const organizationFileHelp = "An organization's item is <organization-id>/<vault-id>/<item-id>; its files never change, so they are always at revision 1."

var organizationItemHelp = []string{
	"<vault>              An organization's vault: <organization-id>/<vault-id>, as `org vault list` prints it",
	"<item>               <item-id>, or <organization-id>/<vault-id>/<item-id> in an organization's vault",
}

func handleHelp(args []string, stdout, stderr io.Writer) (bool, int) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, usage)
		return true, 0
	}
	if args[0] == "help" {
		if len(args) == 1 {
			fmt.Fprint(stdout, usage)
			return true, 0
		}
		path := strings.Join(args[1:], " ")
		spec, ok := helpSpecs[path]
		if !ok {
			fmt.Fprintf(stderr, "unknown help topic: %s\n", path)
			return true, 2
		}
		writeCommandHelp(stdout, path, spec)
		return true, 0
	}

	helpAt := -1
	for index, argument := range args {
		if argument == "--" {
			break
		}
		if argument == "-h" || argument == "--help" {
			helpAt = index
			break
		}
	}
	if helpAt < 0 {
		return false, 0
	}
	path, spec, ok := longestHelpPath(args[:helpAt])
	if !ok {
		return false, 0
	}
	writeCommandHelp(stdout, path, spec)
	return true, 0
}

func longestHelpPath(args []string) (string, helpSpec, bool) {
	for length := len(args); length > 0; length-- {
		path := strings.Join(args[:length], " ")
		if spec, ok := helpSpecs[path]; ok {
			return path, spec, true
		}
	}
	return "", helpSpec{}, false
}

func writeCommandHelp(output io.Writer, path string, spec helpSpec) {
	fmt.Fprintf(output, "c6s %s — %s\n\nUsage:\n", path, spec.summary)
	for _, line := range spec.usage {
		fmt.Fprintf(output, "  %s\n", line)
	}
	if len(spec.commands) > 0 {
		fmt.Fprintln(output, "\nCommands:")
		names := make([]string, 0, len(spec.commands))
		for name := range spec.commands {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(output, "  %-14s %s\n", name, spec.commands[name])
		}
	}
	fmt.Fprintln(output, "\nOptions:")
	for _, option := range commandOptions[path] {
		fmt.Fprintf(output, "  %s\n", option)
	}
	if helpUsesJSON(spec) {
		fmt.Fprintln(output, "  --json               Print machine-readable JSON")
	}
	fmt.Fprintln(output, "  -h, --help           Show help for this command")
	if len(spec.commands) > 0 {
		fmt.Fprintf(output, "\nRun `c6s help %s <command>` for details about a subcommand.\n", path)
	}
}

func helpUsesJSON(spec helpSpec) bool {
	for _, line := range spec.usage {
		if strings.Contains(line, "--json") {
			return true
		}
	}
	return false
}
