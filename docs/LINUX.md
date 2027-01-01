# Ubuntu GNOME CLI preview and development

This adds the existing CLI software-key model to the owner's Secret Service,
without changing hosted enrollment, approval or encryption formats. The public
preview publishes Linux x86_64 packages separately from the macOS stable release.

## Public preview installation

Use an existing Ubuntu GNOME desktop session and persistent unlocked default
keyring. A headless SSH/container session without Secret Service cannot perform
credential operations; installing a binary does not create that session.

```sh
sudo apt install curl ca-certificates python3 openssh-client
curl -fsSL https://github.com/c6svault/cli/releases/latest/download/install-linux.sh | sh
export PATH="$HOME/.local/bin:$PATH"
c6s version
c6s channel
c6s protocol verify
c6s doctor --json
```

The installer verifies publisher-signed checksums before using the archive,
checks Linux x86_64 and the binary's version/channel, and atomically replaces
`~/.local/bin/c6s`. It refuses symlink executable destinations and directory
ancestors. Notices go to `${XDG_DATA_HOME:-$HOME/.local/share}/c6s/c6s`.
`C6S_INSTALL_DIR` accepts another absolute installation directory.
Shell startup, account and encrypted-vault state are not modified.

For a fixed version, use the immutable release installer:

```sh
curl -fsSL https://github.com/c6svault/cli/releases/download/v1.2.3/install-linux.sh -o install-linux.sh
C6S_VERSION=v1.2.3 sh install-linux.sh
```

These packages use the existing `stable` CLI channel and production server.
Linux platform support remains a preview: native CI and signed public artifacts
do not complete live owner OAuth/enrollment, exact approved execution/replay
acceptance or the supported Ubuntu-version matrix. No Linux ARM64 package is
published. See [Releases](RELEASE.md) for artifact verification.

## Build and install the isolated development channel

Use Go 1.27+ on Ubuntu GNOME. A CGO-free executable requires no libsecret headers
or C compiler; race tests require a C compiler. Run from trusted checked-out source:

```sh
go test ./...
go test -race ./...
go vet ./...
sh scripts/test-install-dev.sh
sh scripts/install-dev.sh
~/.local/bin/c6s-dev version
~/.local/bin/c6s-dev channel
~/.local/bin/c6s-dev doctor --json
~/.local/bin/c6s-dev protocol verify
```

The default destination is `~/.local/bin/c6s-dev`; `C6S_INSTALL_DIR` may select
another absolute directory. Project/dependency notices are installed under
`${XDG_DATA_HOME:-$HOME/.local/share}/c6s/c6s-dev`. The installer validates the dev
channel before publication, atomically replaces the binary and refuses direct
symlink/nonregular executable destinations. It leaves PATH, shell startup and
account/vault/MCP configuration to the owner. Dirty source is marked `.dirty` in
the version. Dev credentials/state are separate from stable and beta, and the
dev channel's default server remains Alpha. Select an intended reviewed server
explicitly with `login --server <origin>` when performing live owner acceptance.

## Credential session and limits

Use the intended user's existing `DBUS_SESSION_BUS_ADDRESS` for a local Unix bus
and an already unlocked persistent `default` keyring (Ubuntu normally uses GNOME
Keyring's login collection). The adapter verifies the socket peer UID, uses D-Bus
EXTERNAL authentication and pins the Secret Service's unique owner. It neither
starts a bus/service, creates a keyring, opens owner prompts, unlocks a collection
nor falls back to a plaintext file or environment credential.

Protection is `linux-secret-service`: exportable software keys enter CLI memory,
and the service owns their at-rest storage/locking policy. The standard `plain`
session transfers bytes over the UID-checked Unix bus without transport encryption.
Same-user processes, administrators and compromised hosts are outside this model.
It provides no hardware, biometric, app-isolation or automatic screen-lock claim.
GNOME may label a binary read `text/plain`; the value remains opaque bytes.

All channel/service/account pairs have separate hashed lookup attributes. The
adapter searches only the resolved default collection and rejects ambiguous
matching entries, malformed values, locked items and unavailable stores. Values
are bounded to 1–65536 bytes. Lock files in the OS user's shared
`~/.cache/c6s-credential-locks` directory contain no credentials. Separate setup
and credential-operation locks serialize CLI processes; calls/timeouts never
silently replace an incomplete identity or erase a profile.

`doctor` reads only bus/collection metadata, never items or credentials. Its
success does not verify an account or prove at-rest encryption/password strength.
`secret_service_locked` means the owner must unlock the existing keyring in the
same login session before retrying. Missing service/session/collection, denial,
interaction, invalid state and timeout have separate value-free codes. Headless
SSH/container sessions lacking this service fail clearly and preserve state.

## Native verification and remaining acceptance

Explicit native tests write unique synthetic entries in the current user's
existing service and delete only those entries. They never read real credential
entries or lock/unlock the owner's collection:

```sh
C6S_TEST_SECRET_SERVICE=1 go test -race -count=1 ./internal/keystore
```

The native suite checks binary round trips, update/delete, oversize preservation,
namespace isolation, software identity restore/signature and three simultaneous
setup processes. Normal CI covers injectable denial, locks, missing/ambiguous
items, malformed sessions, prompts, address validation and diagnostic behavior.
Installer regression verifies an actual host build and previous-byte preservation
on wrong-channel validation or a symlink destination.

Ubuntu amd64 native evidence and Linux arm64 cross-compilation are different
checks. Actual owner OAuth/enrollment, Personal metadata, one exact approved
execution and replay refusal, and supported Ubuntu versions remain acceptance
work. Public preview artifact verification is a separate distribution check;
source tests do not complete live-account or OS-version acceptance.
