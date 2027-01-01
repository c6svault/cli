# c6s CLI

The command-line client of [c6s](https://c6svault.com), a password manager that lets
agents use a secret without seeing it. The CLI lists and edits vault items, asks your
iPhone to approve an action, and runs exactly the approved process with the approved values.
It works with the hosted c6s service, which is operated separately.

## Install

On a Mac with Apple Silicon and macOS 14 or later:

```sh
brew install c6svault/tap/c6s-cli
```

Or without Homebrew, into `~/.local/bin`:

```sh
curl -fsSL https://github.com/c6svault/cli/releases/latest/download/install.sh | sh
```

On Ubuntu x86_64 (preview), in a GNOME desktop session with an unlocked keyring:

```sh
sudo apt install curl ca-certificates python3 openssh-client
curl -fsSL https://github.com/c6svault/cli/releases/latest/download/install-linux.sh | sh
```

With Go 1.27 or later you can build it yourself. This build calls itself `c6s-dev` and
keeps its account, keys and vault apart from an installed `c6s`:

```sh
go install github.com/c6svault/cli/cmd/c6s@latest
```

## Start

Create the account and the first trusted device on an iPhone, then:

```sh
c6s login
c6s device enroll
c6s item list --remote
```

Approve the new CLI on the iPhone when it asks. `c6s help` lists the commands, and
[Commands](docs/COMMANDS.md) explains them: approvals, one-time codes, share links,
organization vaults and the MCP server.

More: [Linux](docs/LINUX.md), [Windows](docs/WINDOWS.md), [SSH](docs/SSH_AUTH.md),
[attachments](docs/ATTACHMENTS.md), [backups](docs/VAULT_ARCHIVE.md).

## Check a release

Every file of a release has a GitHub attestation of the workflow run that built it:

```sh
gh attestation verify c6s_v1.2.3_darwin_arm64.tar.gz --repo c6svault/cli
```

[Releases](docs/RELEASE.md) describes the signatures and how to rebuild a Linux executable
byte for byte.

## Develop

```sh
make check
make test-race
```

Read [Development](docs/DEVELOPMENT.md) and [CONTRIBUTING.md](CONTRIBUTING.md) first. The
RFCs named in the code are the formats shared with the c6s apps and server. They are not
published yet; the synthetic vectors under `internal/*/testdata` show what they define.
Report a vulnerability privately as described in [SECURITY.md](SECURITY.md).

## License

The c6s CLI is licensed under the [GNU General Public License, version 3 only](LICENSE)
(`GPL-3.0-only`). Running it or calling it from your own scripts places no license
condition on your code. Releases up to v0.11.16 were published under Apache-2.0 and
keep that license. Cerberus and c6s names and marks
receive no trademark license beyond reasonable attribution. Required upstream
notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and are included in
release archives.
