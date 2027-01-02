# Releases

## Make a release

1. Merge the change to `main` and wait for CI.
2. Push a tag on that commit: `git tag v1.2.3 && git push origin v1.2.3`. A tag like
   `v1.2.3-beta.1` makes a prerelease of `c6s-beta` for macOS only.
3. [release.yml](../.github/workflows/release.yml) tests the tag and builds the Linux
   package without any key. Then it waits for an approval of the `release` environment.
4. After the approval it builds, signs and notarizes the macOS packages, signs the Linux
   checksums, attests every file, publishes the GitHub release and pushes the Homebrew
   formula to a branch of the tap. The tap's
   [workflow](https://github.com/c6svault/homebrew-tap/blob/main/.github/workflows/cli-release.yml)
   checks it and merges it through a pull request, and the release waits for that.

Nothing is public before the "Publish the GitHub release" step. If a step before it fails,
run the failed job again. If only the Homebrew step fails, run the tap's workflow
again or open the pull request for its `cli-release/` branch by hand. Never move a published tag: release a new version.

## Keys

Only the `release` environment holds keys. It needs an approval for every run and accepts
only `v*` tags, so pull requests and branches can't use them.

| Name | Kind | Use |
| --- | --- | --- |
| `DEVELOPER_ID_P12_BASE64`, `DEVELOPER_ID_P12_PASSWORD` | secret | Developer ID Application certificate with its private key |
| `NOTARY_KEY_P8` | secret | App Store Connect API key for notarization |
| `NOTARY_KEY_ID`, `NOTARY_ISSUER_ID` | variable | Identifiers of that key |
| `LINUX_PUBLISHER_KEY` | secret | Private half of [linux-publisher.pub](../scripts/linux-publisher.pub) |
| `HOMEBREW_TAP_DEPLOY_KEY` | secret | Deploy key that can write only to the tap |
| `HOMEBREW_TAP` | variable | Tap repository, as `owner/name` |

The macOS certificate must belong to team `4H4Z446LHS`. macOS gives a new version access to
the Keychain items of an older one by team and identifier, and the release fails if either
changes. To replace the Linux key, change it in `install-linux.sh`,
`scripts/linux_release.py` and `scripts/linux-publisher.pub` together.

Repository settings that belong to this: required reviewer and `v*` tags on the environment
with no administrator bypass, a ruleset that lets only administrators create `v*` tags and
nobody move or delete them, immutable releases, required CI on `main`, and approval for
workflow runs of outside contributors.

## Files

| macOS | Linux |
| --- | --- |
| `c6s_<version>_darwin_arm64.tar.gz`, `…_darwin_universal.tar.gz` | `c6s_<version>_linux_amd64.tar.gz` |
| `c6s_<version>_darwin_<arch>.cdx.json` | `c6s_<version>_linux_amd64.cdx.json` |
| `install.sh` | `install-linux.sh`, `publisher.pub` |
| `checksums.txt` | `checksums-linux.txt`, `checksums-linux.txt.sig` |
| `provenance.intoto.json`, `provenance.intoto.json.sig` | `provenance-linux.intoto.json`, `provenance-linux.intoto.json.sig` |

The `.cdx.json` files list the Go modules in the executable. `install.sh` checks the SHA-256
of its archive. `install-linux.sh` also checks the publisher's signature of the checksums.

## Check a download

The attestation shows that this repository's release workflow built the file:

```sh
gh attestation verify c6s_v1.2.3_linux_amd64.tar.gz --repo c6svault/cli
```

For macOS, check the signature of the executable with
`codesign --verify --strict -R='anchor apple generic and certificate leaf[subject.OU] = "4H4Z446LHS"' c6s`.

For Linux without `gh`, write `c6s-release` and the key of `scripts/linux-publisher.pub` on
one line of a file `allowed_signers`. Take the key from the source, not from the download:

```sh
ssh-keygen -Y verify -f allowed_signers -I c6s-release -n file -s checksums-linux.txt.sig < checksums-linux.txt
sha256sum --ignore-missing -c checksums-linux.txt
```

## Rebuild a Linux executable

With Git, Python 3 and Go 1.27 on any system, clone this repository with its tags and run:

```sh
VERSION=v1.2.3
curl -fLO "https://github.com/c6svault/cli/releases/download/$VERSION/c6s_${VERSION}_linux_amd64.tar.gz"
python3 scripts/linux_release.py reproduce --version "$VERSION" "c6s_${VERSION}_linux_amd64.tar.gz"
```

The command builds the tag with the Go version recorded in the executable and compares the
executable and the notices byte for byte. It never runs the download. `"reproduced": true`
with exit status 0 is a match. macOS executables carry an Apple signature and are not covered.

Releases up to v0.19.0 came from an earlier, private repository. Their files stay in the
Homebrew tap's releases and can't be rebuilt from the tags here.
