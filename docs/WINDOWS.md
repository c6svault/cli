# Native Windows CLI development

This source implements the
existing CLI audience and software P-256 key model in Windows Credential Manager.
Protection is reported as `windows-credential-manager`. Keys can enter CLI memory;
this model does not provide TPM, Hello or app isolation. Same-user/admin and
compromised executor hosts remain outside the isolation boundary.

Windows 10 build 19041+ is the minimum. AMD64 native tests qualify actual Windows
credentials, protected DACLs, reparse rejection, profile locks, atomic publication,
job-owned descendants and cooperative attachment cleanup. ARM64 cross-compilation
and PE verification are recorded separately from native ARM64 acceptance.

## Build and verify an unsigned development package

Use Go 1.27+ and trusted checked-out source in PowerShell. The output directory
must be new. The builder emits a ZIP, its SHA-256 and the exact manifest SHA-256;
the manifest includes source commit/dirty state, channel, architecture, every
payload hash, module versions/sums and project/Go/dependency licenses. The bundle
includes SPDX 2.3 SBOM metadata for both applications and dependencies.
`-AllowDirty` is for local fixtures only. A clean source build is the reviewable
dev artifact.

```powershell
$package = ./scripts/windows/build.ps1 -OutputDirectory C:\dev-artifacts\c6s-amd64
./scripts/windows/install.ps1 -PackageDirectory $package.Directory `
  -ExpectedManifestSHA256 $package.ManifestSHA256 -Action verify
./scripts/windows/test-package.ps1 -PackageDirectory $package.Directory `
  -ExpectedManifestSHA256 $package.ManifestSHA256
```

Obtain the expected manifest hash from an independently trusted build receipt.
A checksum delivered beside an unknown binary does not establish authenticity.
Run the bootstrap script from trusted source: it holds parent directories and
the installer file against replacement, rejects reparse points and verifies the
manifest/installer before invoking any package executable. The native verifier
then verifies every file, disallows extras/traversal/duplicates and checks both
PE architectures. These packages are explicitly unsigned and channel `dev`.

## Per-user install, update and uninstall

```powershell
./scripts/windows/install.ps1 -PackageDirectory $package.Directory `
  -ExpectedManifestSHA256 $package.ManifestSHA256 -Action install
```

The default is `%LOCALAPPDATA%\Programs\c6s-dev\c6s-dev.exe`. `-InstallDirectory`
selects another private absolute directory. New files use a protected current-user
and SYSTEM DACL. Install transactions hold a cross-process byte-range lock,
stage flushed verified bytes and atomically replace the executable. A running or
locked executable causes the update to fail while preserving the previous bytes.
Close the CLI/MCP caller before updating and then repeat the same verified install.
The installer does not change PATH, credentials, profiles, vaults or Codex config.

Uninstall requires the reviewed hash of the installed executable:

```powershell
./scripts/windows/install.ps1 -PackageDirectory $package.Directory `
  -ExpectedManifestSHA256 $package.ManifestSHA256 -Action uninstall `
  -ExpectedExecutableSHA256 REVIEWED_INSTALLED_EXECUTABLE_SHA256
```

Only the matching `c6s-dev.exe` is removed. Directory/lock files and unrelated state
are retained. Credentials/config/cache are never enumerated or removed. Package
tests install only in a unique temporary directory and preserve synthetic receipts.

## Codex STDIO MCP

After owner login and CLI trust, select the actual stable profile ID from
`c6s-dev profile list --json`. Use a reviewed absolute executable; never register
a fixture profile or depend on PATH resolution:

```powershell
codex mcp add c6s-dev -- 'C:\REVIEWED\c6s-dev.exe' --profile ACTUAL_PROFILE_ID mcp
```

The MCP process pins that profile for its lifetime. Windows child creation uses
`PROC_THREAD_ATTRIBUTE_JOB_LIST`, with kill-on-close and no breakaway. The pinned
CLI wrapper receives only a cooperative cancellation pipe; approved children get
a separate owned job. All descendants are reaped before attachment cleanup.
No implicit shell, batch dispatch or PATH lookup is added. Local native execution
requires an absolute local `.exe` and local working directory; environment
destinations are checked case-insensitively before grant consumption. iPhone/Mac
approvers must include the portable-path compatibility update.

Native MCP tests build the actual CLI and exercise initialize, tools/resources,
public capability wrapper execution and stdin shutdown with isolated synthetic
profile metadata. They do not log in, enroll a device, read production credential
entries or prove live approval. Required owner acceptance remains: actual
OAuth, trust, Personal metadata, one exact approval/execution, replay refusal and
Codex caller cancellation. Signed public distribution remains a separate release
acceptance. Synthetic/source success does not satisfy those gates.

Native Windows automated CI was disabled and retired by the owner's
2026-10-13 request. The development and package verification scripts remain
available for an explicitly arranged Windows qualification. Current portable
CI runs on Ubuntu and does not establish Windows Credential Manager, ACL,
process or AMD64/ARM64 native package acceptance.
