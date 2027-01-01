[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$PackageDirectory, [Parameter(Mandatory=$true)][string]$ExpectedManifestSHA256)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Join-Path ([IO.Path]::GetTempPath()) ('c6s-distribution-test-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root) | Out-Null
# Windows PowerShell 5.1 reads BOM-less UTF-8 scripts using the system code page.
# Construct the real Unicode path explicitly while keeping this script ASCII.
$unicodeName = [string][char]0xd55c + [char]0xae00
$install = Join-Path $root ('Program Files & DEMO PREVIEW ' + $unicodeName)
$verify = & (Join-Path $PSScriptRoot 'install.ps1') -PackageDirectory $PackageDirectory -ExpectedManifestSHA256 $ExpectedManifestSHA256 -Action verify | ConvertFrom-Json
if (!$verify.verified -or !$verify.unsigned -or $verify.channel -ne 'dev') { throw 'Development package verification failed.' }
$result = & (Join-Path $PSScriptRoot 'install.ps1') -PackageDirectory $PackageDirectory -ExpectedManifestSHA256 $ExpectedManifestSHA256 -Action install -InstallDirectory $install | ConvertFrom-Json
$executable = Join-Path $install 'c6s-dev.exe'
if ((Get-FileHash -LiteralPath $executable).Hash.ToLowerInvariant() -cne $result.executableSHA256) { throw 'Installed hash differs.' }
$version = & $executable version | Out-String
if ($LASTEXITCODE -ne 0 -or !$version.Contains($result.version)) { throw 'Installed native CLI did not run.' }
$state = Join-Path $install 'DEMO-PREVIEW-state.keep'
[IO.File]::WriteAllText($state, 'synthetic preserved state')
$stream = [IO.File]::Open($executable,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
$failed = $false
try {
    try { & (Join-Path $PSScriptRoot 'install.ps1') -PackageDirectory $PackageDirectory -ExpectedManifestSHA256 $ExpectedManifestSHA256 -Action install -InstallDirectory $install | Out-Null }
    catch { $failed = $true }
    if (!$failed -or (Get-FileHash -LiteralPath $executable).Hash.ToLowerInvariant() -cne $result.executableSHA256) { throw 'Locked update did not preserve old bytes.' }
} finally { $stream.Dispose() }
& (Join-Path $PSScriptRoot 'install.ps1') -PackageDirectory $PackageDirectory -ExpectedManifestSHA256 $ExpectedManifestSHA256 -Action install -InstallDirectory $install | Out-Null
$failed = $false
try { & (Join-Path $PSScriptRoot 'install.ps1') -PackageDirectory $PackageDirectory -ExpectedManifestSHA256 ('0' * 64) -Action install -InstallDirectory $install | Out-Null } catch { $failed = $true }
if (!$failed) { throw 'Invalid manifest anchor accepted.' }
& (Join-Path $PSScriptRoot 'install.ps1') -PackageDirectory $PackageDirectory -ExpectedManifestSHA256 $ExpectedManifestSHA256 -Action uninstall -InstallDirectory $install -ExpectedExecutableSHA256 $result.executableSHA256 | Out-Null
if ((Test-Path -LiteralPath $executable) -or [IO.File]::ReadAllText($state) -cne 'synthetic preserved state') { throw 'Uninstall did not preserve owner state.' }
# Keep synthetic receipts in this uniquely owned temporary directory for review.
[pscustomobject]@{ NativePackageTests='passed'; SyntheticOnly=$true; ReceiptDirectory=$root }
