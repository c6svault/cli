[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [ValidateSet('amd64','arm64')][string]$Architecture = 'amd64',
    [string]$GoExecutable = 'go',
    [switch]$AllowDirty
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Build on Windows to qualify the package scripts.' }
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$destination = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $destination) { throw 'Choose a new development package directory.' }
if (Test-Path -LiteralPath ($destination + '.zip')) { throw 'Choose a new development package archive.' }
$savedLocation = Get-Location
$savedEnvironment = @{}
foreach ($name in @('GOOS','GOARCH','CGO_ENABLED')) { $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
try {
    Set-Location -LiteralPath $repo
    $goVersion = (& $GoExecutable version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $goVersion -notmatch 'go1\.(\d+)' -or [int]$Matches[1] -lt 27) { throw 'Go 1.27 or newer is required.' }
    $commit = (& git rev-parse HEAD | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $commit -cnotmatch '^[0-9a-f]{40}$') { throw 'Verify the Git source identity first.' }
    $dirty = (@(& git -c core.safecrlf=false status --porcelain).Count -ne 0)
    if ($dirty -and !$AllowDirty) { throw 'Development source is dirty; commit or explicitly select -AllowDirty for local fixtures.' }
    $version = 'dev-' + $commit.Substring(0,12)
    if ($dirty) { $version += '-dirty' }
    [Environment]::SetEnvironmentVariable('GOOS','windows','Process')
    [Environment]::SetEnvironmentVariable('GOARCH',$Architecture,'Process')
    [Environment]::SetEnvironmentVariable('CGO_ENABLED','0','Process')
    [IO.Directory]::CreateDirectory($destination) | Out-Null
    & $GoExecutable build -trimpath -ldflags "-X main.version=$version -X main.channel=dev" -o (Join-Path $destination 'c6s-dev.exe') ./cmd/c6s
    if ($LASTEXITCODE -ne 0) { throw 'Windows CLI build failed.' }
    & $GoExecutable build -trimpath -o (Join-Path $destination 'c6s-install.exe') ./cmd/install-windows
    if ($LASTEXITCODE -ne 0) { throw 'Windows installer build failed.' }
    Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination (Join-Path $destination 'LICENSE.txt')
    $utf8 = New-Object Text.UTF8Encoding($false)
    $modules = (& $GoExecutable list -m -f '{{.Path}} {{.Version}} {{.Sum}}' all | Out-String)
    if ($LASTEXITCODE -ne 0) { throw 'Module evidence failed.' }
    [IO.File]::WriteAllText((Join-Path $destination 'module-list.txt'), $modules, $utf8)
    $sysModule = (& $GoExecutable list -m -json golang.org/x/sys | Out-String | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0 -or !$sysModule.Dir) { throw 'Dependency license evidence failed.' }
    $goRoot = (& $GoExecutable env GOROOT | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Go runtime license evidence failed.' }
    $notices = "Go runtime/standard library (BSD-3-Clause):`n" + [IO.File]::ReadAllText((Join-Path $goRoot 'LICENSE'))
    $notices += "`ngolang.org/x/sys $($sysModule.Version) (BSD-3-Clause):`n" + [IO.File]::ReadAllText((Join-Path $sysModule.Dir 'LICENSE'))
    if (Test-Path -LiteralPath (Join-Path $repo 'NOTICE')) { $notices += "`nProject notices:`n" + [IO.File]::ReadAllText((Join-Path $repo 'NOTICE')) }
    [IO.File]::WriteAllText((Join-Path $destination 'THIRD-PARTY-NOTICES.txt'), $notices, $utf8)
    $buildInfo = [ordered]@{ goVersion=$goVersion; channel='dev'; architecture=$Architecture; sourceCommit=$commit; sourceDirty=$dirty; unsigned=$true; version=$version }
    [IO.File]::WriteAllText((Join-Path $destination 'build-info.json'), ($buildInfo | ConvertTo-Json), $utf8)
    # SPDX 2.3 describes the compiled applications, Go runtime and the only
    # external module currently required by go.mod. No signing/provenance claim.
    $goRuntimeVersion = ($goVersion -split ' ')[2]
    $packages = @()
    foreach ($component in @(
        @{id='SPDXRef-CLI'; name='c6s-dev'; version=$version; license='GPL-3.0-only'; url='https://github.com/c6svault/cli'; file='c6s-dev.exe'},
        @{id='SPDXRef-Installer'; name='c6s-install'; version=$version; license='GPL-3.0-only'; url='https://github.com/c6svault/cli'; file='c6s-install.exe'},
        @{id='SPDXRef-Go'; name='Go-runtime'; version=$goRuntimeVersion; license='BSD-3-Clause'; url='https://go.dev/dl/'; file=''},
        @{id='SPDXRef-XSys'; name='golang.org/x/sys'; version=$sysModule.Version; license='BSD-3-Clause'; url='https://go.googlesource.com/sys'; file=''}
    )) {
        $entry = [ordered]@{SPDXID=$component.id; name=$component.name; versionInfo=$component.version; downloadLocation=$component.url; filesAnalyzed=$false; licenseConcluded='NOASSERTION'; licenseDeclared=$component.license; copyrightText='NOASSERTION'}
        if ($component.file) { $entry['checksums'] = @(@{algorithm='SHA256'; checksumValue=(Get-FileHash -LiteralPath (Join-Path $destination $component.file)).Hash.ToLowerInvariant()}) }
        $packages += $entry
    }
    $relationships = @()
    foreach ($application in @('SPDXRef-CLI','SPDXRef-Installer')) {
        foreach ($dependency in @('SPDXRef-Go','SPDXRef-XSys')) { $relationships += @{spdxElementId=$application; relatedSpdxElement=$dependency; relationshipType='DEPENDS_ON'} }
    }
    $sbom = [ordered]@{spdxVersion='SPDX-2.3'; dataLicense='CC0-1.0'; SPDXID='SPDXRef-DOCUMENT'; name="c6s-windows-dev-$Architecture-$version"; documentNamespace=('https://c6s.whitekiwi.link/spdx/' + [Guid]::NewGuid().ToString()); creationInfo=@{creators=@('Tool: c6s-windows-build'); created=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')}; documentDescribes=@('SPDXRef-CLI','SPDXRef-Installer'); packages=$packages; relationships=$relationships; comment="Unsigned development source $commit; dirty=$dirty. Module checksums and complete license text are included separately."}
    [IO.File]::WriteAllText((Join-Path $destination 'sbom.spdx.json'), ($sbom | ConvertTo-Json -Depth 8), $utf8)
    $usage = "UNSIGNED DEVELOPMENT PACKAGE. No publisher/signature or live-account acceptance is claimed.`nCLI channel: dev. Windows 10 build 19041+. Native architecture: $Architecture.`nUse the trusted source scripts/windows/install.ps1 with an independently verified manifest SHA-256.`nInstall per-user; pin the absolute c6s-dev.exe and an actual profile for Codex STDIO MCP.`nUpdating a running/locked executable fails and preserves the previous bytes. Uninstall preserves account/vault/cache state.`nSee docs/WINDOWS.md and the canonical c6s/docs/WINDOWS_CLI.md contract.`n"
    [IO.File]::WriteAllText((Join-Path $destination 'README.txt'), $usage, $utf8)
    $files = @()
    foreach ($name in @('c6s-dev.exe','c6s-install.exe','LICENSE.txt','THIRD-PARTY-NOTICES.txt','module-list.txt','build-info.json','sbom.spdx.json','README.txt')) {
        $path = Join-Path $destination $name
        $files += [ordered]@{name=$name; size=(Get-Item -LiteralPath $path).Length; sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
    }
    $manifest = [ordered]@{schemaVersion=1; package='c6s-windows-dev'; channel='dev'; version=$version; architecture=$Architecture; sourceCommit=$commit; sourceDirty=$dirty; unsigned=$true; files=$files}
    $manifestPath = Join-Path $destination 'manifest.json'
    [IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 6), $utf8)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($destination, ($destination + '.zip'))
    [pscustomobject]@{Directory=$destination; ManifestSHA256=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant(); ArchiveSHA256=(Get-FileHash -LiteralPath ($destination + '.zip') -Algorithm SHA256).Hash.ToLowerInvariant(); Unsigned=$true; Architecture=$Architecture; SourceDirty=$dirty}
} finally {
    foreach ($name in $savedEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name,$savedEnvironment[$name],'Process') }
    Set-Location -LiteralPath $savedLocation.Path
}
